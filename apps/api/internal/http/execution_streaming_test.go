package httpapi_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/execution"
	httpapi "github.com/sentriq/sentriq/apps/api/internal/http"
	"github.com/sentriq/sentriq/apps/api/internal/http/handlers"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	internalruntime "github.com/sentriq/sentriq/apps/api/internal/runtime"
	"github.com/sentriq/sentriq/apps/api/internal/user"
)

const streamingTestAlpineImage = "docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab"

func loginStreamingUser(t *testing.T, h *authTestHarness, email, password, origin string) (*http.Cookie, string) {
	t.Helper()
	rec := doAuthRequest(t, h, http.MethodPost, "/api/v1/auth/login",
		fmt.Sprintf(`{"email":%q,"password":%q}`, email, password), nil, origin)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s failed status=%d body=%s", email, rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == httpx.AccessTokenCookieName {
			return c, c.Value
		}
	}
	t.Fatalf("login %s missing access token cookie", email)
	return nil, ""
}

func makeValidTestJPEG(t *testing.T, w, h int, shade uint8) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	c := color.RGBA{R: shade, G: shade / 2, B: 255 - shade, A: 255}
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 75}); err != nil {
		t.Fatalf("jpeg.Encode: %v", err)
	}
	return buf.Bytes()
}

type testSSEFrame struct {
	ID    string
	Event string
	Data  string
}

func startSSEReader(resp *http.Response) (<-chan testSSEFrame, <-chan error) {
	frames := make(chan testSSEFrame, 128)
	errs := make(chan error, 1)
	go func() {
		defer close(frames)
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 64*1024), 512*1024)
		var curID, curEvent, curData string
		for scanner.Scan() {
			line := scanner.Text()
			switch {
			case line == "":
				if curEvent != "" || curData != "" {
					frames <- testSSEFrame{ID: curID, Event: curEvent, Data: curData}
					curID, curEvent, curData = "", "", ""
				}
			case strings.HasPrefix(line, "id:"):
				curID = strings.TrimSpace(strings.TrimPrefix(line, "id:"))
			case strings.HasPrefix(line, "event:"):
				curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			case strings.HasPrefix(line, "data:"):
				curData = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			}
		}
		errs <- scanner.Err()
	}()
	return frames, errs
}

func TestExecutionEventsSSEBrokerReplayRestartAndRedactionIntegration(t *testing.T) {
	eh := setupExecutionHTTPTest(t, 100*time.Millisecond, 150*time.Millisecond)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	credA := randomAuthCredential(t, "sse-owner-a")
	_, err := eh.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "sse-owner-a@sentriq.local",
		FullName: "SSE Owner A",
		Password: credA,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
	}
	cookieA, _ := loginStreamingUser(t, eh.authTestHarness, "sse-owner-a@sentriq.local", credA, origin)
	_, _, _, appDTO := createApprovedPlanHTTPFixture(t, eh, cookieA, origin, "SSE Broker Project")

	execRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appDTO.ID+"/execute", `{}`, cookieA, origin)
	if execRec.Code != http.StatusAccepted {
		t.Fatalf("execute status = %d; body=%s", execRec.Code, execRec.Body.String())
	}
	var queued handlers.ExecutionQueuedResponseDTO
	if err := json.Unmarshal(execRec.Body.Bytes(), &queued); err != nil {
		t.Fatalf("decode queued: %v", err)
	}

	srv := httptest.NewServer(eh.router)
	defer srv.Close()

	// 1. Invalid Last-Event-ID values must return 400 VALIDATION_FAILED before SSE headers.
	for _, badID := range []string{"abc", "-1", "1.5", "42;drop"} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/executions/"+queued.ExecutionID+"/events", nil)
		req.AddCookie(cookieA)
		req.Header.Set("Last-Event-ID", badID)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("do bad Last-Event-ID(%q): %v", badID, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("Last-Event-ID=%q status = %d, want 400", badID, resp.StatusCode)
		}
	}

	// 2. Open concurrent SSE clients; verify initial snapshot + real-time EventBroker push + secret redaction.
	connectSSE := func(sCtx context.Context, lastID string) (*http.Response, <-chan testSSEFrame, <-chan error) {
		req, err := http.NewRequestWithContext(sCtx, http.MethodGet, srv.URL+"/api/v1/executions/"+queued.ExecutionID+"/events", nil)
		if err != nil {
			t.Fatalf("new SSE req: %v", err)
		}
		req.AddCookie(cookieA)
		if lastID != "" {
			req.Header.Set("Last-Event-ID", lastID)
		}
		resp, err := (&http.Client{}).Do(req)
		if err != nil {
			t.Fatalf("connect SSE: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			t.Fatalf("SSE status = %d, want 200; body=%s", resp.StatusCode, string(b))
		}
		f, e := startSSEReader(resp)
		return resp, f, e
	}

	c1Ctx, c1Cancel := context.WithTimeout(ctx, 5*time.Second)
	defer c1Cancel()
	resp1, frames1, _ := connectSSE(c1Ctx, "")

	c2Ctx, c2Cancel := context.WithTimeout(ctx, 5*time.Second)
	defer c2Cancel()
	resp2, frames2, _ := connectSSE(c2Ctx, "")
	defer func() { _ = resp2.Body.Close() }()

	fr1 := <-frames1
	if fr1.Event != "status" || !strings.Contains(fr1.Data, `"replay_mode":"snapshot_on_reconnect"`) {
		t.Fatalf("unexpected initial c1 frame: %+v", fr1)
	}
	fr2 := <-frames2
	if fr2.Event != "status" {
		t.Fatalf("unexpected initial c2 frame: %+v", fr2)
	}

	broker := eh.execSvc.EventBroker()
	broker.PublishLog(queued.ExecutionID, "stdout", "info", "Authorization: Bearer supersecret-jwt-999 reading /work/secrets/proxy.token sk-secret1234567890abcd", time.Now().UTC())
	broker.PublishMetric(execution.BrokerMetricPayload{
		ExecutionID:   queued.ExecutionID,
		Passed:        2,
		Failed:        0,
		Skipped:       0,
		Error:         0,
		FindingsCount: 1,
		DurationMs:    420,
		Timestamp:     time.Now().UTC(),
	})

	var c1SeqAfterLog string
	for wantLog, wantMetric := false, false; !wantLog || !wantMetric; {
		select {
		case fr := <-frames1:
			for _, secret := range []string{"supersecret-jwt-999", "/work/secrets/proxy.token", "sk-secret1234567890abcd", "container_id", "frozen_test_cases", "resource_limits"} {
				if strings.Contains(fr.Data, secret) {
					t.Fatalf("SSE leaked forbidden secret/path %q: %s", secret, fr.Data)
				}
			}
			switch fr.Event {
			case "log":
				wantLog = true
				c1SeqAfterLog = fr.ID
			case "metric":
				wantMetric = true
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for live log/metric on c1 (log=%v metric=%v)", wantLog, wantMetric)
		}
	}

	c1Cancel()
	_ = resp1.Body.Close()

	broker.PublishLog(queued.ExecutionID, "worker", "info", "post-disconnect incremental message", time.Now().UTC())

	if _, ok, err := eh.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-sse-broker"}); err != nil || !ok {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}
	cancelRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/executions/"+queued.ExecutionID+"/cancel", `{"reason":"done"}`, cookieA, origin)
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("cancel status = %d", cancelRec.Code)
	}

	gotC2Completed := false
	for !gotC2Completed {
		select {
		case fr, ok := <-frames2:
			if !ok {
				t.Fatalf("c2 closed before completed event")
			}
			if fr.Event == "completed" {
				gotC2Completed = true
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for c2 completed")
		}
	}

	// Reconnect c1 with Last-Event-ID = c1SeqAfterLog -> incremental_replay!
	reconnCtx, reconnCancel := context.WithTimeout(ctx, 3*time.Second)
	defer reconnCancel()
	respReconn, framesReconn, _ := connectSSE(reconnCtx, c1SeqAfterLog)
	defer func() { _ = respReconn.Body.Close() }()

	sawReplayedMetric := false
	sawMissedLog := false
	sawIncrementalCompleted := false
	for fr := range framesReconn {
		switch fr.Event {
		case "metric":
			sawReplayedMetric = true
		case "log":
			if strings.Contains(fr.Data, "post-disconnect incremental message") {
				sawMissedLog = true
			}
		case "completed":
			if !strings.Contains(fr.Data, `"replay_mode":"incremental_replay"`) {
				t.Fatalf("expected incremental_replay on missed completed event, got: %s", fr.Data)
			}
			sawIncrementalCompleted = true
		}
	}
	if !sawReplayedMetric || !sawMissedLog || !sawIncrementalCompleted {
		t.Fatalf("incomplete Last-Event-ID replay: metric=%v log=%v completed=%v", sawReplayedMetric, sawMissedLog, sawIncrementalCompleted)
	}

	// 3. Simulated Control Plane restart with fresh empty EventBroker -> snapshot_on_reconnect fallback.
	freshExecSvc, err := execution.NewService(eh.db, eh.execRepo, eh.auditSvc)
	if err != nil {
		t.Fatalf("fresh execution.NewService: %v", err)
	}
	defer func() { freshExecSvc.EventBroker().Close() }()
	freshHandler := handlers.NewExecutionHandlerWithIntervals(freshExecSvc, eh.logger, 50*time.Millisecond, 100*time.Millisecond)
	freshRouter := httpapi.NewRouterWithDeps(eh.cfg, eh.logger, httpapi.Dependencies{
		DB:               eh.db,
		AuthSvc:          eh.authSvc,
		ExecutionHandler: freshHandler,
	})
	restartSrv := httptest.NewServer(freshRouter)
	defer restartSrv.Close()

	rsReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, restartSrv.URL+"/api/v1/executions/"+queued.ExecutionID+"/events", nil)
	rsReq.AddCookie(cookieA)
	rsReq.Header.Set("Last-Event-ID", "99999")
	rsResp, err := restartSrv.Client().Do(rsReq)
	if err != nil {
		t.Fatalf("restart fallback SSE connect: %v", err)
	}
	defer func() { _ = rsResp.Body.Close() }()
	rsFrames, _ := startSSEReader(rsResp)
	rsFirst := <-rsFrames
	if rsFirst.Event != "status" || !strings.Contains(rsFirst.Data, `"replay_mode":"snapshot_on_reconnect"`) {
		t.Fatalf("expected snapshot_on_reconnect after broker restart, got: %+v", rsFirst)
	}

	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if broker.SubscriberCount(queued.ExecutionID) == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("leaked broker subscribers: count=%d", broker.SubscriberCount(queued.ExecutionID))
}

func TestExecutionLiveWebSocketSecurityLifecycleAndBackpressureIntegration(t *testing.T) {
	eh := setupExecutionHTTPTest(t, 50*time.Millisecond, 120*time.Millisecond)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	credA := randomAuthCredential(t, "ws-owner-a")
	userA, err := eh.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "ws-owner-a@sentriq.local",
		FullName: "WS Owner A",
		Password: credA,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser(A): %v", err)
	}

	cookieA, bearerA := loginStreamingUser(t, eh.authTestHarness, "ws-owner-a@sentriq.local", credA, origin)
	_, cookieB := seedAndLoginQAUser(t, eh.authTestHarness, "ws-owner-b@sentriq.local", "WS Owner B", false, userA.ID)

	_, _, _, appDTO := createApprovedPlanHTTPFixture(t, eh, cookieA, origin, "WS Live Project")
	execRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appDTO.ID+"/execute", `{}`, cookieA, origin)
	if execRec.Code != http.StatusAccepted {
		t.Fatalf("execute status = %d", execRec.Code)
	}
	var queued handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(execRec.Body.Bytes(), &queued)

	srv := httptest.NewServer(eh.router)
	defer srv.Close()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/executions/" + queued.ExecutionID + "/live"

	// 1. Pre-upgrade HTTP security gates.
	unauthResp, err := srv.Client().Get(srv.URL + "/api/v1/executions/" + queued.ExecutionID + "/live")
	if err != nil {
		t.Fatalf("unauth GET: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth /live status = %d, want 401", unauthResp.StatusCode)
	}

	badUUIDReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/executions/not-a-uuid/live", nil)
	badUUIDReq.AddCookie(cookieA)
	badUUIDReq.Header.Set("Origin", origin)
	badUUIDResp, _ := srv.Client().Do(badUUIDReq)
	_ = badUUIDResp.Body.Close()
	if badUUIDResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid UUID /live status = %d, want 400", badUUIDResp.StatusCode)
	}

	crossCtx, crossCancel := context.WithTimeout(ctx, 2*time.Second)
	defer crossCancel()
	_, crossResp, crossErr := websocket.Dial(crossCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Cookie": []string{cookieB.String()},
			"Origin": []string{origin},
		},
	})
	if crossErr == nil || crossResp == nil || crossResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-user /live dial err=%v resp=%v, want 403", crossErr, crossResp)
	}

	_, noOrigResp, noOrigErr := websocket.Dial(crossCtx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Cookie": []string{cookieA.String()},
		},
	})
	if noOrigErr == nil || noOrigResp == nil || noOrigResp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing Origin cookie WS dial err=%v resp=%v, want 403", noOrigErr, noOrigResp)
	}

	for _, evilOrig := range []string{"https://evil.example", "null"} {
		_, evilResp, evilErr := websocket.Dial(crossCtx, wsURL, &websocket.DialOptions{
			HTTPHeader: http.Header{
				"Cookie": []string{cookieA.String()},
				"Origin": []string{evilOrig},
			},
		})
		if evilErr == nil || evilResp == nil || evilResp.StatusCode != http.StatusForbidden {
			t.Fatalf("evil Origin(%q) WS dial err=%v resp=%v, want 403", evilOrig, evilErr, evilResp)
		}
	}

	goroutinesBefore := runtime.NumGoroutine()

	// 2. Connect Cookie+Origin AND Bearer WebSocket clients.
	connCookie, respCookie, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Cookie": []string{cookieA.String()},
			"Origin": []string{origin},
		},
	})
	if err != nil {
		t.Fatalf("cookie WS dial failed: %v (resp=%v)", err, respCookie)
	}
	defer func() { _ = connCookie.CloseNow() }()

	connBearer, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{
			"Authorization": []string{"Bearer " + bearerA},
		},
	})
	if err != nil {
		t.Fatalf("bearer WS dial failed: %v", err)
	}
	defer func() { _ = connBearer.CloseNow() }()

	readWSMessage := func(c *websocket.Conn) (websocket.MessageType, []byte) {
		rCtx, rCancel := context.WithTimeout(ctx, 2*time.Second)
		defer rCancel()
		mt, data, rErr := c.Read(rCtx)
		if rErr != nil {
			t.Fatalf("WS read failed: %v", rErr)
		}
		return mt, data
	}

	_, m1 := readWSMessage(connCookie)
	if !strings.Contains(string(m1), `"type":"status"`) {
		t.Fatalf("expected initial WS status, got: %s", string(m1))
	}
	_, m2 := readWSMessage(connCookie)
	if !strings.Contains(string(m2), `"type":"session"`) || !strings.Contains(string(m2), `"browser_session":null`) {
		t.Fatalf("expected initial WS session(null), got: %s", string(m2))
	}
	_, _ = readWSMessage(connBearer)
	_, _ = readWSMessage(connBearer)

	// 3. Reject arbitrary client control commands (1st -> error JSON, 2nd -> 1008 policy close).
	cmdConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + bearerA}},
	})
	if err != nil {
		t.Fatalf("cmdConn dial failed: %v", err)
	}
	_, _ = readWSMessage(cmdConn)
	_, _ = readWSMessage(cmdConn)
	if err := cmdConn.Write(ctx, websocket.MessageText, []byte(`{"command":"click","selector":"#pw"}`)); err != nil {
		t.Fatalf("cmdConn write 1: %v", err)
	}
	_, errFrame := readWSMessage(cmdConn)
	if !strings.Contains(string(errFrame), `"UNSUPPORTED_CLIENT_COMMAND"`) {
		t.Fatalf("expected UNSUPPORTED_CLIENT_COMMAND error frame, got: %s", string(errFrame))
	}
	if err := cmdConn.Write(ctx, websocket.MessageText, []byte(`{"command":"second"}`)); err != nil {
		t.Fatalf("cmdConn write 2: %v", err)
	}
	var closeStatus websocket.StatusCode
	for {
		_, _, cErr := cmdConn.Read(ctx)
		if cErr != nil {
			closeStatus = websocket.CloseStatus(cErr)
			break
		}
	}
	if closeStatus != websocket.StatusPolicyViolation {
		t.Fatalf("2nd client command close status = %v, want 1008 PolicyViolation", closeStatus)
	}

	// 4. Healthy clients receive session, step telemetry, redacted log, binary JPEG frame, AND normal closure 1000.
	type wsCaptured struct {
		mu            sync.Mutex
		sawSession    bool
		sawStep       bool
		sawFrameMeta  bool
		sawBinaryJPEG bool
		sawCompleted  bool
		gotClose1000  bool
		leakedSecret  string
	}
	capCookie := &wsCaptured{}
	cookieDone := make(chan struct{})
	go func() {
		defer close(cookieDone)
		for {
			rCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
			mt, raw, rErr := connCookie.Read(rCtx)
			rCancel()
			if rErr != nil {
				if websocket.CloseStatus(rErr) == websocket.StatusNormalClosure {
					capCookie.mu.Lock()
					capCookie.gotClose1000 = true
					capCookie.mu.Unlock()
				}
				return
			}
			if mt == websocket.MessageBinary {
				if len(raw) >= 4 && raw[0] == 0xFF && raw[1] == 0xD8 && raw[len(raw)-2] == 0xFF && raw[len(raw)-1] == 0xD9 {
					capCookie.mu.Lock()
					capCookie.sawBinaryJPEG = true
					capCookie.mu.Unlock()
				}
				continue
			}
			txt := string(raw)
			capCookie.mu.Lock()
			if strings.Contains(txt, "top-secret-pw-999") {
				capCookie.leakedSecret = txt
			}
			switch {
			case strings.Contains(txt, `"type":"session"`):
				capCookie.sawSession = true
			case strings.Contains(txt, `"type":"step"`):
				capCookie.sawStep = true
			case strings.Contains(txt, `"type":"frame_meta"`):
				capCookie.sawFrameMeta = true
			case strings.Contains(txt, `"type":"completed"`):
				capCookie.sawCompleted = true
			}
			capCookie.mu.Unlock()
		}
	}()

	broker := eh.execSvc.EventBroker()
	if _, err := eh.execSvc.EnsureBrowserSession(ctx, queued.ExecutionID, execution.BrowserSessionInput{
		BrowserName:    "chromium",
		BrowserVersion: "132.0",
		Viewport:       "1280x720",
	}); err != nil {
		t.Fatalf("EnsureBrowserSession: %v", err)
	}
	if _, err := eh.execSvc.SetBrowserSessionStreaming(ctx, queued.ExecutionID); err != nil {
		t.Fatalf("SetBrowserSessionStreaming: %v", err)
	}

	broker.PublishLiveStep(execution.LiveStepTelemetry{
		ExecutionID:   queued.ExecutionID,
		TestCaseID:    "11111111-1111-4111-8111-111111111111",
		StepIndex:     1,
		Action:        "fill",
		TargetLocator: "#password",
		Status:        "PASS",
		ActualOutput:  "Authorization: Bearer top-secret-pw-999",
		DurationMs:    15,
		Timestamp:     time.Now().UTC(),
	})

	jpegData := makeValidTestJPEG(t, 64, 48, 120)
	if _, ok := broker.PublishLiveFrame(queued.ExecutionID, jpegData, time.Now().UTC()); !ok {
		t.Fatalf("expected PublishLiveFrame to return true")
	}
	time.Sleep(30 * time.Millisecond)

	if _, ok, err := eh.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-ws-live"}); err != nil || !ok {
		t.Fatalf("ClaimNextJob: ok=%v err=%v", ok, err)
	}
	cancelRec := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/executions/"+queued.ExecutionID+"/cancel", `{"reason":"complete ws"}`, cookieA, origin)
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("cancel status = %d", cancelRec.Code)
	}

	// Post-terminal frame must be dropped.
	if _, ok := broker.PublishLiveFrame(queued.ExecutionID, makeValidTestJPEG(t, 32, 32, 10), time.Now().UTC()); ok {
		t.Fatalf("expected post-terminal PublishLiveFrame to be rejected")
	}

	<-cookieDone
	capCookie.mu.Lock()
	if capCookie.leakedSecret != "" {
		t.Fatalf("WS telemetry leaked secret: %s", capCookie.leakedSecret)
	}
	if !capCookie.sawSession || !capCookie.sawStep || !capCookie.sawFrameMeta || !capCookie.sawBinaryJPEG || !capCookie.sawCompleted || !capCookie.gotClose1000 {
		t.Fatalf("WS stream missing events: session=%v step=%v frameMeta=%v binaryJPEG=%v completed=%v close1000=%v",
			capCookie.sawSession, capCookie.sawStep, capCookie.sawFrameMeta, capCookie.sawBinaryJPEG, capCookie.sawCompleted, capCookie.gotClose1000)
	}
	capCookie.mu.Unlock()

	_ = connBearer.CloseNow()

	// 5. Slow WS consumer backpressure -> 1013 TryAgainLater on dedicated job flood without affecting healthy peers.
	_, _, _, appDTO2 := createApprovedPlanHTTPFixture(t, eh, cookieA, origin, "WS Backpressure Project")
	execRec2 := doAuthRequest(t, eh.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appDTO2.ID+"/execute", `{}`, cookieA, origin)
	if execRec2.Code != http.StatusAccepted {
		t.Fatalf("execute2 status = %d", execRec2.Code)
	}
	var queued2 handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(execRec2.Body.Bytes(), &queued2)
	wsURL2 := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/executions/" + queued2.ExecutionID + "/live"

	slowConn, _, err := websocket.Dial(ctx, wsURL2, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + bearerA}},
	})
	if err != nil {
		t.Fatalf("slowConn dial failed: %v", err)
	}
	defer func() { _ = slowConn.CloseNow() }()
	_, _ = readWSMessage(slowConn)
	_, _ = readWSMessage(slowConn)

	// Tight unpaced burst of 400 metric messages (> buffer 64 + drop threshold 128) triggers backpressure close 1013.
	for i := 0; i < 400; i++ {
		broker.PublishMetric(execution.BrokerMetricPayload{
			ExecutionID: queued2.ExecutionID,
			Passed:      i,
			DurationMs:  int64(i * 10),
			Timestamp:   time.Now().UTC(),
		})
	}
	sawBackpressureClose := false
	slowDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(slowDeadline) {
		rCtx, rCancel := context.WithTimeout(ctx, 500*time.Millisecond)
		_, _, sErr := slowConn.Read(rCtx)
		rCancel()
		if sErr != nil && websocket.CloseStatus(sErr) == websocket.StatusTryAgainLater {
			sawBackpressureClose = true
			break
		}
	}
	if !sawBackpressureClose {
		t.Fatalf("expected slow consumer WebSocket to close with 1013 TryAgainLater")
	}

	// 6. Post-terminal /live connect must return 409 pre-upgrade.
	_, termResp, termErr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + bearerA}},
	})
	if termErr == nil || termResp == nil || termResp.StatusCode != http.StatusConflict {
		t.Fatalf("terminal /live dial err=%v resp=%v, want 409", termErr, termResp)
	}

	time.Sleep(100 * time.Millisecond)
	goroutinesAfter := runtime.NumGoroutine()
	if goroutinesAfter > goroutinesBefore+4 {
		t.Fatalf("possible goroutine leak: before=%d after=%d", goroutinesBefore, goroutinesAfter)
	}
}

func TestExecutionStepsAPIOrderingFilteringAndAuthzIntegration(t *testing.T) {
	ih := setupIngestHTTPTest(t, 1024*1024)
	ctx := context.Background()
	origin := "http://127.0.0.1:5173"

	credA := randomAuthCredential(t, "steps-owner-a")
	userA, err := ih.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "steps-owner-a@sentriq.local",
		FullName: "Steps Owner A",
		Password: credA,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser(A): %v", err)
	}
	cookieA, _ := loginStreamingUser(t, ih.authTestHarness, "steps-owner-a@sentriq.local", credA, origin)
	_, cookieB := seedAndLoginQAUser(t, ih.authTestHarness, "steps-owner-b@sentriq.local", "Steps Owner B", false, userA.ID)

	proj := createTestProject(t, ih.authTestHarness, cookieA, "Steps API Project")
	tgtRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/projects/"+proj.ID+"/targets", `{
		"target_type": "web_url",
		"name": "Steps Target",
		"web_url": "https://exec-target.example.com",
		"authorization_status": "declared_authorized",
		"authorization_note": "Authorized for E5-T03-D steps tests",
		"is_private_lab": false,
		"private_lab_endpoints": []
	}`, cookieA, origin)
	if tgtRec.Code != http.StatusCreated {
		t.Fatalf("create target status = %d; body=%s", tgtRec.Code, tgtRec.Body.String())
	}
	var tgtDTO handlers.ProjectTargetDTO
	_ = json.Unmarshal(tgtRec.Body.Bytes(), &tgtDTO)

	createApprovedCase := func(title string) handlers.TestCaseDetailDTO {
		tcRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/projects/"+proj.ID+"/test-cases", fmt.Sprintf(`{
			"target_id": %q,
			"classification": "Positive",
			"title": %q,
			"objective": "Verify flow",
			"source_type": "manual",
			"priority": "High",
			"steps": [{"action": "navigate", "target": "https://exec-target.example.com/login"}],
			"expected_result": "Expected pass"
		}`, tgtDTO.ID, title), cookieA, origin)
		if tcRec.Code != http.StatusCreated {
			t.Fatalf("create test case status = %d; body=%s", tcRec.Code, tcRec.Body.String())
		}
		var tcDTO handlers.TestCaseDetailDTO
		_ = json.Unmarshal(tcRec.Body.Bytes(), &tcDTO)
		revRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/test-cases/"+tcDTO.ID+"/review", `{"decision":"approved","review_note":"LGTM"}`, cookieA, origin)
		if revRec.Code != http.StatusOK {
			t.Fatalf("review status = %d; body=%s", revRec.Code, revRec.Body.String())
		}
		return tcDTO
	}
	tc1DTO := createApprovedCase("Login happy path")
	tc2DTO := createApprovedCase("Dashboard check")
	tc1ID, tc2ID := tc1DTO.ID, tc2DTO.ID

	planRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/projects/"+proj.ID+"/automation/plans", fmt.Sprintf(`{
		"target_id": %q,
		"title": "Steps Smoke",
		"scan_mode": "functional",
		"parameters": {"timeout_seconds": 300},
		"test_case_ids": [%q, %q],
		"status": "ready"
	}`, tgtDTO.ID, tc1ID, tc2ID), cookieA, origin)
	if planRec.Code != http.StatusCreated {
		t.Fatalf("create plan status = %d; body=%s", planRec.Code, planRec.Body.String())
	}
	var planDTO handlers.TestPlanDetailDTO
	_ = json.Unmarshal(planRec.Body.Bytes(), &planDTO)

	reqAppRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/test-plans/"+planDTO.ID+"/approvals", "", cookieA, origin)
	if reqAppRec.Code != http.StatusCreated {
		t.Fatalf("request approval status = %d; body=%s", reqAppRec.Code, reqAppRec.Body.String())
	}
	var pendingApp handlers.ApprovalDTO
	_ = json.Unmarshal(reqAppRec.Body.Bytes(), &pendingApp)

	aprRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/approvals/"+pendingApp.ID+"/approve", fmt.Sprintf(`{
		"expected_plan_hash": %q,
		"decision_note": "Approved for Steps API tests"
	}`, pendingApp.PlanHash), cookieA, origin)
	if aprRec.Code != http.StatusOK {
		t.Fatalf("approve status = %d; body=%s", aprRec.Code, aprRec.Body.String())
	}
	var appDTO handlers.ApprovalDTO
	_ = json.Unmarshal(aprRec.Body.Bytes(), &appDTO)
	_ = userA

	execRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appDTO.ID+"/execute", `{}`, cookieA, origin)
	if execRec.Code != http.StatusAccepted {
		t.Fatalf("execute status = %d; body=%s", execRec.Code, execRec.Body.String())
	}
	var queued handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(execRec.Body.Bytes(), &queued)

	// 1. Security & validation checks before steps exist.
	unauthRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+queued.ExecutionID+"/steps", "", nil, "")
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth steps status = %d, want 401", unauthRec.Code)
	}
	badUUIDRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/not-uuid/steps", "", cookieA, origin)
	if badUUIDRec.Code != http.StatusBadRequest {
		t.Fatalf("bad uuid steps status = %d, want 400", badUUIDRec.Code)
	}
	badFilterRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+queued.ExecutionID+"/steps?test_case_id=bad", "", cookieA, origin)
	if badFilterRec.Code != http.StatusBadRequest {
		t.Fatalf("bad test_case_id filter status = %d, want 400", badFilterRec.Code)
	}
	crossRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+queued.ExecutionID+"/steps", "", cookieB, origin)
	if crossRec.Code != http.StatusForbidden {
		t.Fatalf("cross-user steps status = %d, want 403", crossRec.Code)
	}
	notFoundRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/99999999-9999-4999-8999-999999999999/steps", "", cookieA, origin)
	if notFoundRec.Code != http.StatusNotFound {
		t.Fatalf("unknown execution steps status = %d, want 404", notFoundRec.Code)
	}

	emptyRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+queued.ExecutionID+"/steps", "", cookieA, origin)
	if emptyRec.Code != http.StatusOK {
		t.Fatalf("empty steps status = %d; body=%s", emptyRec.Code, emptyRec.Body.String())
	}
	var emptyDTO handlers.ExecutionStepsResponseDTO
	if err := json.Unmarshal(emptyRec.Body.Bytes(), &emptyDTO); err != nil {
		t.Fatalf("decode empty steps: %v", err)
	}
	if emptyDTO.BrowserSession != nil || len(emptyDTO.Items) != 0 {
		t.Fatalf("expected empty steps + null browser_session, got: %+v", emptyDTO)
	}

	// 2. Claim job, upload evidence + submit worker result via HTTP ingestion endpoints.
	job, claimed, err := ih.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-steps"})
	if err != nil || !claimed {
		t.Fatalf("ClaimNextJob: claimed=%v err=%v", claimed, err)
	}
	if _, err := ih.execSvc.Transition(ctx, job.ID, execution.StatusRunning, execution.TransitionOptions{}); err != nil {
		t.Fatalf("Transition(Running): %v", err)
	}
	if _, err := ih.execSvc.EnsureBrowserSession(ctx, job.ID, execution.BrowserSessionInput{
		BrowserName:    "chromium",
		BrowserVersion: "132.0.1",
		Viewport:       "1280x720",
	}); err != nil {
		t.Fatalf("EnsureBrowserSession: %v", err)
	}

	minted, err := ih.workerIssuer.Mint(execution.WorkerTokenMintInput{
		ExecutionID:      job.ID,
		WorkerID:         "w-steps",
		AttemptNumber:    job.AttemptNumber,
		VerifiedPlanHash: job.VerifiedPlanHash,
		TTL:              5 * time.Minute,
	}, ih.now())
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}

	jpegBytes := makeValidTestJPEG(t, 16, 16, 80)
	upRec := doWorkerMultipartUpload(t, ih.router, job.ID, minted.Token, evidence.TypeScreenshot, "screenshots/step-2.jpg", "image/jpeg", sha256HexBytes(jpegBytes), "step-2.jpg", jpegBytes)
	if upRec.Code != http.StatusCreated {
		t.Fatalf("upload screenshot status = %d; body=%s", upRec.Code, upRec.Body.String())
	}

	resultBody := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Passed",
		"duration_ms": 300,
		"metrics": {"passed": 2, "failed": 0},
		"items": [
			{
				"test_case_id": %q,
				"scenario_code": %q,
				"status": "PASS",
				"actual_result": "Logged in cleanly",
				"expected_result": "Expected pass",
				"assertion_summary": {"passed": 1},
				"browser_version": "chromium 132",
				"os_environment": "linux",
				"duration_ms": 150,
				"steps": [
					{"step_index": 2, "action": "click", "target_locator": "#submit", "status": "PASS", "actual_output": "clicked", "screenshot_relative_path": "screenshots/step-2.jpg", "duration_ms": 60},
					{"step_index": 1, "action": "goto", "target_locator": "/login", "status": "PASS", "actual_output": "loaded", "duration_ms": 40}
				]
			},
			{
				"test_case_id": %q,
				"scenario_code": %q,
				"status": "PASS",
				"actual_result": "Dashboard visible",
				"expected_result": "Expected pass",
				"assertion_summary": {"passed": 1},
				"browser_version": "chromium 132",
				"os_environment": "linux",
				"duration_ms": 100,
				"steps": [
					{"step_index": 1, "action": "assert_text", "target_locator": "h1", "status": "PASS", "actual_output": "Welcome", "duration_ms": 20}
				]
			}
		],
		"artifacts": [
			{"evidence_type": "screenshot", "relative_path": "screenshots/step-2.jpg", "mime_type": "image/jpeg"}
		]
	}`, job.ID, tc1ID, tc1DTO.TestCaseCode, tc2ID, tc2DTO.TestCaseCode)

	resRec := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+job.ID+"/result", resultBody, minted.Token)
	if resRec.Code != http.StatusOK {
		t.Fatalf("ingest result status = %d; body=%s", resRec.Code, resRec.Body.String())
	}
	_, _, _ = ih.execSvc.CloseBrowserSession(ctx, job.ID)

	// 3. Query GET /steps and verify deterministic ordering, metadata, screenshot_evidence_id, and NO storage_path leak.
	stepsRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+queued.ExecutionID+"/steps", "", cookieA, origin)
	if stepsRec.Code != http.StatusOK {
		t.Fatalf("GET /steps status = %d; body=%s", stepsRec.Code, stepsRec.Body.String())
	}
	if strings.Contains(stepsRec.Body.String(), "storage_path") || strings.Contains(stepsRec.Body.String(), ih.evRoot) {
		t.Fatalf("GET /steps leaked internal storage path: %s", stepsRec.Body.String())
	}

	var gotSteps handlers.ExecutionStepsResponseDTO
	if err := json.Unmarshal(stepsRec.Body.Bytes(), &gotSteps); err != nil {
		t.Fatalf("decode steps: %v", err)
	}
	if gotSteps.BrowserSession == nil || gotSteps.BrowserSession.StreamStatus != "closed" {
		t.Fatalf("expected closed browser_session metadata, got: %+v", gotSteps.BrowserSession)
	}
	if len(gotSteps.Items) != 2 {
		t.Fatalf("items len = %d, want 2", len(gotSteps.Items))
	}
	var tc1Steps []handlers.ExecutionStepResultDTO
	for _, item := range gotSteps.Items {
		if item.TestCaseID == tc1ID {
			if item.TestCaseCode == nil || *item.TestCaseCode != tc1DTO.TestCaseCode {
				t.Fatalf("expected test_case_code %s, got: %v", tc1DTO.TestCaseCode, item.TestCaseCode)
			}
			tc1Steps = item.Steps
		}
	}
	if len(tc1Steps) != 2 || tc1Steps[0].StepIndex != 1 || tc1Steps[1].StepIndex != 2 {
		t.Fatalf("steps not ordered deterministically: %+v", tc1Steps)
	}
	if tc1Steps[1].ScreenshotEvidenceID == nil || *tc1Steps[1].ScreenshotEvidenceID == "" {
		t.Fatalf("expected screenshot_evidence_id linked on step 2, got nil")
	}

	// 4. Filter by ?test_case_id=tc2ID returns only tc2.
	filteredRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+queued.ExecutionID+"/steps?test_case_id="+tc2ID, "", cookieA, origin)
	if filteredRec.Code != http.StatusOK {
		t.Fatalf("filtered /steps status = %d", filteredRec.Code)
	}
	var filteredDTO handlers.ExecutionStepsResponseDTO
	_ = json.Unmarshal(filteredRec.Body.Bytes(), &filteredDTO)
	if len(filteredDTO.Items) != 1 || filteredDTO.Items[0].TestCaseID != tc2ID {
		t.Fatalf("expected 1 filtered item for %s, got: %+v", tc2ID, filteredDTO.Items)
	}
}

func TestExecutionStreamingRealDockerDummyWorkerE2E(t *testing.T) {
	if os.Getenv("SENTRIQ_SKIP_DOCKER_TESTS") == "1" {
		t.Skip("SENTRIQ_SKIP_DOCKER_TESTS=1")
	}
	ih := setupIngestHTTPTest(t, 1024*1024)
	ownerScope, err := internalruntime.ResolveDBScopeFromSQL(context.Background(), ih.db, "")
	if err != nil {
		t.Fatalf("ResolveDBScopeFromSQL: %v", err)
	}
	ownerInst, err := internalruntime.GenerateInstanceID("mgr-stream")
	if err != nil {
		t.Fatalf("GenerateInstanceID: %v", err)
	}
	rt, err := internalruntime.NewDockerRuntime(internalruntime.DockerRuntimeConfig{
		AllowedInternalNetwork: internalruntime.DefaultWorkerInternalNetwork,
		OwnerDBScope:           ownerScope,
		OwnerInstanceID:        ownerInst,
	})
	if err != nil {
		t.Skipf("NewDockerRuntime unavailable: %v", err)
	}
	pingCtx, pingCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer pingCancel()
	if err := rt.Ping(pingCtx); err != nil {
		_ = rt.Close()
		t.Skipf("Docker daemon ping unavailable: %v", err)
	}
	defer func() { _ = rt.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	origin := "http://127.0.0.1:5173"

	credA := randomAuthCredential(t, "e2e-stream-owner")
	userA, err := ih.provSvc.SeedFirstUser(ctx, user.ProvisionInput{
		Email:    "e2e-stream@sentriq.local",
		FullName: "E2E Stream Owner",
		Password: credA,
	})
	if err != nil {
		t.Fatalf("SeedFirstUser: %v", err)
	}
	cookieA, bearerA := loginStreamingUser(t, ih.authTestHarness, "e2e-stream@sentriq.local", credA, origin)
	_, _, _, appDTO := createApprovedPlanHTTPFixture(t, ih.execHTTPHarness, cookieA, origin, "Docker Stream E2E Project")
	_ = userA

	execRec := doAuthRequest(t, ih.authTestHarness, http.MethodPost, "/api/v1/approvals/"+appDTO.ID+"/execute", `{}`, cookieA, origin)
	if execRec.Code != http.StatusAccepted {
		t.Fatalf("execute status = %d; body=%s", execRec.Code, execRec.Body.String())
	}
	var queued handlers.ExecutionQueuedResponseDTO
	_ = json.Unmarshal(execRec.Body.Bytes(), &queued)

	srv := httptest.NewServer(ih.router)
	defer srv.Close()

	// Connect SSE AND WebSocket live before starting Docker container.
	sseReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/executions/"+queued.ExecutionID+"/events", nil)
	sseReq.AddCookie(cookieA)
	sseResp, err := (&http.Client{}).Do(sseReq)
	if err != nil {
		t.Fatalf("SSE connect: %v", err)
	}
	defer func() { _ = sseResp.Body.Close() }()
	sseFrames, _ := startSSEReader(sseResp)

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/executions/" + queued.ExecutionID + "/live"
	wsConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + bearerA}},
	})
	if err != nil {
		t.Fatalf("WS dial: %v", err)
	}
	defer func() { _ = wsConn.CloseNow() }()

	var wsMu sync.Mutex
	var wsSawLog, wsSawJPEG, wsSawCompleted, wsClosed1000 bool
	var wsLeaked string
	wsDone := make(chan struct{})
	go func() {
		defer close(wsDone)
		for {
			mt, raw, rErr := wsConn.Read(ctx)
			if rErr != nil {
				wsMu.Lock()
				if websocket.CloseStatus(rErr) == websocket.StatusNormalClosure {
					wsClosed1000 = true
				}
				wsMu.Unlock()
				return
			}
			if mt == websocket.MessageBinary {
				if len(raw) > 4 && raw[0] == 0xFF && raw[1] == 0xD8 {
					wsMu.Lock()
					wsSawJPEG = true
					wsMu.Unlock()
				}
				continue
			}
			txt := string(raw)
			wsMu.Lock()
			if strings.Contains(txt, "container-secret-abc") {
				wsLeaked = txt
			}
			if strings.Contains(txt, "navigating target cleanly") {
				wsSawLog = true
			}
			if strings.Contains(txt, `"type":"completed"`) {
				wsSawCompleted = true
			}
			wsMu.Unlock()
		}
	}()

	// Claim & start job, launch real Docker container on isolated internal network emitting redacted stdout/stderr.
	job, claimed, err := ih.execSvc.ClaimNextJob(ctx, execution.ClaimRequest{WorkerID: "w-docker-e2e"})
	if err != nil || !claimed {
		t.Fatalf("ClaimNextJob: claimed=%v err=%v", claimed, err)
	}
	frozenCases, err := execution.ValidateFrozenTestCases(job.FrozenTestCases)
	if err != nil || len(frozenCases) != 1 {
		t.Fatalf("ValidateFrozenTestCases: err=%v len=%d", err, len(frozenCases))
	}
	tcID := frozenCases[0].ID
	tcCode := frozenCases[0].TestCaseCode
	if _, err := ih.execSvc.Transition(ctx, job.ID, execution.StatusRunning, execution.TransitionOptions{}); err != nil {
		t.Fatalf("Transition(Running): %v", err)
	}

	var randSuffix [4]byte
	_, _ = rand.Read(randSuffix[:])
	execNet, err := rt.CreateIsolatedExecNetwork(ctx, job.ID, job.AttemptNumber)
	if err != nil {
		t.Fatalf("CreateIsolatedExecNetwork: %v", err)
	}
	defer func() {
		cCtx, cCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cCancel()
		_ = rt.RemoveIsolatedExecNetwork(cCtx, execNet.Name)
	}()

	containerName := "sentriq-e2e-stream-" + hex.EncodeToString(randSuffix[:])
	spec := internalruntime.ContainerSpec{
		Name:       containerName,
		Image:      streamingTestAlpineImage,
		WorkingDir: "/work",
		Command: []string{
			"/bin/sh", "-c",
			`echo "worker booting Authorization: Bearer container-secret-abc" && echo "navigating target cleanly" >&2 && sleep 0.2`,
		},
		Labels: internalruntime.LabelSpec{
			ExecutionID:   job.ID,
			WorkerID:      "w-docker-e2e",
			AttemptNumber: job.AttemptNumber,
			WorkerType:    "playwright",
			DBScope:       ownerScope,
			InstanceID:    ownerInst,
		},
		Security:  internalruntime.DefaultSecurityConfig(execNet.Name),
		Resources: internalruntime.DefaultResourcePolicy(),
		Tmpfs:     []internalruntime.TmpfsMount{{Target: "/tmp", SizeMB: 16}},
	}
	handle, err := rt.CreateContainer(ctx, spec)
	if err != nil {
		t.Fatalf("CreateContainer: %v", err)
	}
	defer func() {
		cCtx, cCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cCancel()
		_ = rt.RemoveContainer(cCtx, handle.ID, internalruntime.RemoveOptions{
			ForceAfterStopTimeout: true,
			GracefulTimeout:       time.Second,
		})
	}()

	if err := rt.StartContainer(ctx, handle.ID); err != nil {
		t.Fatalf("StartContainer: %v", err)
	}

	var logWG sync.WaitGroup
	logWG.Add(1)
	go func() {
		defer logWG.Done()
		_ = rt.StreamContainerLogs(ctx, handle.ID, internalruntime.LogStreamOptions{
			Follow: true,
			Tail:   "all",
		}, func(line internalruntime.ContainerLogLine) {
			ih.execSvc.EventBroker().PublishLog(job.ID, line.Stream, "info", line.Line, line.Timestamp)
		})
	}()

	waitRes, err := rt.WaitContainer(ctx, handle.ID)
	if err != nil || waitRes.ExitCode != 0 {
		t.Fatalf("WaitContainer err=%v exitCode=%d", err, waitRes.ExitCode)
	}
	logWG.Wait()

	if _, err := ih.execSvc.EnsureBrowserSession(ctx, job.ID, execution.BrowserSessionInput{
		BrowserName:    "chromium",
		BrowserVersion: "132.0",
		Viewport:       "1280x720",
	}); err != nil {
		t.Fatalf("EnsureBrowserSession: %v", err)
	}
	_, _ = ih.execSvc.SetBrowserSessionStreaming(ctx, job.ID)

	jpegBytes := makeValidTestJPEG(t, 48, 48, 200)
	if _, ok := ih.execSvc.EventBroker().PublishLiveFrame(job.ID, jpegBytes, time.Now().UTC()); !ok {
		t.Fatalf("PublishLiveFrame failed")
	}
	// Yield briefly so live WebSocket relay delivers the pre-terminal binary frame before result ingestion closes frameCh.
	time.Sleep(30 * time.Millisecond)

	minted, err := ih.workerIssuer.Mint(execution.WorkerTokenMintInput{
		ExecutionID:      job.ID,
		WorkerID:         "w-docker-e2e",
		AttemptNumber:    job.AttemptNumber,
		VerifiedPlanHash: job.VerifiedPlanHash,
		TTL:              5 * time.Minute,
	}, ih.now())
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}

	upRec := doWorkerMultipartUpload(t, ih.router, job.ID, minted.Token, evidence.TypeScreenshot, "screenshots/e2e.jpg", "image/jpeg", sha256HexBytes(jpegBytes), "e2e.jpg", jpegBytes)
	if upRec.Code != http.StatusCreated {
		t.Fatalf("upload screenshot status = %d; body=%s", upRec.Code, upRec.Body.String())
	}

	resBody := fmt.Sprintf(`{
		"schema_version": "1.0",
		"execution_id": %q,
		"outcome": "Passed",
		"duration_ms": 250,
		"metrics": {"passed": 1},
		"items": [{
			"test_case_id": %q,
			"scenario_code": %q,
			"status": "PASS",
			"actual_result": "Real Docker E2E ok",
			"expected_result": "Confirmation displayed",
			"assertion_summary": {"passed": 1},
			"browser_version": "chromium 132",
			"os_environment": "linux",
			"duration_ms": 200,
			"steps": [{
				"step_index": 1,
				"action": "goto",
				"target_locator": "/",
				"status": "PASS",
				"actual_output": "loaded",
				"screenshot_relative_path": "screenshots/e2e.jpg",
				"duration_ms": 200
			}]
		}],
		"artifacts": [
			{"evidence_type": "screenshot", "relative_path": "screenshots/e2e.jpg", "mime_type": "image/jpeg"}
		]
	}`, job.ID, tcID, tcCode)

	resRec := doWorkerJSONRequest(t, ih.router, "/api/v1/internal/executions/"+job.ID+"/result", resBody, minted.Token)
	if resRec.Code != http.StatusOK {
		t.Fatalf("ingest result status = %d; body=%s", resRec.Code, resRec.Body.String())
	}
	_, _, _ = ih.execSvc.CloseBrowserSession(ctx, job.ID)

	// Verify SSE observed real container log (redacted!) and completed.
	var sseSawLog, sseSawCompleted bool
	for !sseSawCompleted {
		select {
		case fr, ok := <-sseFrames:
			if !ok {
				t.Fatalf("SSE ended before completed (sawLog=%v)", sseSawLog)
			}
			if strings.Contains(fr.Data, "container-secret-abc") {
				t.Fatalf("SSE leaked container secret: %s", fr.Data)
			}
			if fr.Event == "log" && strings.Contains(fr.Data, "navigating target cleanly") {
				sseSawLog = true
			}
			if fr.Event == "completed" {
				sseSawCompleted = true
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting SSE events in E2E (sawLog=%v)", sseSawLog)
		}
	}
	if !sseSawLog || !sseSawCompleted {
		t.Fatalf("SSE missing log/completed: log=%v completed=%v", sseSawLog, sseSawCompleted)
	}

	<-wsDone
	wsMu.Lock()
	if wsLeaked != "" {
		t.Fatalf("WS leaked container secret: %s", wsLeaked)
	}
	if !wsSawLog || !wsSawJPEG || !wsSawCompleted || !wsClosed1000 {
		t.Fatalf("WS E2E incomplete: log=%v jpeg=%v completed=%v close1000=%v", wsSawLog, wsSawJPEG, wsSawCompleted, wsClosed1000)
	}
	wsMu.Unlock()

	// Verify GET /steps returns persisted session + ordered step + screenshot_evidence_id.
	stepsRec := doAuthRequest(t, ih.authTestHarness, http.MethodGet, "/api/v1/executions/"+queued.ExecutionID+"/steps", "", cookieA, origin)
	if stepsRec.Code != http.StatusOK {
		t.Fatalf("GET /steps E2E status = %d; body=%s", stepsRec.Code, stepsRec.Body.String())
	}
	var stepsResp handlers.ExecutionStepsResponseDTO
	_ = json.Unmarshal(stepsRec.Body.Bytes(), &stepsResp)
	if stepsResp.Status != execution.StatusCompleted || stepsResp.BrowserSession == nil || len(stepsResp.Items) != 1 || len(stepsResp.Items[0].Steps) != 1 {
		t.Fatalf("unexpected E2E steps response: %+v", stepsResp)
	}
}
