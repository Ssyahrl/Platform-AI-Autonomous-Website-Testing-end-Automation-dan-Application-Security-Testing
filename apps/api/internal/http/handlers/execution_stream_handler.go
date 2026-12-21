package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"

	"github.com/sentriq/sentriq/apps/api/internal/execution"
	"github.com/sentriq/sentriq/apps/api/internal/http/httpx"
	"github.com/sentriq/sentriq/apps/api/internal/http/middleware"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	wsReadLimitBytes             = 4096
	wsDefaultPingInterval        = 15 * time.Second
	wsBackpressureDropThreshold  = uint64(128)
	wsBackpressureCheckFrequency = 250 * time.Millisecond
)

var sseLastEventIDRegex = regexp.MustCompile(`^[0-9]+$`)

type sseStatusPayload struct {
	ExecutionID      string              `json:"execution_id"`
	SequenceID       uint64              `json:"sequence_id,omitempty"`
	Status           string              `json:"status"`
	Phase            *string             `json:"phase,omitempty"`
	ReplayMode       string              `json:"replay_mode"`
	Execution        ExecutionJobDTO     `json:"execution"`
	Result           *ExecutionResultDTO `json:"result,omitempty"`
	ObservedAt       string              `json:"observed_at"`
	StreamTerminated bool                `json:"stream_terminated"`
}

type sseLogPayload struct {
	ExecutionID string `json:"execution_id"`
	SequenceID  uint64 `json:"sequence_id"`
	Stream      string `json:"stream"`
	Level       string `json:"level"`
	Message     string `json:"message"`
	Timestamp   string `json:"timestamp"`
}

type sseMetricPayload struct {
	ExecutionID   string `json:"execution_id"`
	SequenceID    uint64 `json:"sequence_id"`
	Passed        int    `json:"passed"`
	Failed        int    `json:"failed"`
	Skipped       int    `json:"skipped"`
	Error         int    `json:"error"`
	FindingsCount int    `json:"findings_count"`
	DurationMs    int64  `json:"duration_ms"`
	Timestamp     string `json:"timestamp"`
}

type sseHeartbeatPayload struct {
	ExecutionID string  `json:"execution_id"`
	Status      string  `json:"status"`
	Phase       *string `json:"phase,omitempty"`
	Message     *string `json:"message,omitempty"`
	Timestamp   string  `json:"timestamp"`
}

// BrowserSessionDTO matches OpenAPI BrowserSession.
type BrowserSessionDTO struct {
	ID             string  `json:"id"`
	ExecutionJobID string  `json:"execution_job_id"`
	BrowserName    string  `json:"browser_name"`
	BrowserVersion string  `json:"browser_version"`
	Viewport       string  `json:"viewport"`
	StreamStatus   string  `json:"stream_status"`
	FramesEmitted  int64   `json:"frames_emitted"`
	LastFrameAt    *string `json:"last_frame_at"`
	CreatedAt      string  `json:"created_at"`
	ClosedAt       *string `json:"closed_at"`
}

// ExecutionStepResultDTO matches OpenAPI ExecutionStepResult without exposing internal storage paths.
type ExecutionStepResultDTO struct {
	ID                   string  `json:"id"`
	ProjectID            string  `json:"project_id"`
	TestCaseExecutionID  string  `json:"test_case_execution_id"`
	StepIndex            int     `json:"step_index"`
	Action               string  `json:"action"`
	TargetLocator        string  `json:"target_locator"`
	Status               string  `json:"status"`
	ActualOutput         string  `json:"actual_output"`
	ErrorMessage         *string `json:"error_message"`
	ScreenshotEvidenceID *string `json:"screenshot_evidence_id"`
	DurationMs           int64   `json:"duration_ms"`
	ExecutedAt           string  `json:"executed_at"`
}

// TestCaseExecutionWithStepsDTO matches OpenAPI TestCaseExecutionWithSteps.
type TestCaseExecutionWithStepsDTO struct {
	ID               string                   `json:"id"`
	ProjectID        string                   `json:"project_id"`
	ExecutionJobID   string                   `json:"execution_job_id"`
	TestCaseID       string                   `json:"test_case_id"`
	TestCaseCode     *string                  `json:"test_case_code"`
	TestCaseTitle    *string                  `json:"test_case_title"`
	Status           string                   `json:"status"`
	ActualResult     string                   `json:"actual_result"`
	ExpectedResult   string                   `json:"expected_result"`
	AssertionSummary json.RawMessage          `json:"assertion_summary"`
	BrowserVersion   string                   `json:"browser_version"`
	OSEnvironment    string                   `json:"os_environment"`
	DurationMs       int64                    `json:"duration_ms"`
	TriggeredBy      string                   `json:"triggered_by"`
	StartedAt        *string                  `json:"started_at"`
	FinishedAt       *string                  `json:"finished_at"`
	CreatedAt        string                   `json:"created_at"`
	Steps            []ExecutionStepResultDTO `json:"steps"`
}

// ExecutionStepsResponseDTO matches OpenAPI ExecutionStepsResponse.
type ExecutionStepsResponseDTO struct {
	ExecutionID    string                          `json:"execution_id"`
	Status         string                          `json:"status"`
	BrowserSession *BrowserSessionDTO              `json:"browser_session"`
	Items          []TestCaseExecutionWithStepsDTO `json:"items"`
}

// LiveStreamStepTelemetryDTO matches OpenAPI LiveStreamStepTelemetry.
type LiveStreamStepTelemetryDTO struct {
	TestCaseID    string  `json:"test_case_id"`
	StepIndex     int     `json:"step_index"`
	Action        string  `json:"action"`
	TargetLocator string  `json:"target_locator"`
	Status        string  `json:"status"`
	ActualOutput  string  `json:"actual_output"`
	ErrorMessage  *string `json:"error_message"`
	DurationMs    int64   `json:"duration_ms"`
	Timestamp     string  `json:"timestamp"`
}

// LiveStreamErrorDTO matches OpenAPI LiveStreamServerMessage.error.
type LiveStreamErrorDTO struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// LiveStreamServerMessageDTO matches OpenAPI LiveStreamServerMessage.
type LiveStreamServerMessageDTO struct {
	Type             string                      `json:"type"`
	ExecutionID      string                      `json:"execution_id"`
	SequenceID       *uint64                     `json:"sequence_id,omitempty"`
	ReplayMode       *string                     `json:"replay_mode,omitempty"`
	Execution        *ExecutionJobDTO            `json:"execution,omitempty"`
	BrowserSession   *BrowserSessionDTO          `json:"browser_session,omitempty"`
	HasSessionField  bool                        `json:"-"`
	Step             *LiveStreamStepTelemetryDTO `json:"step,omitempty"`
	Log              *sseLogPayload              `json:"log,omitempty"`
	Metric           *sseMetricPayload           `json:"metric,omitempty"`
	FrameSequence    *uint64                     `json:"frame_sequence,omitempty"`
	FrameTimestamp   *string                     `json:"frame_timestamp,omitempty"`
	StreamTerminated *bool                       `json:"stream_terminated,omitempty"`
	Error            *LiveStreamErrorDTO         `json:"error,omitempty"`
	Timestamp        string                      `json:"timestamp"`
}

// MarshalJSON preserves explicit `"browser_session": null` on `type: "session"` messages while
// omitting `browser_session` on unrelated message types.
func (m LiveStreamServerMessageDTO) MarshalJSON() ([]byte, error) {
	type rawMsg struct {
		Type             string                      `json:"type"`
		ExecutionID      string                      `json:"execution_id"`
		SequenceID       *uint64                     `json:"sequence_id,omitempty"`
		ReplayMode       *string                     `json:"replay_mode,omitempty"`
		Execution        *ExecutionJobDTO            `json:"execution,omitempty"`
		Step             *LiveStreamStepTelemetryDTO `json:"step,omitempty"`
		Log              *sseLogPayload              `json:"log,omitempty"`
		Metric           *sseMetricPayload           `json:"metric,omitempty"`
		FrameSequence    *uint64                     `json:"frame_sequence,omitempty"`
		FrameTimestamp   *string                     `json:"frame_timestamp,omitempty"`
		StreamTerminated *bool                       `json:"stream_terminated,omitempty"`
		Error            *LiveStreamErrorDTO         `json:"error,omitempty"`
		Timestamp        string                      `json:"timestamp"`
	}
	type rawSessionMsg struct {
		rawMsg
		BrowserSession *BrowserSessionDTO `json:"browser_session"`
	}
	base := rawMsg{
		Type:             m.Type,
		ExecutionID:      m.ExecutionID,
		SequenceID:       m.SequenceID,
		ReplayMode:       m.ReplayMode,
		Execution:        m.Execution,
		Step:             m.Step,
		Log:              m.Log,
		Metric:           m.Metric,
		FrameSequence:    m.FrameSequence,
		FrameTimestamp:   m.FrameTimestamp,
		StreamTerminated: m.StreamTerminated,
		Error:            m.Error,
		Timestamp:        m.Timestamp,
	}
	if m.HasSessionField {
		return json.Marshal(rawSessionMsg{
			rawMsg:         base,
			BrowserSession: m.BrowserSession,
		})
	}
	return json.Marshal(base)
}

// HandleEvents serves GET /api/v1/executions/{executionId}/events backed by EventBroker
// with Subscribe-before-Snapshot reconciliation, strict Last-Event-ID validation, zero 1s DB
// polling, redacted log/metric/heartbeat forwarding, and overflow snapshot resync.
func (h *ExecutionHandler) HandleEvents(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.execSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Execution service unavailable", nil)
		return
	}

	rawLastEventID := strings.TrimSpace(r.Header.Get("Last-Event-ID"))
	if rawLastEventID != "" && !sseLastEventIDRegex.MatchString(rawLastEventID) {
		httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Header 'Last-Event-ID' must be a non-negative integer sequence ID", nil)
		return
	}

	execID := chi.URLParam(r, "executionId")
	broker := h.execSvc.EventBroker()
	if broker == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Execution event broker unavailable", nil)
		return
	}

	// Subscribe BEFORE loading PostgreSQL snapshot so concurrent transitions committing
	// around GetDetail are never dropped between DB read and stream attachment.
	sub, err := broker.Subscribe(r.Context(), execID, rawLastEventID)
	if err != nil {
		h.writeServiceError(w, r, "execution_events_subscribe_failed", err)
		return
	}

	detail, err := h.execSvc.GetDetail(r.Context(), u.ID, execID)
	if err != nil {
		sub.Close()
		h.writeServiceError(w, r, "execution_events_failed_internal", err)
		return
	}
	defer sub.Close()

	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		h.logger.Warn("execution_sse_clear_write_deadline_failed",
			slog.String("request_id", chimw.GetReqID(r.Context())),
			slog.String("execution_id", execID),
			slog.Any("error", err),
		)
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	lastStatus := detail.Job.Status
	lastBrokerSeq := uint64(0)
	pendingDedupeSig := ""
	sentCompleted := false

	emitSnapshot := func(eventName string, d execution.Detail, replayMode string) error {
		jobDTO := toExecutionJobDTO(d.Job)
		var resDTO *ExecutionResultDTO
		if d.Result != nil {
			rCopy := toExecutionResultDTO(*d.Result)
			resDTO = &rCopy
		}
		payload := sseStatusPayload{
			ExecutionID:      jobDTO.ID,
			Status:           jobDTO.Status,
			ReplayMode:       replayMode,
			Execution:        jobDTO,
			Result:           resDTO,
			ObservedAt:       time.Now().UTC().Format(time.RFC3339Nano),
			StreamTerminated: execution.IsTerminal(jobDTO.Status),
		}
		idStr := ""
		if lastBrokerSeq > 0 {
			idStr = strconv.FormatUint(lastBrokerSeq, 10)
		}
		if err := writeSSEEvent(w, idStr, eventName, payload); err != nil {
			return err
		}
		return flushSSE(rc, w)
	}

	emitBrokerEvent := func(ev execution.BrokerEvent, replayMode string) (bool, error) {
		if ev.SequenceID > 0 {
			lastBrokerSeq = ev.SequenceID
		}
		seqIDStr := strconv.FormatUint(ev.SequenceID, 10)

		switch ev.Type {
		case execution.BrokerEventStatus, execution.BrokerEventCompleted:
			if ev.Status == nil {
				return false, nil
			}
			sig := detailStateSignature(execution.Detail{
				Job:    ev.Status.Execution,
				Result: ev.Status.Result,
			})
			if ev.Type == execution.BrokerEventStatus && pendingDedupeSig != "" {
				if sig == pendingDedupeSig && ev.Status.Phase == nil {
					pendingDedupeSig = ""
					return false, nil
				}
				pendingDedupeSig = ""
			}
			lastStatus = ev.Status.Status
			jobDTO := toExecutionJobDTO(ev.Status.Execution)
			var resDTO *ExecutionResultDTO
			if ev.Status.Result != nil {
				rCopy := toExecutionResultDTO(*ev.Status.Result)
				resDTO = &rCopy
			}
			payload := sseStatusPayload{
				ExecutionID:      ev.Status.ExecutionID,
				SequenceID:       ev.SequenceID,
				Status:           ev.Status.Status,
				Phase:            ev.Status.Phase,
				ReplayMode:       replayMode,
				Execution:        jobDTO,
				Result:           resDTO,
				ObservedAt:       ev.Status.ObservedAt.UTC().Format(time.RFC3339Nano),
				StreamTerminated: ev.Status.StreamTerminated,
			}
			if err := writeSSEEvent(w, seqIDStr, ev.Type, payload); err != nil {
				return false, err
			}
			if err := flushSSE(rc, w); err != nil {
				return false, err
			}
			if ev.Type == execution.BrokerEventCompleted {
				sentCompleted = true
			}
			return true, nil

		case execution.BrokerEventLog:
			if ev.Log == nil {
				return false, nil
			}
			payload := sseLogPayload{
				ExecutionID: ev.Log.ExecutionID,
				SequenceID:  ev.SequenceID,
				Stream:      ev.Log.Stream,
				Level:       ev.Log.Level,
				Message:     ev.Log.Message,
				Timestamp:   ev.Log.Timestamp.UTC().Format(time.RFC3339Nano),
			}
			if err := writeSSEEvent(w, seqIDStr, execution.BrokerEventLog, payload); err != nil {
				return false, err
			}
			return true, flushSSE(rc, w)

		case execution.BrokerEventMetric:
			if ev.Metric == nil {
				return false, nil
			}
			payload := sseMetricPayload{
				ExecutionID:   ev.Metric.ExecutionID,
				SequenceID:    ev.SequenceID,
				Passed:        ev.Metric.Passed,
				Failed:        ev.Metric.Failed,
				Skipped:       ev.Metric.Skipped,
				Error:         ev.Metric.Error,
				FindingsCount: ev.Metric.FindingsCount,
				DurationMs:    ev.Metric.DurationMs,
				Timestamp:     ev.Metric.Timestamp.UTC().Format(time.RFC3339Nano),
			}
			if err := writeSSEEvent(w, seqIDStr, execution.BrokerEventMetric, payload); err != nil {
				return false, err
			}
			return true, flushSSE(rc, w)

		case execution.BrokerEventHeartbeat:
			if ev.Heartbeat == nil {
				return false, nil
			}
			lastStatus = ev.Heartbeat.Status
			payload := sseHeartbeatPayload{
				ExecutionID: ev.Heartbeat.ExecutionID,
				Status:      ev.Heartbeat.Status,
				Phase:       ev.Heartbeat.Phase,
				Message:     ev.Heartbeat.Message,
				Timestamp:   ev.Heartbeat.Timestamp.UTC().Format(time.RFC3339Nano),
			}
			if err := writeSSEEvent(w, seqIDStr, execution.BrokerEventHeartbeat, payload); err != nil {
				return false, err
			}
			return true, flushSSE(rc, w)

		default:
			// Execution SSE stream forwards status, completed, log, metric, and heartbeat only.
			return false, nil
		}
	}

	if !sub.SnapshotResyncRequired {
		for _, rev := range sub.Replay {
			if _, err := emitBrokerEvent(rev, execution.ReplayModeIncremental); err != nil {
				return
			}
		}
		if sentCompleted {
			return
		}
		if sub.TerminalAlreadyClosed {
			return
		}
	} else {
		pendingDedupeSig = detailStateSignature(detail)
		if err := emitSnapshot("status", detail, sseReplayModeSnapshot); err != nil {
			return
		}
		if execution.IsTerminal(detail.Job.Status) || sub.TerminalAlreadyClosed {
			_ = emitSnapshot("completed", detail, sseReplayModeSnapshot)
			return
		}
	}

	heartbeatTicker := time.NewTicker(h.sseHeartbeatEvery)
	defer heartbeatTicker.Stop()

	lastDropped := sub.DroppedCount()

	for {
		select {
		case <-r.Context().Done():
			return

		case ev, open := <-sub.Events():
			if !open {
				if !sentCompleted {
					current, gErr := h.execSvc.GetDetail(r.Context(), u.ID, execID)
					if gErr == nil && execution.IsTerminal(current.Job.Status) {
						_ = emitSnapshot("completed", current, sseReplayModeSnapshot)
					}
				}
				return
			}
			if _, err := emitBrokerEvent(ev, execution.ReplayModeIncremental); err != nil {
				return
			}
			if sentCompleted {
				return
			}

		case <-heartbeatTicker.C:
			if currentDropped := sub.DroppedCount(); currentDropped > lastDropped {
				lastDropped = currentDropped
				current, gErr := h.execSvc.GetDetail(r.Context(), u.ID, execID)
				if gErr == nil {
					lastStatus = current.Job.Status
					if err := emitSnapshot("status", current, sseReplayModeSnapshot); err != nil {
						return
					}
					if execution.IsTerminal(current.Job.Status) {
						_ = emitSnapshot("completed", current, sseReplayModeSnapshot)
						return
					}
					continue
				}
			}

			hb := sseHeartbeatPayload{
				ExecutionID: detail.Job.ID,
				Status:      lastStatus,
				Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
			}
			idStr := ""
			if lastBrokerSeq > 0 {
				idStr = strconv.FormatUint(lastBrokerSeq, 10)
			}
			if err := writeSSEEvent(w, idStr, execution.BrokerEventHeartbeat, hb); err != nil {
				return
			}
			if err := flushSSE(rc, w); err != nil {
				return
			}
		}
	}
}

// HandleLive serves GET /api/v1/executions/{executionId}/live over RFC 6455 WebSocket.
// Authentication, UUID validation, execution ownership, and strict CSWSH Origin checks execute
// in middleware prior to upgrade; terminal executions are rejected with 409 prior to upgrade.
func (h *ExecutionHandler) HandleLive(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.execSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Execution service unavailable", nil)
		return
	}
	broker := h.execSvc.EventBroker()
	if broker == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Execution event broker unavailable", nil)
		return
	}

	execID := chi.URLParam(r, "executionId")
	lsub, err := broker.SubscribeLive(r.Context(), execID)
	if err != nil {
		h.writeServiceError(w, r, "execution_live_subscribe_failed", err)
		return
	}

	detail, err := h.execSvc.GetDetail(r.Context(), u.ID, execID)
	if err != nil {
		lsub.Close()
		h.writeServiceError(w, r, "execution_live_lookup_failed", err)
		return
	}

	if execution.IsTerminal(detail.Job.Status) || lsub.TerminalAlreadyClosed {
		lsub.Close()
		httpx.WriteError(
			w,
			r,
			http.StatusConflict,
			"INVALID_STATE_TRANSITION",
			"Execution is already in terminal state; use GET /executions/{executionId}/steps for historical telemetry",
			nil,
		)
		return
	}

	rc := http.NewResponseController(w)
	if err := rc.SetWriteDeadline(time.Time{}); err != nil && !errors.Is(err, http.ErrNotSupported) {
		h.logger.Warn("execution_live_clear_write_deadline_failed",
			slog.String("request_id", chimw.GetReqID(r.Context())),
			slog.String("execution_id", execID),
			slog.Any("error", err),
		)
	}

	// CSWSH Origin validation has already been enforced strictly by middleware.RequireWebSocketOrigin
	// prior to reaching HandleLive; skip coder/websocket's built-in host-only check so both
	// allowlisted SPA origins and cookie-less Bearer clients work consistently.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		lsub.Close()
		h.logger.Warn("execution_live_ws_accept_failed",
			slog.String("request_id", chimw.GetReqID(r.Context())),
			slog.String("execution_id", execID),
			slog.Any("error", err),
		)
		return
	}
	conn.SetReadLimit(wsReadLimitBytes)

	wsCtx, cancelWS := context.WithCancel(r.Context())
	readerDone := make(chan struct{})
	defer func() {
		cancelWS()
		lsub.Close()
		_ = conn.CloseNow()
		<-readerDone
	}()

	readErrCh := make(chan error, 1)
	clientCmdCh := make(chan int, 4)

	go func() {
		defer close(readerDone)
		cmdCount := 0
		for {
			_, data, readErr := conn.Read(wsCtx)
			if readErr != nil {
				select {
				case readErrCh <- readErr:
				default:
				}
				return
			}
			if len(bytes.TrimSpace(data)) == 0 {
				continue
			}
			cmdCount++
			select {
			case clientCmdCh <- cmdCount:
			default:
			}
			if cmdCount >= 2 {
				return
			}
		}
	}()

	writeTimeout := h.wsWriteTimeout
	if writeTimeout <= 0 {
		writeTimeout = defaultWSWriteTimeout
	}

	writeTextJSON := func(msg LiveStreamServerMessageDTO) error {
		raw, mErr := json.Marshal(msg)
		if mErr != nil {
			return mErr
		}
		wCtx, cancel := context.WithTimeout(wsCtx, writeTimeout)
		defer cancel()
		return conn.Write(wCtx, websocket.MessageText, raw)
	}

	writeBinaryFrame := func(frame execution.LiveFrame) error {
		if _, _, vErr := execution.ValidateJPEGFrame(frame.Data); vErr != nil {
			return nil
		}
		seqCopy := frame.FrameSequence
		frameTS := frame.Timestamp.UTC().Format(time.RFC3339Nano)
		metaMsg := LiveStreamServerMessageDTO{
			Type:           "frame_meta",
			ExecutionID:    detail.Job.ID,
			FrameSequence:  &seqCopy,
			FrameTimestamp: &frameTS,
			Timestamp:      time.Now().UTC().Format(time.RFC3339Nano),
		}
		if err := writeTextJSON(metaMsg); err != nil {
			return err
		}
		wCtx, cancel := context.WithTimeout(wsCtx, writeTimeout)
		defer cancel()
		return conn.Write(wCtx, websocket.MessageBinary, frame.Data)
	}

	closeWithBackpressure := func(reason string) {
		errCtx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = conn.Write(errCtx, websocket.MessageText, mustMarshalJSON(LiveStreamServerMessageDTO{
			Type:        "error",
			ExecutionID: detail.Job.ID,
			Error: &LiveStreamErrorDTO{
				Code:    "STREAM_BACKPRESSURE",
				Message: reason,
			},
			Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
		}))
		cancel()
		_ = conn.Close(websocket.StatusTryAgainLater, reason)
	}

	handleWriteErr := func(err error) {
		if errors.Is(err, context.DeadlineExceeded) {
			_ = conn.Close(websocket.StatusTryAgainLater, "consumer write timeout")
			return
		}
		if wsCtx.Err() == nil {
			_ = conn.Close(websocket.StatusInternalError, "stream write failure")
		}
	}

	// Emit initial authoritative status + browser_session + latest step snapshot before streaming live deltas.
	initReplay := sseReplayModeSnapshot
	initTerm := execution.IsTerminal(detail.Job.Status)
	initJobDTO := toExecutionJobDTO(detail.Job)
	if err := writeTextJSON(LiveStreamServerMessageDTO{
		Type:             execution.BrokerEventStatus,
		ExecutionID:      detail.Job.ID,
		ReplayMode:       &initReplay,
		Execution:        &initJobDTO,
		StreamTerminated: &initTerm,
		Timestamp:        time.Now().UTC().Format(time.RFC3339Nano),
	}); err != nil {
		handleWriteErr(err)
		return
	}

	var initSessDTO *BrowserSessionDTO
	if lsub.LatestSession != nil {
		dto := toBrowserSessionDTO(*lsub.LatestSession)
		initSessDTO = &dto
	} else {
		sess, sErr := h.execSvc.GetBrowserSessionForOwner(wsCtx, u.ID, execID)
		if sErr == nil {
			dto := toBrowserSessionDTO(sess)
			initSessDTO = &dto
		} else if !errors.Is(sErr, execution.ErrNotFound) {
			h.logger.Warn("execution_live_initial_session_lookup_failed",
				slog.String("request_id", chimw.GetReqID(r.Context())),
				slog.String("execution_id", execID),
				slog.Any("error", sErr),
			)
		}
	}
	if err := writeTextJSON(LiveStreamServerMessageDTO{
		Type:            execution.BrokerEventSession,
		ExecutionID:     detail.Job.ID,
		BrowserSession:  initSessDTO,
		HasSessionField: true,
		Timestamp:       time.Now().UTC().Format(time.RFC3339Nano),
	}); err != nil {
		handleWriteErr(err)
		return
	}

	if lsub.LatestStep != nil {
		stepDTO := toLiveStepTelemetryDTO(*lsub.LatestStep)
		if err := writeTextJSON(LiveStreamServerMessageDTO{
			Type:        execution.BrokerEventStep,
			ExecutionID: detail.Job.ID,
			Step:        &stepDTO,
			Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
		}); err != nil {
			handleWriteErr(err)
			return
		}
	}

	pingInterval := h.sseHeartbeatEvery
	if pingInterval <= 0 {
		pingInterval = wsDefaultPingInterval
	}
	pingTicker := time.NewTicker(pingInterval)
	defer pingTicker.Stop()

	backpressureTicker := time.NewTicker(wsBackpressureCheckFrequency)
	defer backpressureTicker.Stop()

	sentCompleted := false
	emitLiveBrokerEvent := func(ev execution.BrokerEvent) (bool, error) {
		seqCopy := ev.SequenceID
		var seqPtr *uint64
		if seqCopy > 0 {
			seqPtr = &seqCopy
		}
		replayMode := execution.ReplayModeIncremental

		switch ev.Type {
		case execution.BrokerEventStatus, execution.BrokerEventCompleted:
			if ev.Status == nil {
				return false, nil
			}
			jobDTO := toExecutionJobDTO(ev.Status.Execution)
			term := ev.Status.StreamTerminated
			if err := writeTextJSON(LiveStreamServerMessageDTO{
				Type:             ev.Type,
				ExecutionID:      ev.Status.ExecutionID,
				SequenceID:       seqPtr,
				ReplayMode:       &replayMode,
				Execution:        &jobDTO,
				StreamTerminated: &term,
				Timestamp:        ev.Status.ObservedAt.UTC().Format(time.RFC3339Nano),
			}); err != nil {
				return false, err
			}
			if ev.Type == execution.BrokerEventCompleted {
				sentCompleted = true
			}
			return true, nil

		case execution.BrokerEventSession:
			if ev.Session == nil {
				return false, nil
			}
			sessDTO := toBrowserSessionDTO(*ev.Session)
			return true, writeTextJSON(LiveStreamServerMessageDTO{
				Type:            execution.BrokerEventSession,
				ExecutionID:     ev.ExecutionID,
				SequenceID:      seqPtr,
				BrowserSession:  &sessDTO,
				HasSessionField: true,
				Timestamp:       ev.Timestamp.UTC().Format(time.RFC3339Nano),
			})

		case execution.BrokerEventStep:
			if ev.Step == nil {
				return false, nil
			}
			stepDTO := toLiveStepTelemetryDTO(*ev.Step)
			return true, writeTextJSON(LiveStreamServerMessageDTO{
				Type:        execution.BrokerEventStep,
				ExecutionID: ev.ExecutionID,
				SequenceID:  seqPtr,
				Step:        &stepDTO,
				Timestamp:   ev.Timestamp.UTC().Format(time.RFC3339Nano),
			})

		case execution.BrokerEventLog:
			if ev.Log == nil {
				return false, nil
			}
			logDTO := &sseLogPayload{
				ExecutionID: ev.Log.ExecutionID,
				SequenceID:  ev.SequenceID,
				Stream:      ev.Log.Stream,
				Level:       ev.Log.Level,
				Message:     ev.Log.Message,
				Timestamp:   ev.Log.Timestamp.UTC().Format(time.RFC3339Nano),
			}
			return true, writeTextJSON(LiveStreamServerMessageDTO{
				Type:        execution.BrokerEventLog,
				ExecutionID: ev.ExecutionID,
				SequenceID:  seqPtr,
				Log:         logDTO,
				Timestamp:   ev.Log.Timestamp.UTC().Format(time.RFC3339Nano),
			})

		case execution.BrokerEventMetric:
			if ev.Metric == nil {
				return false, nil
			}
			metricDTO := &sseMetricPayload{
				ExecutionID:   ev.Metric.ExecutionID,
				SequenceID:    ev.SequenceID,
				Passed:        ev.Metric.Passed,
				Failed:        ev.Metric.Failed,
				Skipped:       ev.Metric.Skipped,
				Error:         ev.Metric.Error,
				FindingsCount: ev.Metric.FindingsCount,
				DurationMs:    ev.Metric.DurationMs,
				Timestamp:     ev.Metric.Timestamp.UTC().Format(time.RFC3339Nano),
			}
			return true, writeTextJSON(LiveStreamServerMessageDTO{
				Type:        execution.BrokerEventMetric,
				ExecutionID: ev.ExecutionID,
				SequenceID:  seqPtr,
				Metric:      metricDTO,
				Timestamp:   ev.Metric.Timestamp.UTC().Format(time.RFC3339Nano),
			})

		default:
			// Heartbeat keepalive over WebSocket uses RFC 6455 Ping frames.
			return false, nil
		}
	}

	for {
		select {
		case <-wsCtx.Done():
			return

		case readErr := <-readErrCh:
			if readErr != nil && websocket.CloseStatus(readErr) == -1 && !errors.Is(readErr, io.EOF) && wsCtx.Err() == nil {
				h.logger.Debug("execution_live_ws_reader_closed",
					slog.String("request_id", chimw.GetReqID(r.Context())),
					slog.String("execution_id", execID),
					slog.Any("error", readErr),
				)
			}
			return

		case cmdCount := <-clientCmdCh:
			if cmdCount >= 2 {
				_ = conn.Close(websocket.StatusPolicyViolation, "unsupported client command")
				return
			}
			_ = writeTextJSON(LiveStreamServerMessageDTO{
				Type:        "error",
				ExecutionID: detail.Job.ID,
				Error: &LiveStreamErrorDTO{
					Code:    "UNSUPPORTED_CLIENT_COMMAND",
					Message: "Live browser stream is read-only; client control commands are not permitted",
				},
				Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
			})

		case <-backpressureTicker.C:
			if lsub.DroppedMessages() >= wsBackpressureDropThreshold {
				closeWithBackpressure("live stream consumer fell behind control message buffer")
				return
			}

		case <-pingTicker.C:
			pCtx, cancel := context.WithTimeout(wsCtx, writeTimeout)
			pErr := conn.Ping(pCtx)
			cancel()
			if pErr != nil {
				handleWriteErr(pErr)
				return
			}

		case ev, open := <-lsub.Messages():
			if !open {
				if !sentCompleted {
					current, gErr := h.execSvc.GetDetail(wsCtx, u.ID, execID)
					if gErr == nil && execution.IsTerminal(current.Job.Status) {
						jobDTO := toExecutionJobDTO(current.Job)
						term := true
						replay := sseReplayModeSnapshot
						_ = writeTextJSON(LiveStreamServerMessageDTO{
							Type:             execution.BrokerEventCompleted,
							ExecutionID:      jobDTO.ID,
							ReplayMode:       &replay,
							Execution:        &jobDTO,
							StreamTerminated: &term,
							Timestamp:        time.Now().UTC().Format(time.RFC3339Nano),
						})
						_ = conn.Close(websocket.StatusNormalClosure, "execution completed")
						return
					}
				}
				_ = conn.Close(websocket.StatusNormalClosure, "stream closed")
				return
			}

			if _, err := emitLiveBrokerEvent(ev); err != nil {
				handleWriteErr(err)
				return
			}
			if sentCompleted {
				// Drain any final pre-terminal frame already buffered in the 1-slot coalescing channel
				// so Go select ordering does not race out the last screenshot frame right before close.
				select {
				case finalFrame, fOpen := <-lsub.Frames():
					if fOpen {
						_ = writeBinaryFrame(finalFrame)
					}
				default:
				}
				_ = conn.Close(websocket.StatusNormalClosure, "execution completed")
				return
			}

		case frame, open := <-lsub.Frames():
			if !open || sentCompleted {
				continue
			}
			if err := writeBinaryFrame(frame); err != nil {
				handleWriteErr(err)
				return
			}
		}
	}
}

// HandleSteps serves GET /api/v1/executions/{executionId}/steps with persisted
// browser_session metadata, test_case_executions, and ordered execution_step_results.
func (h *ExecutionHandler) HandleSteps(w http.ResponseWriter, r *http.Request) {
	u, ok := middleware.AuthenticatedUserFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required", nil)
		return
	}
	if h.execSvc == nil {
		httpx.WriteError(w, r, http.StatusInternalServerError, "INTERNAL_ERROR", "Execution service unavailable", nil)
		return
	}

	testCaseFilter := strings.TrimSpace(r.URL.Query().Get("test_case_id"))
	if testCaseFilter != "" {
		normTC, valid := project.NormalizeUUID(testCaseFilter)
		if !valid {
			httpx.WriteError(w, r, http.StatusBadRequest, "VALIDATION_FAILED", "Query parameter 'test_case_id' must be a valid UUID", nil)
			return
		}
		testCaseFilter = normTC
	}

	execID := chi.URLParam(r, "executionId")
	res, err := h.execSvc.GetSteps(r.Context(), u.ID, execID, testCaseFilter)
	if err != nil {
		h.writeServiceError(w, r, "execution_steps_failed_internal", err)
		return
	}

	var bsDTO *BrowserSessionDTO
	if res.BrowserSession != nil {
		dto := toBrowserSessionDTO(*res.BrowserSession)
		bsDTO = &dto
	}

	itemsDTO := make([]TestCaseExecutionWithStepsDTO, 0, len(res.Items))
	for _, item := range res.Items {
		stepsDTO := make([]ExecutionStepResultDTO, 0, len(item.Steps))
		for _, st := range item.Steps {
			stepsDTO = append(stepsDTO, ExecutionStepResultDTO{
				ID:                   st.ID,
				ProjectID:            st.ProjectID,
				TestCaseExecutionID:  st.TestCaseExecutionID,
				StepIndex:            st.StepIndex,
				Action:               st.Action,
				TargetLocator:        st.TargetLocator,
				Status:               st.Status,
				ActualOutput:         st.ActualOutput,
				ErrorMessage:         st.ErrorMessage,
				ScreenshotEvidenceID: st.ScreenshotEvidenceID,
				DurationMs:           st.DurationMS,
				ExecutedAt:           st.ExecutedAt.UTC().Format(time.RFC3339Nano),
			})
		}

		assertionRaw := item.AssertionSummary
		if len(bytes.TrimSpace(assertionRaw)) == 0 {
			assertionRaw = json.RawMessage(`{}`)
		}
		var startedAt, finishedAt *string
		if item.StartedAt != nil {
			s := item.StartedAt.UTC().Format(time.RFC3339Nano)
			startedAt = &s
		}
		if item.FinishedAt != nil {
			s := item.FinishedAt.UTC().Format(time.RFC3339Nano)
			finishedAt = &s
		}

		itemsDTO = append(itemsDTO, TestCaseExecutionWithStepsDTO{
			ID:               item.ID,
			ProjectID:        item.ProjectID,
			ExecutionJobID:   item.ExecutionJobID,
			TestCaseID:       item.TestCaseID,
			TestCaseCode:     item.TestCaseCode,
			TestCaseTitle:    item.TestCaseTitle,
			Status:           item.Status,
			ActualResult:     item.ActualResult,
			ExpectedResult:   item.ExpectedResult,
			AssertionSummary: assertionRaw,
			BrowserVersion:   item.BrowserVersion,
			OSEnvironment:    item.OSEnvironment,
			DurationMs:       item.DurationMS,
			TriggeredBy:      item.TriggeredBy,
			StartedAt:        startedAt,
			FinishedAt:       finishedAt,
			CreatedAt:        item.CreatedAt.UTC().Format(time.RFC3339Nano),
			Steps:            stepsDTO,
		})
	}

	httpx.WriteJSON(w, http.StatusOK, ExecutionStepsResponseDTO{
		ExecutionID:    res.ExecutionID,
		Status:         res.Status,
		BrowserSession: bsDTO,
		Items:          itemsDTO,
	})
}

func toBrowserSessionDTO(s execution.BrowserSession) BrowserSessionDTO {
	var lastFrame, closedAt *string
	if s.LastFrameAt != nil {
		t := s.LastFrameAt.UTC().Format(time.RFC3339Nano)
		lastFrame = &t
	}
	if s.ClosedAt != nil {
		t := s.ClosedAt.UTC().Format(time.RFC3339Nano)
		closedAt = &t
	}
	return BrowserSessionDTO{
		ID:             s.ID,
		ExecutionJobID: s.ExecutionJobID,
		BrowserName:    s.BrowserName,
		BrowserVersion: s.BrowserVersion,
		Viewport:       s.Viewport,
		StreamStatus:   s.StreamStatus,
		FramesEmitted:  s.FramesEmitted,
		LastFrameAt:    lastFrame,
		CreatedAt:      s.CreatedAt.UTC().Format(time.RFC3339Nano),
		ClosedAt:       closedAt,
	}
}

func toLiveStepTelemetryDTO(st execution.LiveStepTelemetry) LiveStreamStepTelemetryDTO {
	return LiveStreamStepTelemetryDTO{
		TestCaseID:    st.TestCaseID,
		StepIndex:     st.StepIndex,
		Action:        st.Action,
		TargetLocator: st.TargetLocator,
		Status:        st.Status,
		ActualOutput:  st.ActualOutput,
		ErrorMessage:  st.ErrorMessage,
		DurationMs:    st.DurationMs,
		Timestamp:     st.Timestamp.UTC().Format(time.RFC3339Nano),
	}
}

func writeSSEEvent(w io.Writer, id, eventName string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	if id != "" {
		_, err = fmt.Fprintf(w, "id: %s\nevent: %s\ndata: %s\n\n", id, eventName, raw)
		return err
	}
	_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", eventName, raw)
	return err
}

func flushSSE(rc *http.ResponseController, w http.ResponseWriter) error {
	if err := rc.Flush(); err == nil {
		return nil
	} else if !errors.Is(err, http.ErrNotSupported) {
		return err
	}
	if flusher, ok := w.(http.Flusher); ok {
		flusher.Flush()
	}
	return nil
}

func mustMarshalJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{"type":"error"}`)
	}
	return b
}
