package evidence

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestE5T04BScrubberSanitizesPersistedAndPromotedBlobsEndToEnd(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := NewLocalFSStore(root)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}

	projID := "11111111-1111-4111-8111-111111111111"
	execID := "dddddddd-dddd-4ddd-8ddd-dddddddddddd"

	stagePromoteAndRead := func(relPath, evType, mimeType string, raw []byte) (StagedBlob, []byte) {
		t.Helper()
		rawSHA := shaHex(raw)
		staged, sErr := store.Stage(ctx, projID, execID, relPath, evType, mimeType, rawSHA, DefaultMaxFileSizeBytes, bytes.NewReader(raw))
		if sErr != nil {
			t.Fatalf("Stage(%s): %v", relPath, sErr)
		}
		promoted, pErr := store.Promote(ctx, projID, execID, relPath, staged.SHA256Digest)
		if pErr != nil {
			t.Fatalf("Promote(%s): %v", relPath, pErr)
		}
		rc, gotSize, oErr := store.OpenVerified(ctx, promoted.StoragePath, staged.SHA256Digest)
		if oErr != nil {
			t.Fatalf("OpenVerified(%s): %v", relPath, oErr)
		}
		defer func() { _ = rc.Close() }()
		persisted, _ := io.ReadAll(rc)
		if gotSize != int64(len(persisted)) || promoted.SHA256Digest != shaHex(persisted) {
			t.Fatalf("%s sanitized digest/size mismatch: gotSize=%d len=%d", relPath, gotSize, len(persisted))
		}
		if err := store.DeleteStagedExecution(ctx, projID, execID); err != nil {
			t.Fatalf("DeleteStagedExecution: %v", err)
		}
		return staged, persisted
	}

	// 1. HAR scrubbing (headers, cookies, query params, postData, URL userinfo).
	rawHAR := []byte(`{
		"log": {
			"entries": [{
				"request": {
					"method": "POST",
					"url": "https://alice:hunter2@target.example.com/login?token=tok-999&safe=ok",
					"headers": [
						{"name": "Authorization", "value": "Bearer jwt-har-secret-1"},
						{"name": "Proxy-Authorization", "value": "Basic YWRtaW46cGFzcw=="},
						{"name": "Cookie", "value": "session=abc123xyz"},
						{"name": "X-API-Key", "value": "sk-har-key-1234567890abcdef"},
						{"name": "Accept", "value": "application/json"}
					],
					"cookies": [{"name": "session_id", "value": "sess-secret-88"}],
					"queryString": [{"name": "access_token", "value": "atok-secret-77"}],
					"postData": {
						"mimeType": "application/json",
						"params": [{"name": "password", "value": "pw-param-1"}],
						"text": "{\"username\":\"qa\",\"password\":\"super-pw-999\",\"refresh_token\":\"rt-888\"}"
					}
				},
				"response": {
					"headers": [{"name": "Set-Cookie", "value": "sid=cookie-secret-55; HttpOnly"}]
				}
			}]
		}
	}`)
	stagedHAR, persistedHAR := stagePromoteAndRead("network/traffic.har", TypeNetworkHAR, "application/json", rawHAR)
	if stagedHAR.SHA256Digest == shaHex(rawHAR) {
		t.Fatalf("expected sanitized HAR digest to differ from raw HAR digest")
	}
	harText := string(persistedHAR)
	for _, secret := range []string{"hunter2", "jwt-har-secret-1", "YWRtaW46cGFzcw==", "abc123xyz", "sk-har-key-1234567890abcdef", "sess-secret-88", "atok-secret-77", "pw-param-1", "super-pw-999", "rt-888", "cookie-secret-55", "tok-999"} {
		if strings.Contains(harText, secret) {
			t.Fatalf("persisted HAR leaked secret %q: %s", secret, harText)
		}
	}
	if !strings.Contains(harText, "safe=ok") || !strings.Contains(harText, "application/json") || !json.Valid(persistedHAR) {
		t.Fatalf("scrubbed HAR corrupted benign structure: %s", harText)
	}

	// 2. Console/execution log scrubbing.
	rawLog := []byte("GET https://bob:pw123@api.example.com/v1?api_key=k999\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sigvalue123\nghp_1234567890abcdef\nok line\n")
	_, persistedLog := stagePromoteAndRead("logs/console.log", TypeConsoleLog, "text/plain", rawLog)
	logText := string(persistedLog)
	for _, secret := range []string{"pw123", "k999", "eyJhbGciOiJIUzI1NiJ9", "sigvalue123", "ghp_1234567890abcdef"} {
		if strings.Contains(logText, secret) {
			t.Fatalf("persisted log leaked secret %q: %s", secret, logText)
		}
	}
	if !strings.Contains(logText, "ok line") {
		t.Fatalf("log dropped benign content: %s", logText)
	}

	// 3. DOM snapshot scrubbing.
	rawDOM := []byte(`<html><body><form><input type="password" name="pwd" value="PassWord!123"><div data-token="dom-tok-777">Hello</div></form></body></html>`)
	_, persistedDOM := stagePromoteAndRead("dom/page.html", TypeDOMSnapshot, "text/html", rawDOM)
	domText := string(persistedDOM)
	if strings.Contains(domText, "PassWord!123") || strings.Contains(domText, "dom-tok-777") {
		t.Fatalf("persisted DOM snapshot leaked secrets: %s", domText)
	}
	if !strings.Contains(domText, `value="[REDACTED]"`) || !strings.Contains(domText, `data-token="[REDACTED]"`) {
		t.Fatalf("DOM attributes not scrubbed cleanly: %s", domText)
	}

	// 4. ZAP, Nuclei JSONL, Static Scan, Audit Ledger.
	rawZAP := []byte(`{"site":[{"alerts":[{"evidence":"Authorization: Bearer zap-bearer-secret","otherinfo":"Cookie: zapsess=999"}]}]}`)
	_, persistedZAP := stagePromoteAndRead("scan/zap.json", TypeZAPReport, "application/json", rawZAP)
	if strings.Contains(string(persistedZAP), "zap-bearer-secret") || strings.Contains(string(persistedZAP), "zapsess=999") {
		t.Fatalf("persisted ZAP report leaked secret: %s", string(persistedZAP))
	}

	rawNuclei := []byte("{\"template-id\":\"jwt-exposed\",\"matched-at\":\"https://u:pw@ex.test/?token=nuc123\",\"secret\":\"sk-nuclei-secret-12345\"}\n")
	_, persistedNuclei := stagePromoteAndRead("scan/nuclei.jsonl", TypeNucleiJSONL, "application/x-ndjson", rawNuclei)
	if strings.Contains(string(persistedNuclei), "pw@") || strings.Contains(string(persistedNuclei), "nuc123") || strings.Contains(string(persistedNuclei), "sk-nuclei-secret-12345") {
		t.Fatalf("persisted Nuclei JSONL leaked secret: %s", string(persistedNuclei))
	}

	rawStatic := []byte(`{"results":[{"extra":{"lines":"api_key = \"static-secret-key-99\""}}]}`)
	_, persistedStatic := stagePromoteAndRead("scan/semgrep.json", TypeStaticScanJSON, "application/json", rawStatic)
	if strings.Contains(string(persistedStatic), "static-secret-key-99") {
		t.Fatalf("persisted static scan leaked secret: %s", string(persistedStatic))
	}

	rawLedger := []byte(`{"execution_id":"` + execID + `","access_token":"ledger-tok-123","status":"ok"}`)
	_, persistedLedger := stagePromoteAndRead("audit/ledger.json", TypeAuditLedger, "application/json", rawLedger)
	if strings.Contains(string(persistedLedger), "ledger-tok-123") || !strings.Contains(string(persistedLedger), execID) {
		t.Fatalf("persisted audit ledger broken/leaked: %s", string(persistedLedger))
	}

	// 5. Playwright trace ZIP scrubbing: scrubs .trace/.network/.html while keeping PNG binary intact.
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x01, 0x02, 0x03}
	rawTraceZip := makeTestZipBytes(t, func(zw *zip.Writer) {
		w1, _ := zw.Create("trace.trace")
		_, _ = w1.Write([]byte("{\"type\":\"action\",\"value\":\"trace-secret-pw\",\"password\":\"pw-trace-1\"}\n"))
		w2, _ := zw.Create("trace.network")
		_, _ = w2.Write([]byte("{\"snapshot\":{\"request\":{\"headers\":[{\"name\":\"Cookie\",\"value\":\"trace-cookie-xyz\"}]}}}\n"))
		w3, _ := zw.Create("resources/snap.png")
		_, _ = w3.Write(pngBytes)
	})
	_, persistedZip := stagePromoteAndRead("traces/trace.zip", TypePlaywrightTrace, "application/zip", rawTraceZip)

	zr, err := zip.NewReader(bytes.NewReader(persistedZip), int64(len(persistedZip)))
	if err != nil {
		t.Fatalf("parse scrubbed trace zip: %v", err)
	}
	foundPNG := false
	for _, f := range zr.File {
		rc, _ := f.Open()
		content, _ := io.ReadAll(rc)
		_ = rc.Close()
		if f.Name == "resources/snap.png" {
			foundPNG = bytes.Equal(content, pngBytes)
			continue
		}
		txt := string(content)
		if strings.Contains(txt, "pw-trace-1") || strings.Contains(txt, "trace-cookie-xyz") {
			t.Fatalf("scrubbed zip member %s leaked secret: %s", f.Name, txt)
		}
		if !strings.Contains(txt, redactedValue) {
			t.Fatalf("expected [REDACTED] in %s, got: %s", f.Name, txt)
		}
	}
	if !foundPNG {
		t.Fatalf("expected binary PNG inside scrubbed trace.zip to be preserved intact")
	}

	// 6. Fail-closed verification: corrupt .trace member inside ZIP rejects staging and writes zero artifacts.
	badTraceZip := makeTestZipBytes(t, func(zw *zip.Writer) {
		w, _ := zw.Create("trace.trace")
		_, _ = w.Write([]byte("{corrupt-json-line\n"))
	})
	execFail := "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	if _, err := store.Stage(ctx, projID, execFail, "traces/bad.zip", TypePlaywrightTrace, "application/zip", "", DefaultMaxFileSizeBytes, bytes.NewReader(badTraceZip)); !errors.Is(err, ErrScrubFailed) {
		t.Fatalf("corrupt trace zip member err = %v, want ErrScrubFailed", err)
	}
	stageFailDir := filepath.Join(root, "staging", projID, execFail)
	entries, _ := os.ReadDir(stageFailDir)
	if len(entries) != 0 {
		t.Fatalf("fail-closed failed: leftover files in staging dir: %+v", entries)
	}
}
