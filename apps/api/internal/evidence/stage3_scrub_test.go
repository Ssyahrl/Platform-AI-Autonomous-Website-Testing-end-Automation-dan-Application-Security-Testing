package evidence

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type sharedRedactionContract struct {
	SchemaVersion string `json:"schema_version"`
	Vectors       []struct {
		ID        string   `json:"id"`
		Input     string   `json:"input"`
		Forbidden []string `json:"forbidden"`
	} `json:"vectors"`
}

func loadSharedRedactionContract(t *testing.T) sharedRedactionContract {
	t.Helper()
	p := filepath.Join("..", "..", "..", "..", "packages", "contracts", "redaction", "sentriq-redaction-vectors.v1.json")
	raw, err := os.ReadFile(p) // #nosec G304 -- repo contract fixture
	if err != nil {
		t.Fatalf("read shared redaction contract %s: %v", p, err)
	}
	var c sharedRedactionContract
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatalf("decode shared redaction contract: %v", err)
	}
	if len(c.Vectors) == 0 {
		t.Fatalf("shared redaction contract has zero vectors")
	}
	return c
}

func TestStage3SharedRedactionContractVectors(t *testing.T) {
	contract := loadSharedRedactionContract(t)
	for _, vec := range contract.Vectors {
		t.Run(vec.ID, func(t *testing.T) {
			out := RedactText(vec.Input)
			for _, f := range vec.Forbidden {
				if strings.Contains(out, f) {
					t.Fatalf("vector %s leaked %q in output %q", vec.ID, f, out)
				}
			}
			if !strings.Contains(out, "REDACTED") {
				t.Fatalf("vector %s output missing REDACTED marker: %q", vec.ID, out)
			}
		})
	}
}

func TestStage3TraceExtensionlessAndHARBase64AndDOMScrubbing(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store, err := NewLocalFSStore(root)
	if err != nil {
		t.Fatalf("NewLocalFSStore: %v", err)
	}
	projID := "11111111-1111-4111-8111-111111111111"
	execID := "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"

	stageAndRead := func(rel, evType, mimeType string, raw []byte) (StagedBlob, []byte) {
		t.Helper()
		rawSHA := shaHex(raw)
		staged, sErr := store.Stage(ctx, projID, execID, rel, evType, mimeType, rawSHA, DefaultMaxFileSizeBytes, bytes.NewReader(raw))
		if sErr != nil {
			t.Fatalf("Stage(%s): %v", rel, sErr)
		}
		promoted, pErr := store.Promote(ctx, projID, execID, rel, staged.SHA256Digest)
		if pErr != nil {
			t.Fatalf("Promote(%s): %v", rel, pErr)
		}
		rc, gotSize, oErr := store.OpenVerified(ctx, promoted.StoragePath, staged.SHA256Digest)
		if oErr != nil {
			t.Fatalf("OpenVerified(%s): %v", rel, oErr)
		}
		defer func() { _ = rc.Close() }()
		persisted, _ := io.ReadAll(rc)
		if gotSize != int64(len(persisted)) || staged.SHA256Digest != shaHex(persisted) {
			t.Fatalf("%s SHA/size mismatch: gotSize=%d len=%d", rel, gotSize, len(persisted))
		}
		return staged, persisted
	}

	// 1-3 & 22-24: Trace ZIP with extensionless resources/<sha1> (Authorization, JWT, JSON secret, HTML),
	// text extensions (.xml, .js, .css), valid PNG binary preserved bit-for-bit, and direct ScrubArtifact parity.
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x01, 0x02, 0x03, 0x04}
	traceSecrets := []string{
		"SYNTH_EXTLESS_AUTH_111",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aC10cmFjZSJ9.synthTraceSig222",
		"SYNTH_EXTLESS_JSON_PW_333",
		"SYNTH_EXTLESS_HTML_CSRF_444",
		"SYNTH_JS_APIKEY_555",
		"SYNTH_CSS_TOKEN_666",
		"SYNTH_XML_COOKIE_777",
	}
	rawTrace := makeTestZipBytes(t, func(zw *zip.Writer) {
		w1, _ := zw.Create("resources/a1b2c3d4e5f60001")
		_, _ = w1.Write([]byte("Authorization: Bearer " + traceSecrets[0] + "\n"))
		w2, _ := zw.Create("resources/a1b2c3d4e5f60002")
		_, _ = w2.Write([]byte("jwt=" + traceSecrets[1] + "\n"))
		w3, _ := zw.Create("resources/a1b2c3d4e5f60003")
		_, _ = w3.Write([]byte(`{"password":"` + traceSecrets[2] + `","ok":true}`))
		w4, _ := zw.Create("resources/a1b2c3d4e5f60004")
		_, _ = w4.Write([]byte(`<!doctype html><html><meta name="csrf-token" content="` + traceSecrets[3] + `"></html>`))
		w5, _ := zw.Create("resources/app.js")
		_, _ = w5.Write([]byte(`const cfg = { api_key: "` + traceSecrets[4] + `" };`))
		w6, _ := zw.Create("resources/style.css")
		_, _ = w6.Write([]byte(`/* token=` + traceSecrets[5] + ` */ body{color:#000}`))
		w7, _ := zw.Create("resources/config.xml")
		_, _ = w7.Write([]byte(`<cfg>Set-Cookie: sid=` + traceSecrets[6] + `</cfg>`))
		w8, _ := zw.Create("resources/snap.png")
		_, _ = w8.Write(pngBytes)
	})
	_, persistedZip := stageAndRead("traces/stage3.zip", TypePlaywrightTrace, "application/zip", rawTrace)

	// Re-open persisted trace.zip and verify ZERO secrets + intact PNG binary.
	inspectTrace := func(label string, zipBytes []byte) {
		t.Helper()
		zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
		if err != nil {
			t.Fatalf("%s invalid zip: %v", label, err)
		}
		foundPNG := false
		for _, f := range zr.File {
			rc, _ := f.Open()
			body, _ := io.ReadAll(rc)
			_ = rc.Close()
			if f.Name == "resources/snap.png" {
				if !bytes.Equal(body, pngBytes) {
					t.Fatalf("%s corrupted binary PNG inside trace.zip", label)
				}
				foundPNG = true
				continue
			}
			txt := string(body)
			for _, sec := range traceSecrets {
				if strings.Contains(txt, sec) {
					t.Fatalf("%s member %s leaked %q: %s", label, f.Name, sec, txt)
				}
			}
			if !strings.Contains(txt, "REDACTED") {
				t.Fatalf("%s member %s missing REDACTED marker: %s", label, f.Name, txt)
			}
		}
		if !foundPNG {
			t.Fatalf("%s missing resources/snap.png", label)
		}
	}
	inspectTrace("Stage", persistedZip)

	// Verify Direct ScrubArtifact parity on exact same trace.zip.
	rawTracePath := filepath.Join(t.TempDir(), "raw.zip")
	dstTracePath := filepath.Join(t.TempDir(), "scrub.zip")
	_ = os.WriteFile(rawTracePath, rawTrace, 0o600)
	if _, err := ScrubArtifact(TypePlaywrightTrace, "application/zip", rawTracePath, dstTracePath, DefaultMaxFileSizeBytes); err != nil {
		t.Fatalf("Direct ScrubArtifact trace.zip: %v", err)
	}
	directZip, _ := os.ReadFile(dstTracePath) // #nosec G304 -- test tempdir
	inspectTrace("DirectScrub", directZip)

	// Unrecognized non-UTF-8 binary inside trace.zip MUST fail closed!
	unknownBinTrace := makeTestZipBytes(t, func(zw *zip.Writer) {
		w, _ := zw.Create("resources/mystery")
		_, _ = w.Write([]byte{0x00, 0xde, 0xad, 0xbe, 0xef, 0xff, 0x00, 0x01})
	})
	unknownBinPath := filepath.Join(t.TempDir(), "unknown.zip")
	_ = os.WriteFile(unknownBinPath, unknownBinTrace, 0o600)
	if _, err := ScrubArtifact(TypePlaywrightTrace, "application/zip", unknownBinPath, filepath.Join(t.TempDir(), "u.out.zip"), DefaultMaxFileSizeBytes); !errors.Is(err, ErrScrubFailed) {
		t.Fatalf("unrecognized binary trace member err = %v, want ErrScrubFailed", err)
	}

	// 4-7: HAR base64 body scrubbing (JSON, form-urlencoded, plain text) with key-order independence
	// (text BEFORE encoding="base64") AND safe binary PNG preserved unmodified!
	b64JSON := base64.StdEncoding.EncodeToString([]byte(`{"password":"SYNTH_B64_JSON_PW","ok":true}`))
	b64Form := base64.StdEncoding.EncodeToString([]byte(`user=qa&access_token=SYNTH_B64_FORM_TOK&note=Bearer+SYNTH_B64_FORM_BEARER`))
	b64Text := base64.StdEncoding.EncodeToString([]byte("Proxy-Authorization: Basic SYNTH_B64_TEXT_BASIC\n"))
	b64PNG := base64.StdEncoding.EncodeToString(pngBytes)

	rawHAR := []byte(`{
		"log": {
			"entries": [{
				"request": {
					"postData": {
						"text": "` + b64Form + `",
						"encoding": "base64",
						"mimeType": "application/x-www-form-urlencoded"
					}
				},
				"response": {
					"content": {
						"text": "` + b64JSON + `",
						"mimeType": "application/json",
						"encoding": "base64"
					}
				}
			}, {
				"response": {
					"content": {
						"mimeType": "text/plain",
						"encoding": "base64",
						"text": "` + b64Text + `"
					}
				}
			}, {
				"response": {
					"content": {
						"mimeType": "image/png",
						"encoding": "base64",
						"text": "` + b64PNG + `"
					}
				}
			}]
		}
	}`)
	_, persistedHAR := stageAndRead("network/base64.har", TypeNetworkHAR, "application/json", rawHAR)
	var harObj struct {
		Log struct {
			Entries []struct {
				Request struct {
					PostData struct {
						Text string `json:"text"`
					} `json:"postData"`
				} `json:"request"`
				Response struct {
					Content struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(persistedHAR, &harObj); err != nil {
		t.Fatalf("unmarshal scrubbed HAR: %v", err)
	}
	decForm, _ := base64.StdEncoding.DecodeString(harObj.Log.Entries[0].Request.PostData.Text)
	decJSON, _ := base64.StdEncoding.DecodeString(harObj.Log.Entries[0].Response.Content.Text)
	decText, _ := base64.StdEncoding.DecodeString(harObj.Log.Entries[1].Response.Content.Text)
	decPNG, _ := base64.StdEncoding.DecodeString(harObj.Log.Entries[2].Response.Content.Text)

	for _, check := range []struct {
		name string
		got  string
		bad  []string
	}{
		{"b64_form", string(decForm), []string{"SYNTH_B64_FORM_TOK", "SYNTH_B64_FORM_BEARER"}},
		{"b64_json", string(decJSON), []string{"SYNTH_B64_JSON_PW"}},
		{"b64_text", string(decText), []string{"SYNTH_B64_TEXT_BASIC"}},
	} {
		for _, sec := range check.bad {
			if strings.Contains(check.got, sec) {
				t.Fatalf("HAR %s leaked secret %q: %s", check.name, sec, check.got)
			}
		}
		if !strings.Contains(check.got, "REDACTED") {
			t.Fatalf("HAR %s missing REDACTED marker: %s", check.name, check.got)
		}
	}
	if !bytes.Equal(decPNG, pngBytes) {
		t.Fatalf("HAR safe binary PNG base64 body was corrupted")
	}

	// Corrupt/unidentifiable HAR base64 body fails closed!
	badB64HAR := []byte(`{"log":{"entries":[{"response":{"content":{"mimeType":"application/octet-stream","encoding":"base64","text":"` + base64.StdEncoding.EncodeToString([]byte{0x00, 0xff, 0xfe, 0x01}) + `"}}}]}}`)
	if _, err := store.Stage(ctx, projID, execID, "network/bad_b64.har", TypeNetworkHAR, "application/json", "", DefaultMaxFileSizeBytes, bytes.NewReader(badB64HAR)); !errors.Is(err, ErrScrubFailed) {
		t.Fatalf("unidentifiable HAR base64 body err = %v, want ErrScrubFailed", err)
	}

	// 15-20: DOM snapshot (<meta> CSRF, <textarea>, <input type="hidden">, unquoted attrs,
	// escaped JSON in <script>, mixed-case attributes).
	rawDOM := []byte(`<!doctype html><html><head>
<META NAME="csrf-token" CONTENT="SYNTH_DOM_META_CSRF_111">
<meta name=xsrf-token content=SYNTH_DOM_UNQUOTED_META_222>
</head><body>
<input type=hidden name=_csrf value=SYNTH_DOM_HIDDEN_UNQUOTED_333>
<INPUT TYPE="PASSWORD" NAME="pwd" VALUE="SYNTH_DOM_PW_444">
<textarea name="api_token">
SYNTH_DOM_TEXTAREA_555
</textarea>
<div DaTa-SeSsIoN-Id=SYNTH_DOM_DATA_666>hello</div>
<script>window.__DATA__ = "{\"csrfToken\":\"SYNTH_DOM_SCRIPT_CSRF_777\",\"password\":\"SYNTH_DOM_SCRIPT_PW_888\"}";</script>
</body></html>`)
	_, persistedDOM := stageAndRead("dom/stage3.html", TypeDOMSnapshot, "text/html", rawDOM)
	domStr := string(persistedDOM)
	for _, sec := range []string{
		"SYNTH_DOM_META_CSRF_111",
		"SYNTH_DOM_UNQUOTED_META_222",
		"SYNTH_DOM_HIDDEN_UNQUOTED_333",
		"SYNTH_DOM_PW_444",
		"SYNTH_DOM_TEXTAREA_555",
		"SYNTH_DOM_DATA_666",
		"SYNTH_DOM_SCRIPT_CSRF_777",
		"SYNTH_DOM_SCRIPT_PW_888",
	} {
		if strings.Contains(domStr, sec) {
			t.Fatalf("DOM snapshot leaked %q:\n%s", sec, domStr)
		}
	}
	if !strings.Contains(domStr, "hello") || !strings.Contains(domStr, "<textarea") {
		t.Fatalf("DOM snapshot damaged benign structure:\n%s", domStr)
	}

	// 21: Secret & multi-line PEM crossing 32 KiB bufio chunk boundary in streaming text log.
	synthPemLineA := "SYNTH_PEM_CHUNK_LINE_A_999"
	synthPemLineB := "SYNTH_PEM_CHUNK_LINE_B_888"
	synthCrossChunkMarker := "SYNTH_CROSS_CHUNK_BEARER_7777777"
	padLen := (32 * 1024) - 25
	crossChunkLog := []byte(
		strings.Repeat("x", padLen) + " Authorization: Bearer " + synthCrossChunkMarker + "\n" +
			"-----BEGIN PRIVATE KEY-----\n" +
			synthPemLineA + "\n" +
			synthPemLineB + "\n" +
			"-----END PRIVATE KEY-----\n" +
			"trailing benign line\n",
	)
	_, persistedLog := stageAndRead("logs/crosschunk.log", TypeExecutionLog, "text/plain", crossChunkLog)
	logStr := string(persistedLog)
	for _, sec := range []string{synthCrossChunkMarker, synthPemLineA, synthPemLineB} {
		if strings.Contains(logStr, sec) {
			t.Fatalf("cross-chunk log leaked %q", sec)
		}
	}
	if !strings.Contains(logStr, "trailing benign line") || !strings.Contains(logStr, redactedPrivateKeyValue) {
		t.Fatalf("cross-chunk log lost benign line or PEM placeholder")
	}
}
