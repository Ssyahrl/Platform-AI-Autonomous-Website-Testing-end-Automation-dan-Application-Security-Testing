package evidence

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStage5AggregateHARBase64LimitsAndKeyOrderBypass(t *testing.T) {
	dir := t.TempDir()

	// 1. Duplicate "text" keys inside a single JSON object exceeding maxHARObjectDeferredBytes (4 MiB).
	dupPath := filepath.Join(dir, "dup-text.har")
	b64Part := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("A", 1800*1024))) // ~2.4 MiB encoded
	dupHAR := fmt.Sprintf(`{"log":{"entries":[{"response":{"content":{"mimeType":"text/plain","encoding":"base64","text":%q,"text":%q}}}]}}`, b64Part, b64Part)
	if err := os.WriteFile(dupPath, []byte(dupHAR), 0o600); err != nil {
		t.Fatalf("write dup-text.har: %v", err)
	}
	dupDst := filepath.Join(dir, "dup-text.out.har")
	if _, err := ScrubArtifact(TypeNetworkHAR, "application/json", dupPath, dupDst, 32<<20); !errors.Is(err, ErrScrubFailed) {
		t.Fatalf("expected ErrScrubFailed on duplicate text keys exceeding per-object deferred cap, got %v", err)
	}
	if _, err := os.Stat(dupDst); !os.IsNotExist(err) {
		t.Fatalf("output file must not exist on fail-closed HAR rejection: %s", dupDst)
	}

	// 2. Oversized >4 MiB "text" appearing BEFORE "encoding":"base64" (key-order bypass).
	orderPath := filepath.Join(dir, "order-bypass.har")
	bigPlain := `{"secret":"SYN_STAGE5_BIG_B64_SECRET_1111","pad":"` + strings.Repeat("P", 3200*1024) + `"}`
	bigB64 := base64.StdEncoding.EncodeToString([]byte(bigPlain)) // > 4.2 MiB encoded
	orderHAR := fmt.Sprintf(`{"log":{"entries":[{"response":{"content":{"text":%q,"mimeType":"application/json","encoding":"base64"}}}]}}`, bigB64)
	if err := os.WriteFile(orderPath, []byte(orderHAR), 0o600); err != nil {
		t.Fatalf("write order-bypass.har: %v", err)
	}
	orderDst := filepath.Join(dir, "order-bypass.out.har")
	if _, err := ScrubArtifact(TypeNetworkHAR, "application/json", orderPath, orderDst, 32<<20); !errors.Is(err, ErrScrubFailed) {
		t.Fatalf("expected ErrScrubFailed on >4 MiB base64 body before encoding key, got %v", err)
	}
	if _, err := os.Stat(orderDst); !os.IsNotExist(err) {
		t.Fatalf("output file must not exist on fail-closed key-order rejection: %s", orderDst)
	}

	// 3. Aggregate across multiple HAR entries: 6 x ~3.2 MiB encoded = ~19.2 MiB > 16 MiB aggregate cap.
	aggPath := filepath.Join(dir, "agg-b64.har")
	entryB64 := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("B", 2400*1024))) // ~3.2 MiB encoded (<= 4 MiB per object)
	var entries []string
	for i := 0; i < 6; i++ {
		entries = append(entries, fmt.Sprintf(`{"response":{"content":{"mimeType":"text/plain","encoding":"base64","text":%q}}}`, entryB64))
	}
	aggHAR := `{"log":{"entries":[` + strings.Join(entries, ",") + `]}}`
	if err := os.WriteFile(aggPath, []byte(aggHAR), 0o600); err != nil {
		t.Fatalf("write agg-b64.har: %v", err)
	}
	aggDst := filepath.Join(dir, "agg-b64.out.har")
	if _, err := ScrubArtifact(TypeNetworkHAR, "application/json", aggPath, aggDst, 32<<20); !errors.Is(err, ErrScrubFailed) {
		t.Fatalf("expected ErrScrubFailed when aggregate HAR base64 exceeds 16 MiB, got %v", err)
	}
	if _, err := os.Stat(aggDst); !os.IsNotExist(err) {
		t.Fatalf("output file must not exist on fail-closed aggregate HAR rejection: %s", aggDst)
	}
}

func TestStage5CrossSegmentOver1MiBFailClosed(t *testing.T) {
	dir := t.TempDir()

	// 1. Continuous token crossing 1 MiB segment boundary without newline -> fail-closed.
	tokPath := filepath.Join(dir, "huge-token.log")
	tokContent := strings.Repeat("a", maxLogLineSegmentBytes-16) + "SYN_STAGE5_SPLIT_TOKEN_2222" + strings.Repeat("b", 4096)
	if err := os.WriteFile(tokPath, []byte(tokContent), 0o600); err != nil {
		t.Fatalf("write huge-token.log: %v", err)
	}
	tokDst := filepath.Join(dir, "huge-token.out.log")
	if _, err := ScrubArtifact(TypeExecutionLog, "text/plain", tokPath, tokDst, 4<<20); !errors.Is(err, ErrScrubFailed) {
		t.Fatalf("expected ErrScrubFailed for continuous >1 MiB line crossing segment boundary, got %v", err)
	}
	if _, err := os.Stat(tokDst); !os.IsNotExist(err) {
		t.Fatalf("truncated output must NOT persist when >1 MiB text line fails closed")
	}

	// 2. Authorization: Bearer right across 1 MiB boundary with spaces and no newline -> fail-closed.
	hdrPath := filepath.Join(dir, "huge-auth.log")
	prefix := strings.Repeat("ok ", (maxLogLineSegmentBytes-20)/3)
	hdrContent := prefix + "Authorization: Bearer SYN_STAGE5_SPLIT_BEARER_3333 tail"
	if err := os.WriteFile(hdrPath, []byte(hdrContent), 0o600); err != nil {
		t.Fatalf("write huge-auth.log: %v", err)
	}
	hdrDst := filepath.Join(dir, "huge-auth.out.log")
	if _, err := ScrubArtifact(TypeExecutionLog, "text/plain", hdrPath, hdrDst, 4<<20); !errors.Is(err, ErrScrubFailed) {
		t.Fatalf("expected ErrScrubFailed for >1 MiB line containing Authorization header, got %v", err)
	}
	if _, err := os.Stat(hdrDst); !os.IsNotExist(err) {
		t.Fatalf("truncated output must NOT persist on >1 MiB header line")
	}

	// 3. Unclosed <input type="password" value="..."> exceeding maxDOMPendingTagBytes (256 KiB) -> fail-closed.
	domInputPath := filepath.Join(dir, "huge-input.html")
	domInput := `<input type="password" value="SYN_STAGE5_DOM_PW_4444 ` + strings.Repeat("x", maxDOMPendingTagBytes+1024) + "\n"
	if err := os.WriteFile(domInputPath, []byte(domInput), 0o600); err != nil {
		t.Fatalf("write huge-input.html: %v", err)
	}
	domInputDst := filepath.Join(dir, "huge-input.out.html")
	if _, err := ScrubArtifact(TypeDOMSnapshot, "text/html", domInputPath, domInputDst, 4<<20); !errors.Is(err, ErrScrubFailed) {
		t.Fatalf("expected ErrScrubFailed for unclosed <input> >256 KiB, got %v", err)
	}
	if _, err := os.Stat(domInputDst); !os.IsNotExist(err) {
		t.Fatalf("output must NOT persist on oversized unclosed <input>")
	}

	// 4. Unclosed <textarea name="token"> exceeding maxDOMPendingTagBytes -> fail-closed.
	domTAPath := filepath.Join(dir, "huge-ta.html")
	domTA := `<textarea name="token">SYN_STAGE5_DOM_TA_5555` + strings.Repeat("y", maxDOMPendingTagBytes+1024) + "\n"
	if err := os.WriteFile(domTAPath, []byte(domTA), 0o600); err != nil {
		t.Fatalf("write huge-ta.html: %v", err)
	}
	domTADst := filepath.Join(dir, "huge-ta.out.html")
	if _, err := ScrubArtifact(TypeDOMSnapshot, "text/html", domTAPath, domTADst, 4<<20); !errors.Is(err, ErrScrubFailed) {
		t.Fatalf("expected ErrScrubFailed for unclosed <textarea> >256 KiB, got %v", err)
	}
	if _, err := os.Stat(domTADst); !os.IsNotExist(err) {
		t.Fatalf("output must NOT persist on oversized unclosed <textarea>")
	}

	// 5. Normal cross-32KiB-chunk secret within a single <1 MiB newline-terminated line still succeeds and redacts cleanly.
	chunkPath := filepath.Join(dir, "cross-chunk.log")
	chunkLine := strings.Repeat("ok ", 10920) + "Authorization: Bearer SYN_STAGE5_CHUNK_OK_6666\n"
	if err := os.WriteFile(chunkPath, []byte(chunkLine), 0o600); err != nil {
		t.Fatalf("write cross-chunk.log: %v", err)
	}
	chunkDst := filepath.Join(dir, "cross-chunk.out.log")
	scrubbed, err := ScrubArtifact(TypeExecutionLog, "text/plain", chunkPath, chunkDst, 4<<20)
	if err != nil || !scrubbed {
		t.Fatalf("ScrubArtifact(cross-chunk.log) = (%v, %v)", scrubbed, err)
	}
	outBytes, _ := os.ReadFile(chunkDst) // #nosec G304 -- test tempdir
	if bytes.Contains(outBytes, []byte("SYN_STAGE5_CHUNK_OK_6666")) {
		t.Fatalf("cross-chunk secret leaked in output")
	}
	if !bytes.Contains(outBytes, []byte("[REDACTED]")) {
		t.Fatalf("expected [REDACTED] marker in cross-chunk output")
	}
}
