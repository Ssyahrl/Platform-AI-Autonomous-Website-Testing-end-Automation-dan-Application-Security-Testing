package runtime

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestStage5ConsumeBoundedLogPipeTruncationAndCancel(t *testing.T) {
	// 1. Oversized single line (> maxBytes) must be strictly bounded and suffixed with truncation marker.
	pr, pw := io.Pipe()
	var lines []string
	done := make(chan struct{})
	go func() {
		defer close(done)
		consumeBoundedLogPipe(context.Background(), pr, 1024, func(line string) {
			lines = append(lines, line)
		})
	}()
	go func() {
		chunk := strings.Repeat("A", 64*1024)
		for i := 0; i < 40; i++ { // 2.5 MiB single line without newline
			_, _ = pw.Write([]byte(chunk))
		}
		_, _ = pw.Write([]byte("\n"))
		_ = pw.Close()
	}()
	<-done
	if len(lines) != 1 {
		t.Fatalf("expected 1 bounded line emitted, got %d", len(lines))
	}
	if len(lines[0]) > 1024+len(logTruncatedSuffix) {
		t.Fatalf("line exceeded bound: len=%d", len(lines[0]))
	}
	if !strings.HasSuffix(lines[0], logTruncatedSuffix) {
		t.Fatalf("expected truncation suffix %q", logTruncatedSuffix)
	}

	// 2. Context cancellation inside infinite non-newline flood must exit promptly.
	pr2, pw2 := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		consumeBoundedLogPipe(ctx, pr2, 512, func(string) {})
	}()
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		buf := []byte(strings.Repeat("B", 4096))
		for {
			if _, err := pw2.Write(buf); err != nil {
				return
			}
		}
	}()
	time.Sleep(30 * time.Millisecond)
	cancel()
	select {
	case <-done2:
	case <-time.After(1 * time.Second):
		_ = pw2.Close()
		t.Fatal("consumeBoundedLogPipe failed to exit promptly after context cancellation during non-newline flood")
	}
	_ = pw2.Close()
	<-writerDone
}
