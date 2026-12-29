package report

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// DockerPDFRenderer renders sanitized HTML reports into PDF bytes inside an isolated
// --network=none, --read-only, --cap-drop=ALL, non-root Chromium container.
type DockerPDFRenderer struct {
	ImageRef string
	Timeout  time.Duration
}

// RenderHTMLToPDF writes html to a temporary read-only mount, runs the pinned pdf-renderer
// container with --network=none, verifies the output begins with %PDF-, and returns the bytes.
func (d *DockerPDFRenderer) RenderHTMLToPDF(ctx context.Context, html []byte) ([]byte, error) {
	if d == nil || strings.TrimSpace(d.ImageRef) == "" {
		return nil, ErrPDFRendererUnavailable
	}
	if !strings.Contains(d.ImageRef, "@sha256:") {
		return nil, fmt.Errorf("%w: pdf-renderer image must be digest-pinned", ErrPDFRendererUnavailable)
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	tmpDir, err := os.MkdirTemp("", "sentriq-pdf-*")
	if err != nil {
		return nil, fmt.Errorf("create pdf temp dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()

	inDir := filepath.Join(tmpDir, "in")
	outDir := filepath.Join(tmpDir, "out")
	if err := os.MkdirAll(inDir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(outDir, 0o777); err != nil {
		return nil, err
	}
	inFile := filepath.Join(inDir, "report.html")
	outFile := filepath.Join(outDir, "report.pdf")
	if err := os.WriteFile(inFile, html, 0o444); err != nil {
		return nil, err
	}

	rCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	args := []string{
		"run", "--rm",
		"--network=none",
		"--read-only",
		"--cap-drop=ALL",
		"--security-opt", "no-new-privileges",
		"--memory=1g",
		"--pids-limit=256",
		"--tmpfs", "/tmp:rw,noexec,nosuid,size=128m",
		"--user", "10001:10001",
		"-v", inDir + ":/work/in:ro",
		"-v", outDir + ":/work/out:rw",
		d.ImageRef,
		"node", "/opt/sentriq/render.mjs", "--in", "/work/in/report.html", "--out", "/work/out/report.pdf",
	}
	cmd := exec.CommandContext(rCtx, "docker", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(rCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("%w: pdf render timed out", ErrPDFRendererUnavailable)
		}
		return nil, fmt.Errorf("%w: %v (%s)", ErrPDFRendererUnavailable, err, strings.TrimSpace(stderr.String()))
	}
	pdfBytes, err := os.ReadFile(outFile)
	if err != nil {
		return nil, fmt.Errorf("%w: read pdf output: %v", ErrPDFRendererUnavailable, err)
	}
	if len(pdfBytes) < 8 || !bytes.HasPrefix(pdfBytes, []byte("%PDF-")) {
		return nil, fmt.Errorf("%w: renderer output is not a valid PDF document", ErrPDFRendererUnavailable)
	}
	return pdfBytes, nil
}
