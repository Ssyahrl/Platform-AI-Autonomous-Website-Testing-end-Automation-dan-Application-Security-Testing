package execution

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image/jpeg"
	"io"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// MaxLiveFrameBytes limits pre-masked JPEG viewport frames emitted via /work/out/live/ (512 KiB).
	MaxLiveFrameBytes int64 = 512 << 10
	// MaxLiveFrameDimension prevents decompression/render memory bombs on malformed JPEG SOF headers.
	MaxLiveFrameDimension = 4096
	// MaxLiveFrameFPS bounds host-side frame emissions per execution.
	MaxLiveFrameFPS = 4
	// MinLiveFrameInterval enforces <= 4 FPS per execution.
	MinLiveFrameInterval = time.Second / MaxLiveFrameFPS

	// MaxStepTelemetryBytes bounds /work/out/live/step.json reads against memory exhaustion.
	MaxStepTelemetryBytes int64 = 32 << 10

	liveFrameRelPath = "live/frame.jpg"
	liveStepRelPath  = "live/step.json"
)

// WorkerStepTelemetryPayload defines the strict JSON contract written atomically
// by active workers to /work/out/live/step.json.
type WorkerStepTelemetryPayload struct {
	ExecutionID   string  `json:"execution_id"`
	WorkerID      string  `json:"worker_id"`
	AttemptNumber int     `json:"attempt_number,omitempty"`
	Sequence      uint64  `json:"sequence"`
	TestCaseID    string  `json:"test_case_id"`
	StepIndex     int     `json:"step_index"`
	Action        string  `json:"action"`
	TargetLocator string  `json:"target_locator"`
	Status        string  `json:"status"`
	ActualOutput  string  `json:"actual_output"`
	ErrorMessage  *string `json:"error_message,omitempty"`
	DurationMs    int64   `json:"duration_ms"`
	Timestamp     string  `json:"timestamp"`
}

// LiveFrameSnapshot holds a validated, bounded pre-masked JPEG frame read from /work/out/live/.
type LiveFrameSnapshot struct {
	Data    []byte
	SHA256  string
	ModTime time.Time
	Width   int
	Height  int
}

// ValidateJPEGFrame enforces maximum size (512 KiB), JPEG SOI/EOI markers, and structural SOF header integrity.
func ValidateJPEGFrame(data []byte) (int, int, error) {
	if int64(len(data)) > MaxLiveFrameBytes {
		return 0, 0, fmt.Errorf("%w: jpeg frame size (%d) exceeds 512 KiB limit", ErrValidation, len(data))
	}
	if len(data) < 6 {
		return 0, 0, fmt.Errorf("%w: jpeg frame too small", ErrValidation)
	}
	if data[0] != 0xFF || data[1] != 0xD8 || data[2] != 0xFF {
		return 0, 0, fmt.Errorf("%w: invalid jpeg SOI signature", ErrValidation)
	}
	if data[len(data)-2] != 0xFF || data[len(data)-1] != 0xD9 {
		return 0, 0, fmt.Errorf("%w: missing jpeg EOI marker", ErrValidation)
	}

	cfg, err := jpeg.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return 0, 0, fmt.Errorf("%w: invalid jpeg header structure: %v", ErrValidation, err)
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width > MaxLiveFrameDimension || cfg.Height > MaxLiveFrameDimension {
		return 0, 0, fmt.Errorf("%w: jpeg dimensions (%dx%d) out of bounds", ErrValidation, cfg.Width, cfg.Height)
	}
	return cfg.Width, cfg.Height, nil
}

// ReadLiveJPEGFrame safely reads and validates /work/out/live/frame.jpg using O_NOFOLLOW | O_NONBLOCK.
// Returns (zero, false, nil) if the directory or file does not yet exist.
func ReadLiveJPEGFrame(outDir string) (LiveFrameSnapshot, bool, error) {
	data, stat, err := OpenWorkspaceFileNoSymlink(outDir, liveFrameRelPath, MaxLiveFrameBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return LiveFrameSnapshot{}, false, nil
		}
		return LiveFrameSnapshot{}, false, err
	}

	w, h, vErr := ValidateJPEGFrame(data)
	if vErr != nil {
		return LiveFrameSnapshot{}, true, vErr
	}

	sum := sha256.Sum256(data)
	return LiveFrameSnapshot{
		Data:    data,
		SHA256:  hex.EncodeToString(sum[:]),
		ModTime: stat.ModTime().UTC(),
		Width:   w,
		Height:  h,
	}, true, nil
}

// ReadLiveStepTelemetry safely reads, strictly decodes, validates execution/worker binding,
// and redacts /work/out/live/step.json.
func ReadLiveStepTelemetry(
	outDir string,
	expectedExecID string,
	expectedWorkerID string,
	expectedAttempt int,
	allowedTestCaseIDs map[string]struct{},
) (LiveStepTelemetry, uint64, bool, error) {
	raw, _, err := OpenWorkspaceFileNoSymlink(outDir, liveStepRelPath, MaxStepTelemetryBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return LiveStepTelemetry{}, 0, false, nil
		}
		return LiveStepTelemetry{}, 0, false, err
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: step telemetry payload must be a JSON object", ErrValidation)
	}

	var payload WorkerStepTelemetryPayload
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: invalid step telemetry JSON: %v", ErrValidation, err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: step telemetry must contain a single JSON object", ErrValidation)
	}

	normExec, ok := project.NormalizeUUID(payload.ExecutionID)
	if !ok || normExec != expectedExecID {
		return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: step telemetry execution_id mismatch", ErrScopeViolation)
	}
	if expectedWorkerID != "" && strings.TrimSpace(payload.WorkerID) != expectedWorkerID {
		return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: step telemetry worker_id mismatch", ErrWorkerMismatch)
	}
	if payload.AttemptNumber != 0 && expectedAttempt > 0 && payload.AttemptNumber != expectedAttempt {
		return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: step telemetry attempt_number mismatch", ErrScopeViolation)
	}
	if payload.Sequence == 0 {
		return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: step telemetry sequence must be >= 1", ErrValidation)
	}

	normTC, ok := project.NormalizeUUID(payload.TestCaseID)
	if !ok {
		return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: step telemetry test_case_id must be a valid UUID", ErrValidation)
	}
	if len(allowedTestCaseIDs) > 0 {
		if _, allowed := allowedTestCaseIDs[normTC]; !allowed {
			return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: step telemetry test_case_id %s is not in execution scope", ErrScopeViolation, normTC)
		}
	}

	if payload.StepIndex < 1 {
		return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: step_index must be >= 1", ErrValidation)
	}
	action := strings.TrimSpace(payload.Action)
	if action == "" || utf8.RuneCountInString(action) > 40 || !utf8.ValidString(action) {
		return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: step action must be 1..40 valid UTF-8 chars", ErrValidation)
	}
	if !isValidStepOrCaseStatus(payload.Status) {
		return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: invalid step status %q", ErrValidation, payload.Status)
	}
	if payload.DurationMs < 0 {
		return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: step duration_ms must be >= 0", ErrValidation)
	}
	ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(payload.Timestamp))
	if err != nil {
		ts, err = time.Parse(time.RFC3339, strings.TrimSpace(payload.Timestamp))
		if err != nil {
			return LiveStepTelemetry{}, 0, true, fmt.Errorf("%w: step timestamp must be RFC3339", ErrValidation)
		}
	}

	var errMsgPtr *string
	if payload.ErrorMessage != nil {
		cleanErr := RedactExecutionText(*payload.ErrorMessage, 512)
		errMsgPtr = &cleanErr
	}

	return LiveStepTelemetry{
		ExecutionID:   normExec,
		TestCaseID:    normTC,
		StepIndex:     payload.StepIndex,
		Action:        RedactExecutionText(action, 40),
		TargetLocator: RedactExecutionText(payload.TargetLocator, 512),
		Status:        payload.Status,
		ActualOutput:  RedactExecutionText(payload.ActualOutput, 1024),
		ErrorMessage:  errMsgPtr,
		DurationMs:    payload.DurationMs,
		Timestamp:     ts.UTC(),
	}, payload.Sequence, true, nil
}
