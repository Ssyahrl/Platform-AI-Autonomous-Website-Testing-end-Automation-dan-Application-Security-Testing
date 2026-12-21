package execution

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/sentriq/sentriq/apps/api/internal/evidence"
	"github.com/sentriq/sentriq/apps/api/internal/project"
)

const (
	// DefaultBrokerRingCapacity bounds per-execution historical events in memory per E5-T03-A/B.
	DefaultBrokerRingCapacity = 256
	// DefaultBrokerSubscriberBuffer bounds per-subscriber delivery queues against slow clients.
	DefaultBrokerSubscriberBuffer = 64
	// DefaultBrokerTerminalTTL controls how long terminal execution buffers remain replayable.
	DefaultBrokerTerminalTTL = 5 * time.Minute

	// MaxHeartbeatPhaseLength bounds WorkerHeartbeat.Phase strings emitted over live streams.
	MaxHeartbeatPhaseLength = 64
	// MaxHeartbeatMessageBytes bounds WorkerHeartbeat.Message strings emitted over live streams.
	MaxHeartbeatMessageBytes = 512
	// MaxLogMessageBytes bounds redacted execution log lines per OpenAPI ExecutionSSELogEvent (4096).
	MaxLogMessageBytes = 4096

	// DefaultBrokerLogRateLimit bounds steady-state log events/sec per execution.
	DefaultBrokerLogRateLimit = 50.0
	// DefaultBrokerLogRateBurst bounds log bursts per execution before rate-limiting drops excess lines.
	DefaultBrokerLogRateBurst = 100
	// DefaultBrokerLiveMsgBuffer bounds non-frame control messages queued per /live subscriber.
	DefaultBrokerLiveMsgBuffer = 64

	// BrokerEventStatus represents an execution status / lifecycle transition event.
	BrokerEventStatus = "status"
	// BrokerEventCompleted represents a terminal execution completion/failure/cancel/timeout event.
	BrokerEventCompleted = "completed"
	// BrokerEventMetric represents live or final execution count/duration telemetry.
	BrokerEventMetric = "metric"
	// BrokerEventHeartbeat represents a keep-alive / worker heartbeat telemetry event.
	BrokerEventHeartbeat = "heartbeat"
	// BrokerEventLog represents a redacted container stdout/stderr or worker log event.
	BrokerEventLog = "log"
	// BrokerEventSession represents a browser_sessions lifecycle/frame metadata update.
	BrokerEventSession = "session"
	// BrokerEventStep represents a live execution step telemetry update.
	BrokerEventStep = "step"

	// ReplayModeIncremental indicates missed events were replayed cleanly from the in-memory ring buffer.
	ReplayModeIncremental = "incremental_replay"
	// ReplayModeSnapshot indicates the caller must reconcile from a PostgreSQL snapshot before streaming live events.
	ReplayModeSnapshot = "snapshot_on_reconnect"
)

var (
	// ErrBrokerClosed indicates the EventBroker has been shut down and rejects new subscriptions.
	ErrBrokerClosed = errors.New("execution: event broker is closed")

	ansiEscapeRegex     = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	internalPathRegex   = regexp.MustCompile(`(^|[\s=:'"])(/(?:work|tmp|var|etc|home|root|run/sentriq|opt/sentriq)/[^\s"'` + "`" + `,;)}\]]*)`)
	safePhaseCharsRegex = regexp.MustCompile(`[^a-zA-Z0-9._:-]+`)
)

// BrokerConfig configures bounded buffering, terminal retention, and wall clock behavior for EventBroker.
type BrokerConfig struct {
	RingCapacity         int
	SubscriberBuffer     int
	LiveSubscriberBuffer int
	TerminalTTL          time.Duration
	LogRateLimitPerSec   float64
	LogRateBurst         int
	MinFrameInterval     time.Duration
	NowFunc              func() time.Time
}

// BrokerStatusPayload matches OpenAPI ExecutionSSEStatusEvent semantics.
type BrokerStatusPayload struct {
	ExecutionID      string         `json:"execution_id"`
	Status           string         `json:"status"`
	Phase            *string        `json:"phase,omitempty"`
	Execution        Job            `json:"execution"`
	Result           *ResultSummary `json:"result,omitempty"`
	ObservedAt       time.Time      `json:"observed_at"`
	StreamTerminated bool           `json:"stream_terminated"`
}

// BrokerMetricPayload matches OpenAPI ExecutionSSEMetricEvent semantics.
type BrokerMetricPayload struct {
	ExecutionID   string    `json:"execution_id"`
	Passed        int       `json:"passed"`
	Failed        int       `json:"failed"`
	Skipped       int       `json:"skipped"`
	Error         int       `json:"error"`
	FindingsCount int       `json:"findings_count"`
	DurationMs    int64     `json:"duration_ms"`
	Timestamp     time.Time `json:"timestamp"`
}

// BrokerHeartbeatPayload matches OpenAPI ExecutionSSEHeartbeatEvent with optional sanitized telemetry.
type BrokerHeartbeatPayload struct {
	ExecutionID string    `json:"execution_id"`
	Status      string    `json:"status"`
	Phase       *string   `json:"phase,omitempty"`
	Message     *string   `json:"message,omitempty"`
	Timestamp   time.Time `json:"timestamp"`
}

// BrokerLogPayload matches OpenAPI ExecutionSSELogEvent.
type BrokerLogPayload struct {
	ExecutionID string    `json:"execution_id"`
	Stream      string    `json:"stream"`
	Level       string    `json:"level"`
	Message     string    `json:"message"`
	Timestamp   time.Time `json:"timestamp"`
}

// LiveStepTelemetry matches OpenAPI LiveStreamStepTelemetry.
type LiveStepTelemetry struct {
	ExecutionID   string    `json:"execution_id"`
	TestCaseID    string    `json:"test_case_id"`
	StepIndex     int       `json:"step_index"`
	Action        string    `json:"action"`
	TargetLocator string    `json:"target_locator"`
	Status        string    `json:"status"`
	ActualOutput  string    `json:"actual_output"`
	ErrorMessage  *string   `json:"error_message,omitempty"`
	DurationMs    int64     `json:"duration_ms"`
	Timestamp     time.Time `json:"timestamp"`
}

// LiveFrame holds a validated pre-masked JPEG frame for coalescing relay (never stored in ring buffer).
type LiveFrame struct {
	ExecutionID   string
	FrameSequence uint64
	Timestamp     time.Time
	Data          []byte
}

// BrokerEvent represents a single ordered execution monitoring event emitted by EventBroker.
type BrokerEvent struct {
	SequenceID  uint64                  `json:"sequence_id"`
	ExecutionID string                  `json:"execution_id"`
	Type        string                  `json:"type"`
	Timestamp   time.Time               `json:"timestamp"`
	Status      *BrokerStatusPayload    `json:"status,omitempty"`
	Metric      *BrokerMetricPayload    `json:"metric,omitempty"`
	Heartbeat   *BrokerHeartbeatPayload `json:"heartbeat,omitempty"`
	Log         *BrokerLogPayload       `json:"log,omitempty"`
	Session     *BrowserSession         `json:"session,omitempty"`
	Step        *LiveStepTelemetry      `json:"step,omitempty"`
}

// LiveSubscription streams ordered control/telemetry messages plus coalesced pre-masked JPEG frames
// for a single execution_id without retaining binary frames in the historical SSE ring buffer.
type LiveSubscription struct {
	ExecutionID           string
	LatestSession         *BrowserSession
	LatestStep            *LiveStepTelemetry
	TerminalAlreadyClosed bool

	msgCh         chan BrokerEvent
	frameCh       chan LiveFrame
	stream        *execStream
	broker        *EventBroker
	closed        bool
	droppedFrames atomic.Uint64
	droppedMsgs   atomic.Uint64
	closeOnce     sync.Once
}

// Messages returns the bounded ordered control/telemetry event channel.
func (s *LiveSubscription) Messages() <-chan BrokerEvent {
	return s.msgCh
}

// Frames returns the 1-slot coalescing pre-masked JPEG frame channel (stale frames overwritten cleanly).
func (s *LiveSubscription) Frames() <-chan LiveFrame {
	return s.frameCh
}

// DroppedFrames returns the number of stale JPEG frames coalesced/dropped due to slow reading.
func (s *LiveSubscription) DroppedFrames() uint64 {
	return s.droppedFrames.Load()
}

// DroppedMessages returns the number of non-frame control messages dropped due to backpressure.
func (s *LiveSubscription) DroppedMessages() uint64 {
	return s.droppedMsgs.Load()
}

// Close detaches the live subscriber idempotently without blocking.
func (s *LiveSubscription) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.broker.unsubscribeLive(s.ExecutionID, s)
	})
}

// Subscription represents an active subscriber attached to one canonical execution_id stream.
type Subscription struct {
	ExecutionID            string
	ReplayMode             string
	SnapshotResyncRequired bool
	Replay                 []BrokerEvent
	TerminalAlreadyClosed  bool

	ch         chan BrokerEvent
	stream     *execStream
	broker     *EventBroker
	closed     bool
	overflowed atomic.Bool
	dropped    atomic.Uint64
	closeOnce  sync.Once
}

// Events returns the read-only live event channel, which closes deterministically on
// terminal execution completion, explicit Close, or broker shutdown.
func (s *Subscription) Events() <-chan BrokerEvent {
	return s.ch
}

// Overflowed reports whether slow consumption caused one or more buffered events to be dropped.
func (s *Subscription) Overflowed() bool {
	return s.overflowed.Load()
}

// DroppedCount returns the number of events dropped due to subscriber backpressure.
func (s *Subscription) DroppedCount() uint64 {
	return s.dropped.Load()
}

// Close detaches the subscriber from the EventBroker idempotently and without blocking.
func (s *Subscription) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.broker.unsubscribe(s.ExecutionID, s)
	})
}

type logRateLimiter struct {
	tokens     float64
	lastRefill time.Time
	rate       float64
	burst      float64
}

func (l *logRateLimiter) allow(now time.Time) bool {
	if l.rate <= 0 || l.burst <= 0 {
		return true
	}
	if l.lastRefill.IsZero() {
		l.lastRefill = now
		l.tokens = l.burst
	} else if now.After(l.lastRefill) {
		elapsed := now.Sub(l.lastRefill).Seconds()
		l.tokens += elapsed * l.rate
		if l.tokens > l.burst {
			l.tokens = l.burst
		}
		l.lastRefill = now
	}
	if l.tokens < 1.0 {
		return false
	}
	l.tokens -= 1.0
	return true
}

type execStream struct {
	mu              sync.Mutex
	execID          string
	lastSeq         uint64
	frameSeq        uint64
	lastFrameAt     time.Time
	ring            []BrokerEvent
	ringCap         int
	subscribers     map[*Subscription]struct{}
	liveSubscribers map[*LiveSubscription]struct{}
	latestSession   *BrowserSession
	latestStep      *LiveStepTelemetry
	logLimiter      logRateLimiter
	closed          bool
	closedAt        time.Time
	expiresAt       time.Time
	evictTimer      *time.Timer
}

// EventBroker provides single-instance, isolated, non-blocking pub/sub with bounded replay
// keyed strictly by canonical execution_id. Binary viewport frames are never stored here.
type EventBroker struct {
	cfg BrokerConfig

	mu      sync.Mutex
	closed  bool
	streams map[string]*execStream
}

// NewEventBroker constructs a validated EventBroker enforcing bounded ring capacity and backpressure limits.
func NewEventBroker(cfg BrokerConfig) *EventBroker {
	if cfg.RingCapacity <= 0 || cfg.RingCapacity > DefaultBrokerRingCapacity {
		cfg.RingCapacity = DefaultBrokerRingCapacity
	}
	if cfg.SubscriberBuffer <= 0 {
		cfg.SubscriberBuffer = DefaultBrokerSubscriberBuffer
	}
	if cfg.LiveSubscriberBuffer <= 0 {
		cfg.LiveSubscriberBuffer = DefaultBrokerLiveMsgBuffer
	}
	if cfg.TerminalTTL <= 0 {
		cfg.TerminalTTL = DefaultBrokerTerminalTTL
	}
	if cfg.LogRateLimitPerSec <= 0 {
		cfg.LogRateLimitPerSec = DefaultBrokerLogRateLimit
	}
	if cfg.LogRateBurst <= 0 {
		cfg.LogRateBurst = DefaultBrokerLogRateBurst
	}
	if cfg.MinFrameInterval <= 0 {
		cfg.MinFrameInterval = MinLiveFrameInterval
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = func() time.Time { return time.Now().UTC() }
	}
	return &EventBroker{
		cfg:     cfg,
		streams: make(map[string]*execStream),
	}
}

// PublishStatus emits an ordered status event (and terminal completed event + closes subscribers when terminal).
func (b *EventBroker) PublishStatus(job Job, res *ResultSummary, phase string) {
	if b == nil {
		return
	}
	execID, ok := project.NormalizeUUID(job.ID)
	if !ok {
		return
	}
	sanitizedJob := sanitizeJobForEvent(job)
	var phasePtr *string
	if cleanPhase := SanitizeHeartbeatPhase(phase); cleanPhase != "" {
		phasePtr = &cleanPhase
	}
	var resCopy *ResultSummary
	if res != nil {
		r := sanitizeResultForEvent(*res)
		resCopy = &r
	}
	now := b.cfg.NowFunc().UTC()

	isTerm := IsTerminal(sanitizedJob.Status)
	events := make([]BrokerEvent, 0, 2)
	events = append(events, BrokerEvent{
		ExecutionID: execID,
		Type:        BrokerEventStatus,
		Timestamp:   now,
		Status: &BrokerStatusPayload{
			ExecutionID:      execID,
			Status:           sanitizedJob.Status,
			Phase:            phasePtr,
			Execution:        sanitizedJob,
			Result:           resCopy,
			ObservedAt:       now,
			StreamTerminated: isTerm,
		},
	})
	if isTerm {
		events = append(events, BrokerEvent{
			ExecutionID: execID,
			Type:        BrokerEventCompleted,
			Timestamp:   now,
			Status: &BrokerStatusPayload{
				ExecutionID:      execID,
				Status:           sanitizedJob.Status,
				Phase:            phasePtr,
				Execution:        sanitizedJob,
				Result:           resCopy,
				ObservedAt:       now,
				StreamTerminated: true,
			},
		})
	}
	b.publishBatch(execID, events, isTerm, now)
}

// PublishMetric emits an ordered metric event for executionID.
func (b *EventBroker) PublishMetric(metric BrokerMetricPayload) {
	if b == nil {
		return
	}
	execID, ok := project.NormalizeUUID(metric.ExecutionID)
	if !ok {
		return
	}
	ts := metric.Timestamp.UTC()
	if ts.IsZero() {
		ts = b.cfg.NowFunc().UTC()
	}
	metric.ExecutionID = execID
	metric.Timestamp = ts
	b.publishBatch(execID, []BrokerEvent{{
		ExecutionID: execID,
		Type:        BrokerEventMetric,
		Timestamp:   ts,
		Metric:      &metric,
	}}, false, ts)
}

// PublishHeartbeat emits a sanitized heartbeat event containing optional redacted worker Phase and Message.
func (b *EventBroker) PublishHeartbeat(executionID, status, phase, message string, at time.Time) {
	if b == nil {
		return
	}
	execID, ok := project.NormalizeUUID(executionID)
	if !ok {
		return
	}
	ts := at.UTC()
	if ts.IsZero() {
		ts = b.cfg.NowFunc().UTC()
	}

	var phasePtr, msgPtr *string
	if cleanPhase := SanitizeHeartbeatPhase(phase); cleanPhase != "" {
		phasePtr = &cleanPhase
	}
	if cleanMsg := RedactExecutionText(message, MaxHeartbeatMessageBytes); cleanMsg != "" {
		msgPtr = &cleanMsg
	}

	b.publishBatch(execID, []BrokerEvent{{
		ExecutionID: execID,
		Type:        BrokerEventHeartbeat,
		Timestamp:   ts,
		Heartbeat: &BrokerHeartbeatPayload{
			ExecutionID: execID,
			Status:      strings.TrimSpace(status),
			Phase:       phasePtr,
			Message:     msgPtr,
			Timestamp:   ts,
		},
	}}, false, ts)
}

// PublishLog redacts, truncates (<= 4096 bytes), rate-limits per execution, and publishes a log event.
// Returns true if emitted, false if skipped/empty/rate-limited/terminal.
func (b *EventBroker) PublishLog(executionID, streamName, level, line string, at time.Time) bool {
	if b == nil {
		return false
	}
	execID, ok := project.NormalizeUUID(executionID)
	if !ok {
		return false
	}
	cleanMsg := redactBoundedLogMessage(line, MaxLogMessageBytes)
	if cleanMsg == "" {
		return false
	}
	normStream := normalizeLogStream(streamName)
	normLevel := normalizeLogLevel(level, normStream)

	ts := at.UTC()
	if ts.IsZero() {
		ts = b.cfg.NowFunc().UTC()
	}
	now := b.cfg.NowFunc().UTC()

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return false
	}
	b.pruneExpiredLocked(now)
	stream := b.getOrCreateStreamLocked(execID)
	b.mu.Unlock()

	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.closed {
		return false
	}
	if !stream.logLimiter.allow(now) {
		return false
	}

	stream.lastSeq++
	ev := BrokerEvent{
		SequenceID:  stream.lastSeq,
		ExecutionID: execID,
		Type:        BrokerEventLog,
		Timestamp:   ts,
		Log: &BrokerLogPayload{
			ExecutionID: execID,
			Stream:      normStream,
			Level:       normLevel,
			Message:     cleanMsg,
			Timestamp:   ts,
		},
	}
	stream.appendRingLocked(ev)
	stream.fanOutLocked(ev, false)
	return true
}

// PublishBrowserSession updates live browser session state for /live subscribers (not retained in SSE ring).
func (b *EventBroker) PublishBrowserSession(sess BrowserSession) {
	if b == nil {
		return
	}
	execID, ok := project.NormalizeUUID(sess.ExecutionJobID)
	if !ok {
		return
	}
	now := b.cfg.NowFunc().UTC()
	sessCopy := cloneBrowserSession(sess)

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.pruneExpiredLocked(now)
	stream := b.getOrCreateStreamLocked(execID)
	b.mu.Unlock()

	stream.mu.Lock()
	defer stream.mu.Unlock()
	stream.latestSession = &sessCopy
	if stream.closed && sess.StreamStatus != BrowserStreamClosed {
		return
	}
	ev := BrokerEvent{
		SequenceID:  stream.lastSeq,
		ExecutionID: execID,
		Type:        BrokerEventSession,
		Timestamp:   now,
		Session:     &sessCopy,
	}
	stream.fanOutLiveMessageLocked(ev, sess.StreamStatus == BrowserStreamClosed)
}

// PublishLiveStep sanitizes and relays live step telemetry to /live subscribers without touching DB test_case_executions.
func (b *EventBroker) PublishLiveStep(step LiveStepTelemetry) {
	if b == nil {
		return
	}
	execID, ok := project.NormalizeUUID(step.ExecutionID)
	if !ok {
		return
	}
	now := b.cfg.NowFunc().UTC()
	if step.Timestamp.IsZero() {
		step.Timestamp = now
	}
	cleanStep := cloneLiveStep(step)
	cleanStep.ExecutionID = execID
	cleanStep.Action = RedactExecutionText(cleanStep.Action, 40)
	cleanStep.TargetLocator = RedactExecutionText(cleanStep.TargetLocator, 512)
	cleanStep.ActualOutput = RedactExecutionText(cleanStep.ActualOutput, 1024)
	if cleanStep.ErrorMessage != nil {
		cleanErr := RedactExecutionText(*cleanStep.ErrorMessage, 512)
		cleanStep.ErrorMessage = &cleanErr
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.pruneExpiredLocked(now)
	stream := b.getOrCreateStreamLocked(execID)
	b.mu.Unlock()

	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.closed {
		return
	}
	stream.latestStep = &cleanStep
	ev := BrokerEvent{
		SequenceID:  stream.lastSeq,
		ExecutionID: execID,
		Type:        BrokerEventStep,
		Timestamp:   cleanStep.Timestamp,
		Step:        &cleanStep,
	}
	stream.fanOutLiveMessageLocked(ev, false)
}

// PublishLiveFrame validates JPEG signature/size, enforces <= 4 FPS per execution, and pushes
// directly to per-subscriber coalescing frame channels without storing binary frames in the ring buffer.
func (b *EventBroker) PublishLiveFrame(executionID string, data []byte, at time.Time) (LiveFrame, bool) {
	if b == nil {
		return LiveFrame{}, false
	}
	execID, ok := project.NormalizeUUID(executionID)
	if !ok {
		return LiveFrame{}, false
	}
	if _, _, err := ValidateJPEGFrame(data); err != nil {
		return LiveFrame{}, false
	}
	now := b.cfg.NowFunc().UTC()
	ts := at.UTC()
	if ts.IsZero() {
		ts = now
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return LiveFrame{}, false
	}
	b.pruneExpiredLocked(now)
	stream := b.getOrCreateStreamLocked(execID)
	b.mu.Unlock()

	stream.mu.Lock()
	defer stream.mu.Unlock()
	if stream.closed {
		return LiveFrame{}, false
	}
	if !stream.lastFrameAt.IsZero() && now.Sub(stream.lastFrameAt) < b.cfg.MinFrameInterval {
		return LiveFrame{}, false
	}

	stream.lastFrameAt = now
	stream.frameSeq++
	frame := LiveFrame{
		ExecutionID:   execID,
		FrameSequence: stream.frameSeq,
		Timestamp:     ts,
		Data:          bytes.Clone(data),
	}
	stream.fanOutFrameLocked(frame)
	return frame, true
}

// SubscribeLive attaches a /live WebSocket subscriber receiving ordered messages and coalesced JPEG frames.
func (b *EventBroker) SubscribeLive(ctx context.Context, rawExecutionID string) (*LiveSubscription, error) {
	if b == nil {
		return nil, ErrBrokerClosed
	}
	execID, ok := project.NormalizeUUID(rawExecutionID)
	if !ok {
		return nil, ErrValidation
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	now := b.cfg.NowFunc().UTC()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, ErrBrokerClosed
	}
	b.pruneExpiredLocked(now)
	stream := b.getOrCreateStreamLocked(execID)
	b.mu.Unlock()

	stream.mu.Lock()
	defer stream.mu.Unlock()

	var sessPtr *BrowserSession
	if stream.latestSession != nil {
		sCopy := cloneBrowserSession(*stream.latestSession)
		sessPtr = &sCopy
	}
	var stepPtr *LiveStepTelemetry
	if stream.latestStep != nil {
		stCopy := cloneLiveStep(*stream.latestStep)
		stepPtr = &stCopy
	}

	sub := &LiveSubscription{
		ExecutionID:           execID,
		LatestSession:         sessPtr,
		LatestStep:            stepPtr,
		TerminalAlreadyClosed: stream.closed,
		msgCh:                 make(chan BrokerEvent, b.cfg.LiveSubscriberBuffer),
		frameCh:               make(chan LiveFrame, 1),
		stream:                stream,
		broker:                b,
	}

	if stream.closed {
		sub.closed = true
		close(sub.msgCh)
		close(sub.frameCh)
		return sub, nil
	}

	stream.liveSubscribers[sub] = struct{}{}
	return sub, nil
}

func (b *EventBroker) publishBatch(execID string, events []BrokerEvent, terminal bool, now time.Time) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.pruneExpiredLocked(now)
	stream := b.getOrCreateStreamLocked(execID)
	b.mu.Unlock()

	stream.mu.Lock()
	if stream.closed {
		stream.mu.Unlock()
		return
	}

	for i := range events {
		stream.lastSeq++
		events[i].SequenceID = stream.lastSeq
		stream.appendRingLocked(events[i])
		isFinalItem := terminal && i == len(events)-1
		stream.fanOutLocked(events[i], isFinalItem)
	}

	if terminal {
		stream.closed = true
		stream.closedAt = now
		stream.expiresAt = now.Add(b.cfg.TerminalTTL)
		stream.closeAllSubscribersLocked()
		stream.evictTimer = time.AfterFunc(b.cfg.TerminalTTL, func() {
			b.evictExpiredStream(execID, stream)
		})
	}
	stream.mu.Unlock()
}

// Subscribe attaches a live subscriber for executionID, returning incremental replay events
// when lastEventID falls within the bounded ring buffer, or SnapshotResyncRequired=true otherwise.
func (b *EventBroker) Subscribe(ctx context.Context, rawExecutionID, lastEventID string) (*Subscription, error) {
	if b == nil {
		return nil, ErrBrokerClosed
	}
	execID, ok := project.NormalizeUUID(rawExecutionID)
	if !ok {
		return nil, ErrValidation
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}

	now := b.cfg.NowFunc().UTC()

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, ErrBrokerClosed
	}
	b.pruneExpiredLocked(now)
	stream := b.getOrCreateStreamLocked(execID)
	b.mu.Unlock()

	parsedCursor, hasValidCursor := parseEventCursor(lastEventID)

	stream.mu.Lock()
	defer stream.mu.Unlock()

	replayMode := ReplayModeSnapshot
	snapshotNeeded := true
	var replay []BrokerEvent

	if hasValidCursor && stream.lastSeq > 0 && len(stream.ring) > 0 {
		oldestSeq := stream.ring[0].SequenceID
		if parsedCursor <= stream.lastSeq && parsedCursor+1 >= oldestSeq {
			replayMode = ReplayModeIncremental
			snapshotNeeded = false
			for _, ev := range stream.ring {
				if ev.SequenceID > parsedCursor {
					replay = append(replay, cloneBrokerEvent(ev))
				}
			}
		}
	}

	sub := &Subscription{
		ExecutionID:            execID,
		ReplayMode:             replayMode,
		SnapshotResyncRequired: snapshotNeeded,
		Replay:                 replay,
		TerminalAlreadyClosed:  stream.closed,
		ch:                     make(chan BrokerEvent, b.cfg.SubscriberBuffer),
		stream:                 stream,
		broker:                 b,
	}

	if stream.closed {
		sub.closed = true
		close(sub.ch)
		return sub, nil
	}

	stream.subscribers[sub] = struct{}{}
	return sub, nil
}

// EvictExpired removes any terminal streams whose post-terminal TTL has elapsed.
func (b *EventBroker) EvictExpired() int {
	if b == nil {
		return 0
	}
	now := b.cfg.NowFunc().UTC()
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pruneExpiredLocked(now)
}

// StreamCount returns the number of execution streams currently retained by the broker.
func (b *EventBroker) StreamCount() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.streams)
}

// SubscriberCount returns the number of active live subscribers attached to executionID.
func (b *EventBroker) SubscriberCount(rawExecutionID string) int {
	if b == nil {
		return 0
	}
	execID, ok := project.NormalizeUUID(rawExecutionID)
	if !ok {
		return 0
	}
	b.mu.Lock()
	stream := b.streams[execID]
	b.mu.Unlock()
	if stream == nil {
		return 0
	}
	stream.mu.Lock()
	defer stream.mu.Unlock()
	return len(stream.subscribers)
}

// Close shuts down the EventBroker deterministically, stopping TTL timers and closing all active subscribers.
func (b *EventBroker) Close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	streams := make([]*execStream, 0, len(b.streams))
	for _, s := range b.streams {
		streams = append(streams, s)
	}
	clear(b.streams)
	b.mu.Unlock()

	for _, s := range streams {
		s.mu.Lock()
		if s.evictTimer != nil {
			s.evictTimer.Stop()
			s.evictTimer = nil
		}
		s.closed = true
		s.closeAllSubscribersLocked()
		s.mu.Unlock()
	}
}

func (b *EventBroker) unsubscribe(execID string, sub *Subscription) {
	b.mu.Lock()
	stream := b.streams[execID]
	b.mu.Unlock()
	if stream == nil {
		return
	}

	var shouldDeleteEmpty bool
	stream.mu.Lock()
	if !sub.closed {
		sub.closed = true
		delete(stream.subscribers, sub)
		close(sub.ch)
	} else {
		delete(stream.subscribers, sub)
	}
	shouldDeleteEmpty = len(stream.subscribers) == 0 && len(stream.liveSubscribers) == 0 && stream.lastSeq == 0 && !stream.closed
	stream.mu.Unlock()

	if shouldDeleteEmpty {
		b.mu.Lock()
		if cur, ok := b.streams[execID]; ok && cur == stream {
			cur.mu.Lock()
			if len(cur.subscribers) == 0 && len(cur.liveSubscribers) == 0 && cur.lastSeq == 0 && !cur.closed {
				delete(b.streams, execID)
			}
			cur.mu.Unlock()
		}
		b.mu.Unlock()
	}
}

func (b *EventBroker) unsubscribeLive(execID string, sub *LiveSubscription) {
	b.mu.Lock()
	stream := b.streams[execID]
	b.mu.Unlock()
	if stream == nil {
		return
	}

	var shouldDeleteEmpty bool
	stream.mu.Lock()
	if !sub.closed {
		sub.closed = true
		delete(stream.liveSubscribers, sub)
		close(sub.msgCh)
		close(sub.frameCh)
	} else {
		delete(stream.liveSubscribers, sub)
	}
	shouldDeleteEmpty = len(stream.subscribers) == 0 && len(stream.liveSubscribers) == 0 && stream.lastSeq == 0 && !stream.closed
	stream.mu.Unlock()

	if shouldDeleteEmpty {
		b.mu.Lock()
		if cur, ok := b.streams[execID]; ok && cur == stream {
			cur.mu.Lock()
			if len(cur.subscribers) == 0 && len(cur.liveSubscribers) == 0 && cur.lastSeq == 0 && !cur.closed {
				delete(b.streams, execID)
			}
			cur.mu.Unlock()
		}
		b.mu.Unlock()
	}
}

func (b *EventBroker) getOrCreateStreamLocked(execID string) *execStream {
	if s, ok := b.streams[execID]; ok {
		return s
	}
	s := &execStream{
		execID:          execID,
		ring:            make([]BrokerEvent, 0, min(b.cfg.RingCapacity, 32)),
		ringCap:         b.cfg.RingCapacity,
		subscribers:     make(map[*Subscription]struct{}),
		liveSubscribers: make(map[*LiveSubscription]struct{}),
		logLimiter: logRateLimiter{
			rate:  b.cfg.LogRateLimitPerSec,
			burst: float64(b.cfg.LogRateBurst),
		},
	}
	b.streams[execID] = s
	return s
}

func (b *EventBroker) evictExpiredStream(execID string, target *execStream) {
	now := b.cfg.NowFunc().UTC()
	b.mu.Lock()
	defer b.mu.Unlock()
	cur, ok := b.streams[execID]
	if !ok || cur != target {
		return
	}
	cur.mu.Lock()
	if cur.closed && !now.Before(cur.expiresAt) {
		if cur.evictTimer != nil {
			cur.evictTimer.Stop()
			cur.evictTimer = nil
		}
		cur.closeAllSubscribersLocked()
		delete(b.streams, execID)
	}
	cur.mu.Unlock()
}

func (b *EventBroker) pruneExpiredLocked(now time.Time) int {
	removed := 0
	for execID, s := range b.streams {
		s.mu.Lock()
		expired := s.closed && !now.Before(s.expiresAt)
		if expired {
			if s.evictTimer != nil {
				s.evictTimer.Stop()
				s.evictTimer = nil
			}
			s.closeAllSubscribersLocked()
			delete(b.streams, execID)
			removed++
		}
		s.mu.Unlock()
	}
	return removed
}

func (s *execStream) appendRingLocked(ev BrokerEvent) {
	if s.ringCap <= 0 {
		return
	}
	if len(s.ring) >= s.ringCap {
		copy(s.ring, s.ring[1:])
		s.ring[len(s.ring)-1] = cloneBrokerEvent(ev)
		return
	}
	s.ring = append(s.ring, cloneBrokerEvent(ev))
}

func (s *execStream) fanOutLocked(ev BrokerEvent, forceLatestOnFull bool) {
	for sub := range s.subscribers {
		if sub.closed {
			continue
		}
		cloned := cloneBrokerEvent(ev)
		select {
		case sub.ch <- cloned:
		default:
			sub.overflowed.Store(true)
			sub.dropped.Add(1)
			if forceLatestOnFull {
				select {
				case <-sub.ch:
				default:
				}
				select {
				case sub.ch <- cloned:
				default:
				}
			}
		}
	}
	s.fanOutLiveMessageLocked(ev, forceLatestOnFull)
}

func (s *execStream) fanOutLiveMessageLocked(ev BrokerEvent, forceLatestOnFull bool) {
	for lsub := range s.liveSubscribers {
		if lsub.closed {
			continue
		}
		cloned := cloneBrokerEvent(ev)
		select {
		case lsub.msgCh <- cloned:
		default:
			lsub.droppedMsgs.Add(1)
			if forceLatestOnFull {
				select {
				case <-lsub.msgCh:
				default:
				}
				select {
				case lsub.msgCh <- cloned:
				default:
				}
			}
		}
	}
}

func (s *execStream) fanOutFrameLocked(frame LiveFrame) {
	for lsub := range s.liveSubscribers {
		if lsub.closed {
			continue
		}
		frameCopy := LiveFrame{
			ExecutionID:   frame.ExecutionID,
			FrameSequence: frame.FrameSequence,
			Timestamp:     frame.Timestamp,
			Data:          frame.Data,
		}
		select {
		case lsub.frameCh <- frameCopy:
		default:
			// Coalesce stale buffered frame so slow subscribers receive the newest frame without stalling.
			lsub.droppedFrames.Add(1)
			select {
			case <-lsub.frameCh:
			default:
			}
			select {
			case lsub.frameCh <- frameCopy:
			default:
			}
		}
	}
}

func (s *execStream) closeAllSubscribersLocked() {
	for sub := range s.subscribers {
		if !sub.closed {
			sub.closed = true
			close(sub.ch)
		}
		delete(s.subscribers, sub)
	}
	for lsub := range s.liveSubscribers {
		if !lsub.closed {
			lsub.closed = true
			// Drain any unread stale frame upon terminal closure.
			select {
			case <-lsub.frameCh:
			default:
			}
			close(lsub.msgCh)
			close(lsub.frameCh)
		}
		delete(s.liveSubscribers, lsub)
	}
}

func parseEventCursor(raw string) (uint64, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, false
	}
	v, err := strconv.ParseUint(trimmed, 10, 64)
	if err != nil || v == 0 {
		return 0, false
	}
	return v, true
}

func sanitizeJobForEvent(job Job) Job {
	clean := job.SanitizedForAPI()
	clean.ContainerID = nil
	clean.FrozenTestCases = nil
	clean.ResourceLimits = nil
	if clean.ErrorMessage != nil {
		redacted := RedactExecutionText(*clean.ErrorMessage, MaxReasonLength)
		clean.ErrorMessage = &redacted
	}
	return clean
}

func sanitizeResultForEvent(res ResultSummary) ResultSummary {
	out := res
	if len(res.SummaryMetrics) > 0 {
		out.SummaryMetrics = append(json.RawMessage(nil), res.SummaryMetrics...)
	}
	if out.AISummary != "" {
		out.AISummary = RedactExecutionText(out.AISummary, 2000)
	}
	return out
}

func cloneBrokerEvent(ev BrokerEvent) BrokerEvent {
	out := ev
	if ev.Status != nil {
		st := *ev.Status
		if ev.Status.Phase != nil {
			p := *ev.Status.Phase
			st.Phase = &p
		}
		st.Execution = sanitizeJobForEvent(ev.Status.Execution)
		if ev.Status.Result != nil {
			r := sanitizeResultForEvent(*ev.Status.Result)
			st.Result = &r
		}
		out.Status = &st
	}
	if ev.Metric != nil {
		m := *ev.Metric
		out.Metric = &m
	}
	if ev.Heartbeat != nil {
		hb := *ev.Heartbeat
		if ev.Heartbeat.Phase != nil {
			p := *ev.Heartbeat.Phase
			hb.Phase = &p
		}
		if ev.Heartbeat.Message != nil {
			msg := *ev.Heartbeat.Message
			hb.Message = &msg
		}
		out.Heartbeat = &hb
	}
	if ev.Log != nil {
		lg := *ev.Log
		out.Log = &lg
	}
	if ev.Session != nil {
		sess := cloneBrowserSession(*ev.Session)
		out.Session = &sess
	}
	if ev.Step != nil {
		st := cloneLiveStep(*ev.Step)
		out.Step = &st
	}
	return out
}

func cloneBrowserSession(s BrowserSession) BrowserSession {
	out := s
	if s.LastFrameAt != nil {
		t := *s.LastFrameAt
		out.LastFrameAt = &t
	}
	if s.ClosedAt != nil {
		t := *s.ClosedAt
		out.ClosedAt = &t
	}
	return out
}

func cloneLiveStep(st LiveStepTelemetry) LiveStepTelemetry {
	out := st
	if st.ErrorMessage != nil {
		s := *st.ErrorMessage
		out.ErrorMessage = &s
	}
	return out
}

func redactBoundedLogMessage(raw string, maxBytes int) string {
	const truncTag = " [TRUNCATED]"
	hadTruncTag := strings.HasSuffix(strings.TrimRight(raw, "\r\n"), truncTag)
	redacted := RedactExecutionText(raw, maxBytes)
	if redacted == "" {
		return ""
	}
	if len(strings.TrimRight(raw, "\r\n")) > maxBytes && !hadTruncTag && !strings.HasSuffix(redacted, truncTag) && maxBytes > len(truncTag) {
		bodyCap := maxBytes - len(truncTag)
		if len(redacted) > bodyCap {
			cut := bodyCap
			for cut > 0 && !utf8.RuneStart(redacted[cut]) {
				cut--
			}
			redacted = strings.TrimSpace(redacted[:cut]) + truncTag
		}
	}
	return redacted
}

func normalizeLogStream(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "stdout":
		return "stdout"
	case "stderr":
		return "stderr"
	default:
		return "worker"
	}
}

func normalizeLogLevel(rawLevel, stream string) string {
	switch strings.ToLower(strings.TrimSpace(rawLevel)) {
	case "debug":
		return "debug"
	case "info":
		return "info"
	case "warn", "warning":
		return "warn"
	case "error", "err", "fatal":
		return "error"
	default:
		if stream == "stderr" {
			return "warn"
		}
		return "info"
	}
}

// SanitizeHeartbeatPhase normalizes and bounds worker phase identifiers cleanly.
func SanitizeHeartbeatPhase(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !utf8.ValidString(trimmed) {
		return ""
	}
	cleaned := safePhaseCharsRegex.ReplaceAllString(trimmed, "_")
	cleaned = strings.Trim(cleaned, "_")
	if len(cleaned) > MaxHeartbeatPhaseLength {
		cleaned = cleaned[:MaxHeartbeatPhaseLength]
	}
	return cleaned
}

// RedactExecutionText strips control characters, credentials, tokens, Authorization headers,
// URL userinfo, and host filesystem paths before publishing execution telemetry to live streams.
func RedactExecutionText(raw string, maxBytes int) string {
	if raw == "" {
		return ""
	}
	if !utf8.ValidString(raw) {
		raw = strings.ToValidUTF8(raw, "")
	}
	cleaned := ansiEscapeRegex.ReplaceAllString(raw, "")
	var b strings.Builder
	b.Grow(len(cleaned))
	for _, r := range cleaned {
		switch {
		case r == '\r' || r == '\n' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f:
			// drop control characters
		default:
			b.WriteRune(r)
		}
	}
	s := strings.TrimSpace(b.String())
	if s == "" {
		return ""
	}

	// Delegate secret/credential scrubbing to the single canonical evidence.RedactText implementation.
	s = evidence.RedactText(s)
	s = internalPathRegex.ReplaceAllString(s, "${1}[REDACTED_PATH]")

	if maxBytes > 0 && len(s) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = strings.TrimSpace(s[:cut])
	}
	return s
}

func extractMetricPayloadFromResult(execID string, res ResultSummary, now time.Time) BrokerMetricPayload {
	m := BrokerMetricPayload{
		ExecutionID: execID,
		DurationMs:  res.DurationMs,
		Timestamp:   now,
	}
	if len(res.SummaryMetrics) == 0 {
		return m
	}
	var rawMap map[string]any
	if err := json.Unmarshal(res.SummaryMetrics, &rawMap); err != nil || rawMap == nil {
		return m
	}
	metrics := maps.Clone(rawMap)
	m.Passed = readMetricInt(metrics, "passed", "pass")
	m.Failed = readMetricInt(metrics, "failed", "fail")
	m.Skipped = readMetricInt(metrics, "skipped", "skip")
	m.Error = readMetricInt(metrics, "error", "errors")
	m.FindingsCount = readMetricInt(metrics, "findings_count", "findings", "alerts", "vulnerabilities")
	return m
}

func readMetricInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		val, ok := m[k]
		if !ok || val == nil {
			continue
		}
		switch v := val.(type) {
		case float64:
			if v > 0 {
				return int(v)
			}
		case int:
			if v > 0 {
				return v
			}
		case int64:
			if v > 0 {
				return int(v)
			}
		}
	}
	return 0
}
