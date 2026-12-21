import { useCallback, useEffect, useRef, useState } from 'react';
import { ApiClientError, sentriqApiClient } from '../services/apiClient';
import type {
  BrowserSession,
  ExecutionJob,
  ExecutionJobStatus,
  ExecutionResult,
  ExecutionSSEHeartbeatEvent,
  ExecutionSSELogEvent,
  ExecutionSSEMetricEvent,
  ExecutionSSEStatusEvent,
  LiveStreamServerMessage,
  LiveStreamStepTelemetry,
  SSEReplayMode,
} from '../types/api';

export const MAX_LOG_ENTRIES = 500;
export const WS_MAX_FRAME_BYTES = 512 * 1024;
export const MAX_RECONNECT_ATTEMPTS = 8;
export const BACKOFF_BASE_MS = 1000;
export const BACKOFF_MAX_MS = 30000;

export type StreamConnectionState =
  | 'idle'
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'disconnected'
  | 'closed'
  | 'auth_error';

export interface MonitorLogEntry {
  id: string;
  sequence_id: number;
  stream: 'stdout' | 'stderr' | 'worker';
  level: 'debug' | 'info' | 'warn' | 'error';
  message: string;
  timestamp: string;
}

export interface LiveFramePreviewState {
  objectUrl: string | null;
  frameSequence: number | null;
  frameTimestamp: string | null;
  framesReceived: number;
}

export interface ExecutionMonitorState {
  sseState: StreamConnectionState;
  wsState: StreamConnectionState;
  sseReplayMode: SSEReplayMode | null;
  lastSequenceId: number;
  lastHeartbeatAt: string | null;
  liveJob: ExecutionJob | null;
  liveResult: ExecutionResult | null;
  livePhase: string | null;
  liveBrowserSession: BrowserSession | null;
  liveMetric: ExecutionSSEMetricEvent | null;
  liveSteps: LiveStreamStepTelemetry[];
  logs: MonitorLogEntry[];
  truncatedLogCount: number;
  framePreview: LiveFramePreviewState;
  streamError: string | null;
  reconnectAttempt: number;
  reconnectStreams: () => void;
}

const TERMINAL_JOB_STATUSES = new Set<ExecutionJobStatus>([
  'Completed',
  'Failed',
  'TimedOut',
  'Cancelled',
]);

export function isExecutionTerminalStatus(status?: ExecutionJobStatus | null): boolean {
  if (!status) return false;
  return TERMINAL_JOB_STATUSES.has(status);
}

export function computeReconnectDelayMs(attempt: number, randomFactor = Math.random()): number {
  const safeAttempt = Math.max(0, attempt);
  const exp = Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** safeAttempt);
  const jitter = Math.floor(Math.max(0, Math.min(1, randomFactor)) * Math.min(1000, exp * 0.2));
  return Math.min(BACKOFF_MAX_MS, exp + jitter);
}

// Defense-in-depth client-side redaction so accidental unredacted credentials never appear in UI logs.
const CLIENT_BEARER_RE = /\b(authorization|proxy-authorization)\s*:\s*(bearer|basic)\s+[^\s,;]+/gi;
const CLIENT_RAW_BEARER_RE = /\bbearer\s+[A-Za-z0-9._~+/=-]{6,}/gi;
const CLIENT_KV_SECRET_RE =
  /\b(api_key|apikey|token|secret|password|passwd|pwd|cookie|set-cookie|private_key|client_secret|access_token|refresh_token)\b(\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;&]+)/gi;
const CLIENT_KNOWN_TOKEN_RE =
  /\b(ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{16,}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?)\b/g;

export function redactMonitorText(raw: string): string {
  if (!raw) return '';
  return raw
    .replace(CLIENT_BEARER_RE, '$1: [REDACTED]')
    .replace(CLIENT_RAW_BEARER_RE, 'Bearer [REDACTED]')
    .replace(CLIENT_KV_SECRET_RE, '$1$2[REDACTED]')
    .replace(CLIENT_KNOWN_TOKEN_RE, '[REDACTED]');
}

export function isValidJpegBytes(bytes: Uint8Array): boolean {
  if (bytes.byteLength < 4 || bytes.byteLength > WS_MAX_FRAME_BYTES) {
    return false;
  }
  return bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[bytes.byteLength - 2] === 0xff && bytes[bytes.byteLength - 1] === 0xd9;
}

export function getLogEntryDedupeKey(entry: MonitorLogEntry): string {
  return entry.sequence_id > 0
    ? `seq:${entry.sequence_id}`
    : `ts:${entry.timestamp}|${entry.stream}|${entry.level}|${entry.message}`;
}

export function appendBoundedLogEntry(
  prev: MonitorLogEntry[],
  next: MonitorLogEntry,
  seenKeys: Set<string>,
  maxEntries = MAX_LOG_ENTRIES,
): { logs: MonitorLogEntry[]; added: boolean; evictedCount: number } {
  const dedupeKey = getLogEntryDedupeKey(next);

  if (seenKeys.has(dedupeKey)) {
    return { logs: prev, added: false, evictedCount: 0 };
  }
  seenKeys.add(dedupeKey);

  // Cap dedupe key set memory cleanly so long runs do not grow unbounded.
  if (seenKeys.size > maxEntries * 4) {
    const oldest = seenKeys.values().next().value;
    if (oldest !== undefined) {
      seenKeys.delete(oldest);
    }
  }

  const combined = [...prev, next];
  if (combined.length <= maxEntries) {
    return { logs: combined, added: true, evictedCount: 0 };
  }
  const evictedCount = combined.length - maxEntries;
  return {
    logs: combined.slice(evictedCount),
    added: true,
    evictedCount,
  };
}

function getCloseAuthErrorMessage(err: unknown): { isAuthOrOwnership: boolean; message: string } {
  if (err instanceof ApiClientError) {
    if (err.status === 401) {
      return { isAuthOrOwnership: true, message: err.message || 'Authentication required. Please sign in again.' };
    }
    if (err.status === 403) {
      return { isAuthOrOwnership: true, message: err.message || 'You do not have permission to monitor this execution.' };
    }
    if (err.status === 404) {
      return { isAuthOrOwnership: true, message: err.message || 'Execution resource was not found.' };
    }
  }
  return { isAuthOrOwnership: false, message: '' };
}

export interface UseExecutionMonitorOptions {
  executionId: string | undefined;
  initialStatus?: ExecutionJobStatus | null;
  enabled: boolean;
  onTerminalReached?: () => void;
  onStepsSignal?: () => void;
}

export function useExecutionMonitor({
  executionId,
  initialStatus,
  enabled,
  onTerminalReached,
  onStepsSignal,
}: UseExecutionMonitorOptions): ExecutionMonitorState {
  const [sseState, setSseState] = useState<StreamConnectionState>('idle');
  const [wsState, setWsState] = useState<StreamConnectionState>('idle');
  const [sseReplayMode, setSseReplayMode] = useState<SSEReplayMode | null>(null);
  const [lastSequenceId, setLastSequenceId] = useState(0);
  const [lastHeartbeatAt, setLastHeartbeatAt] = useState<string | null>(null);
  const [liveJob, setLiveJob] = useState<ExecutionJob | null>(null);
  const [liveResult, setLiveResult] = useState<ExecutionResult | null>(null);
  const [livePhase, setLivePhase] = useState<string | null>(null);
  const [liveBrowserSession, setLiveBrowserSession] = useState<BrowserSession | null>(null);
  const [liveMetric, setLiveMetric] = useState<ExecutionSSEMetricEvent | null>(null);
  const [liveSteps, setLiveSteps] = useState<LiveStreamStepTelemetry[]>([]);
  const [logState, setLogState] = useState<{ logs: MonitorLogEntry[]; truncatedLogCount: number }>({
    logs: [],
    truncatedLogCount: 0,
  });
  const [framePreview, setFramePreview] = useState<LiveFramePreviewState>({
    objectUrl: null,
    frameSequence: null,
    frameTimestamp: null,
    framesReceived: 0,
  });
  const [streamError, setStreamError] = useState<string | null>(null);
  const [reconnectAttempt, setReconnectAttempt] = useState(0);
  const [manualConnectNonce, setManualConnectNonce] = useState(0);

  const onTerminalRef = useRef(onTerminalReached);
  onTerminalRef.current = onTerminalReached;
  const onStepsSignalRef = useRef(onStepsSignal);
  onStepsSignalRef.current = onStepsSignal;

  const currentFrameUrlRef = useRef<string | null>(null);
  const seenLogKeysRef = useRef<Set<string>>(new Set());
  const maxMetricSeqRef = useRef(0);
  const pendingFrameMetaRef = useRef<{ sequence: number | null; timestamp: string | null }>({
    sequence: null,
    timestamp: null,
  });
  const stepRefreshTimerRef = useRef<number | null>(null);

  const revokeCurrentFrameUrl = useCallback(() => {
    const prev = currentFrameUrlRef.current;
    if (prev) {
      URL.revokeObjectURL(prev);
      currentFrameUrlRef.current = null;
    }
  }, []);

  const reconnectStreams = useCallback(() => {
    setStreamError(null);
    setReconnectAttempt(0);
    setManualConnectNonce((n) => n + 1);
  }, []);

  // Reset per-execution transient telemetry whenever executionId switches.
  useEffect(() => {
    revokeCurrentFrameUrl();
    seenLogKeysRef.current = new Set();
    maxMetricSeqRef.current = 0;
    pendingFrameMetaRef.current = { sequence: null, timestamp: null };
    setLiveJob(null);
    setLiveResult(null);
    setLivePhase(null);
    setLiveBrowserSession(null);
    setLiveMetric(null);
    setLiveSteps([]);
    setLogState({ logs: [], truncatedLogCount: 0 });
    setSseReplayMode(null);
    setLastSequenceId(0);
    setLastHeartbeatAt(null);
    setStreamError(null);
    setReconnectAttempt(0);
    setFramePreview({
      objectUrl: null,
      frameSequence: null,
      frameTimestamp: null,
      framesReceived: 0,
    });
  }, [executionId, revokeCurrentFrameUrl]);

  const isInitialTerminal = isExecutionTerminalStatus(initialStatus);

  useEffect(() => {
    if (!executionId || !enabled) {
      setSseState('idle');
      setWsState('idle');
      return;
    }

    if (isInitialTerminal) {
      setSseState('closed');
      setWsState('closed');
      return;
    }

    let disposed = false;
    let isTerminal = false;
    let sseSource: EventSource | null = null;
    let wsSocket: WebSocket | null = null;
    let sseReconnectTimer: number | null = null;
    let wsReconnectTimer: number | null = null;
    let sseRetryCount = 0;
    let wsRetryCount = 0;
    let authProbeInflight = false;

    const clearTimers = () => {
      if (sseReconnectTimer !== null) {
        window.clearTimeout(sseReconnectTimer);
        sseReconnectTimer = null;
      }
      if (wsReconnectTimer !== null) {
        window.clearTimeout(wsReconnectTimer);
        wsReconnectTimer = null;
      }
      if (stepRefreshTimerRef.current !== null) {
        window.clearTimeout(stepRefreshTimerRef.current);
        stepRefreshTimerRef.current = null;
      }
    };

    const closeEventSource = () => {
      if (sseSource) {
        sseSource.onopen = null;
        sseSource.onerror = null;
        sseSource.close();
        sseSource = null;
      }
    };

    const closeWebSocket = () => {
      if (wsSocket) {
        wsSocket.onopen = null;
        wsSocket.onmessage = null;
        wsSocket.onerror = null;
        wsSocket.onclose = null;
        if (wsSocket.readyState === WebSocket.OPEN || wsSocket.readyState === WebSocket.CONNECTING) {
          wsSocket.close(1000, 'client cleanup');
        }
        wsSocket = null;
      }
    };

    const closeAllForTerminal = () => {
      if (isTerminal) return;
      isTerminal = true;
      clearTimers();
      closeEventSource();
      closeWebSocket();
      setSseState('closed');
      setWsState('closed');
      onTerminalRef.current?.();
    };

    const closeAllForAuthError = (message: string) => {
      if (disposed || isTerminal) return;
      isTerminal = true;
      clearTimers();
      closeEventSource();
      closeWebSocket();
      setSseState('auth_error');
      setWsState('auth_error');
      setStreamError(message);
    };

    const scheduleStepsSignal = () => {
      if (disposed || isTerminal || stepRefreshTimerRef.current !== null) {
        return;
      }
      stepRefreshTimerRef.current = window.setTimeout(() => {
        stepRefreshTimerRef.current = null;
        if (!disposed) {
          onStepsSignalRef.current?.();
        }
      }, 450);
    };

    const handleIncomingLog = (logEvent: ExecutionSSELogEvent) => {
      if (disposed) return;
      const entry: MonitorLogEntry = {
        id: logEvent.sequence_id > 0 ? `log-${logEvent.sequence_id}` : `log-${logEvent.timestamp}-${logEvent.stream}`,
        sequence_id: logEvent.sequence_id ?? 0,
        stream: logEvent.stream,
        level: logEvent.level,
        message: redactMonitorText(logEvent.message),
        timestamp: logEvent.timestamp,
      };
      // Dedupe against seenLogKeysRef outside the React state updater so React 18 StrictMode
      // double-invocations of setLogState remain pure and never drop the first-pass log entry.
      const dedupeKey = getLogEntryDedupeKey(entry);
      if (seenLogKeysRef.current.has(dedupeKey)) {
        return;
      }
      seenLogKeysRef.current.add(dedupeKey);
      if (seenLogKeysRef.current.size > MAX_LOG_ENTRIES * 4) {
        const oldest = seenLogKeysRef.current.values().next().value;
        if (oldest !== undefined) {
          seenLogKeysRef.current.delete(oldest);
        }
      }
      if (entry.sequence_id > 0) {
        setLastSequenceId((prev) => Math.max(prev, entry.sequence_id));
      }
      setLogState((prev) => {
        if (prev.logs.some((existing) => getLogEntryDedupeKey(existing) === dedupeKey)) {
          return prev;
        }
        const combined = [...prev.logs, entry];
        if (combined.length <= MAX_LOG_ENTRIES) {
          return { logs: combined, truncatedLogCount: prev.truncatedLogCount };
        }
        const evictedCount = combined.length - MAX_LOG_ENTRIES;
        return {
          logs: combined.slice(evictedCount),
          truncatedLogCount: prev.truncatedLogCount + evictedCount,
        };
      });
    };

    const handleIncomingMetric = (metricEvent: ExecutionSSEMetricEvent) => {
      if (disposed) return;
      const seq = metricEvent.sequence_id ?? 0;
      if (seq > 0 && seq < maxMetricSeqRef.current) {
        return;
      }
      if (seq > 0) {
        maxMetricSeqRef.current = seq;
        setLastSequenceId((prev) => Math.max(prev, seq));
      }
      setLiveMetric(metricEvent);
    };

    const handleIncomingStatus = (statusEvent: ExecutionSSEStatusEvent) => {
      if (disposed) return;
      if (statusEvent.sequence_id && statusEvent.sequence_id > 0) {
        setLastSequenceId((prev) => Math.max(prev, statusEvent.sequence_id ?? 0));
      }
      setSseReplayMode(statusEvent.replay_mode);
      setLiveJob(statusEvent.execution);
      setLivePhase(statusEvent.phase ?? null);
      if (statusEvent.result !== undefined) {
        setLiveResult(statusEvent.result ?? null);
      }
      if (statusEvent.stream_terminated || isExecutionTerminalStatus(statusEvent.status)) {
        closeAllForTerminal();
      }
    };

    const probeSessionOrTerminal = async (): Promise<'ok' | 'terminal' | 'stopped'> => {
      if (authProbeInflight || disposed || isTerminal) return 'ok';
      authProbeInflight = true;
      try {
        const detail = await sentriqApiClient.getExecution(executionId);
        if (disposed || isTerminal) return 'stopped';
        setLiveJob(detail);
        if (detail.result !== undefined) {
          setLiveResult(detail.result ?? null);
        }
        if (isExecutionTerminalStatus(detail.status)) {
          closeAllForTerminal();
          return 'terminal';
        }
        return 'ok';
      } catch (err) {
        if (disposed || isTerminal) return 'stopped';
        const authCheck = getCloseAuthErrorMessage(err);
        if (authCheck.isAuthOrOwnership) {
          closeAllForAuthError(authCheck.message);
          return 'stopped';
        }
        return 'ok';
      } finally {
        authProbeInflight = false;
      }
    };

    const connectSSE = () => {
      if (disposed || isTerminal || typeof EventSource === 'undefined') {
        if (typeof EventSource === 'undefined') {
          setSseState('disconnected');
        }
        return;
      }
      closeEventSource();
      setSseState(sseRetryCount > 0 ? 'reconnecting' : 'connecting');

      const es = new EventSource(sentriqApiClient.getExecutionEventsURL(executionId), {
        withCredentials: true,
      });
      sseSource = es;

      es.onopen = () => {
        if (disposed || isTerminal) {
          es.close();
          return;
        }
        sseRetryCount = 0;
        setStreamError(null);
        setSseState('connected');
      };

      const parseEventId = (ev: MessageEvent) => {
        if (ev.lastEventId && /^[0-9]+$/.test(ev.lastEventId)) {
          const parsed = Number(ev.lastEventId);
          setLastSequenceId((prev) => Math.max(prev, parsed));
        }
      };

      es.addEventListener('status', (evt) => {
        const msg = evt as MessageEvent<string>;
        parseEventId(msg);
        try {
          const payload = JSON.parse(msg.data) as ExecutionSSEStatusEvent;
          handleIncomingStatus(payload);
        } catch {
          // Ignore malformed JSON frames cleanly
        }
      });

      es.addEventListener('completed', (evt) => {
        const msg = evt as MessageEvent<string>;
        parseEventId(msg);
        try {
          const payload = JSON.parse(msg.data) as ExecutionSSEStatusEvent;
          handleIncomingStatus({ ...payload, stream_terminated: true });
        } catch {
          closeAllForTerminal();
        }
      });

      es.addEventListener('log', (evt) => {
        const msg = evt as MessageEvent<string>;
        parseEventId(msg);
        try {
          const payload = JSON.parse(msg.data) as ExecutionSSELogEvent;
          handleIncomingLog(payload);
        } catch {
          // Ignore malformed JSON frames cleanly
        }
      });

      es.addEventListener('metric', (evt) => {
        const msg = evt as MessageEvent<string>;
        parseEventId(msg);
        try {
          const payload = JSON.parse(msg.data) as ExecutionSSEMetricEvent;
          handleIncomingMetric(payload);
        } catch {
          // Ignore malformed JSON frames cleanly
        }
      });

      es.addEventListener('heartbeat', (evt) => {
        const msg = evt as MessageEvent<string>;
        parseEventId(msg);
        try {
          const payload = JSON.parse(msg.data) as ExecutionSSEHeartbeatEvent;
          setLastHeartbeatAt(payload.timestamp);
          setSseState('connected');
          if (isExecutionTerminalStatus(payload.status)) {
            closeAllForTerminal();
          }
        } catch {
          // Ignore malformed JSON frames cleanly
        }
      });

      es.onerror = () => {
        if (disposed || isTerminal) return;
        const closedByBrowser = es.readyState === EventSource.CLOSED;
        setSseState('reconnecting');
        void probeSessionOrTerminal().then((res) => {
          if (disposed || isTerminal || res !== 'ok') return;
          if (!closedByBrowser) {
            return;
          }
          closeEventSource();
          if (sseRetryCount >= MAX_RECONNECT_ATTEMPTS) {
            setSseState('disconnected');
            setStreamError('SSE live stream disconnected after maximum retry attempts.');
            return;
          }
          const delay = computeReconnectDelayMs(sseRetryCount);
          sseRetryCount += 1;
          setReconnectAttempt((prev) => Math.max(prev, sseRetryCount));
          sseReconnectTimer = window.setTimeout(() => {
            sseReconnectTimer = null;
            connectSSE();
          }, delay);
        });
      };
    };

    const connectWebSocket = () => {
      if (disposed || isTerminal || typeof WebSocket === 'undefined') {
        if (typeof WebSocket === 'undefined') {
          setWsState('disconnected');
        }
        return;
      }
      closeWebSocket();
      setWsState(wsRetryCount > 0 ? 'reconnecting' : 'connecting');

      const ws = new WebSocket(sentriqApiClient.getExecutionLiveWebSocketURL(executionId));
      ws.binaryType = 'arraybuffer';
      wsSocket = ws;

      ws.onopen = () => {
        if (disposed || isTerminal) {
          ws.close(1000, 'disposed');
          return;
        }
        wsRetryCount = 0;
        setWsState('connected');
      };

      ws.onmessage = (evt: MessageEvent) => {
        if (disposed || isTerminal) return;

        if (typeof evt.data === 'string') {
          try {
            const msg = JSON.parse(evt.data) as LiveStreamServerMessage;
            if (msg.sequence_id && msg.sequence_id > 0) {
              setLastSequenceId((prev) => Math.max(prev, msg.sequence_id ?? 0));
            }
            switch (msg.type) {
              case 'status':
                if (msg.execution) {
                  setLiveJob(msg.execution);
                  if (msg.replay_mode) {
                    setSseReplayMode(msg.replay_mode);
                  }
                  if (msg.stream_terminated || isExecutionTerminalStatus(msg.execution.status)) {
                    closeAllForTerminal();
                  }
                }
                break;
              case 'session':
                setLiveBrowserSession(msg.browser_session ?? null);
                break;
              case 'step':
                if (msg.step) {
                  const nextStep = msg.step;
                  setLiveSteps((prev) => {
                    const idx = prev.findIndex(
                      (s) => s.test_case_id === nextStep.test_case_id && s.step_index === nextStep.step_index,
                    );
                    if (idx >= 0) {
                      const copy = [...prev];
                      copy[idx] = nextStep;
                      return copy;
                    }
                    const appended = [...prev, nextStep];
                    return appended.length > 200 ? appended.slice(appended.length - 200) : appended;
                  });
                  scheduleStepsSignal();
                }
                break;
              case 'log':
                if (msg.log) {
                  handleIncomingLog(msg.log);
                }
                break;
              case 'metric':
                if (msg.metric) {
                  handleIncomingMetric(msg.metric);
                }
                break;
              case 'frame_meta':
                pendingFrameMetaRef.current = {
                  sequence: msg.frame_sequence ?? null,
                  timestamp: msg.frame_timestamp ?? msg.timestamp ?? null,
                };
                break;
              case 'error':
                if (msg.error?.message) {
                  setStreamError(redactMonitorText(msg.error.message));
                }
                break;
              case 'completed':
                if (msg.execution) {
                  setLiveJob(msg.execution);
                }
                closeAllForTerminal();
                break;
            }
          } catch {
            // Ignore malformed JSON frames cleanly
          }
          return;
        }

        // Binary JPEG frame path: validate signature/size, create Blob URL, and revoke the previous URL.
        let jpegBlob: Blob | null = null;
        if (evt.data instanceof ArrayBuffer) {
          const view = new Uint8Array(evt.data);
          if (!isValidJpegBytes(view)) {
            return;
          }
          jpegBlob = new Blob([view], { type: 'image/jpeg' });
        } else if (evt.data instanceof Blob) {
          if (evt.data.size <= 0 || evt.data.size > WS_MAX_FRAME_BYTES) {
            return;
          }
          jpegBlob = evt.data.type === 'image/jpeg' ? evt.data : new Blob([evt.data], { type: 'image/jpeg' });
        }

        if (!jpegBlob) {
          return;
        }

        const nextObjectUrl = URL.createObjectURL(jpegBlob);
        const prevObjectUrl = currentFrameUrlRef.current;
        currentFrameUrlRef.current = nextObjectUrl;
        if (prevObjectUrl) {
          URL.revokeObjectURL(prevObjectUrl);
        }

        const meta = pendingFrameMetaRef.current;
        setFramePreview((prev) => ({
          objectUrl: nextObjectUrl,
          frameSequence: meta.sequence,
          frameTimestamp: meta.timestamp,
          framesReceived: prev.framesReceived + 1,
        }));
      };

      ws.onerror = () => {
        if (disposed || isTerminal) return;
        setWsState((prev) => (prev === 'closed' || prev === 'auth_error' ? prev : 'reconnecting'));
      };

      ws.onclose = (ev: CloseEvent) => {
        wsSocket = null;
        if (disposed || isTerminal) return;

        if (ev.code === 1000) {
          setWsState('closed');
          return;
        }
        if (ev.code === 1008) {
          setWsState('disconnected');
          setStreamError(ev.reason || 'Live WebSocket connection closed by server policy.');
          return;
        }

        setWsState('reconnecting');
        void probeSessionOrTerminal().then((res) => {
          if (disposed || isTerminal || res !== 'ok') return;
          if (wsRetryCount >= MAX_RECONNECT_ATTEMPTS) {
            setWsState('disconnected');
            setStreamError('Live WebSocket disconnected after maximum retry attempts.');
            return;
          }
          const delay = computeReconnectDelayMs(wsRetryCount);
          wsRetryCount += 1;
          setReconnectAttempt((prev) => Math.max(prev, wsRetryCount));
          wsReconnectTimer = window.setTimeout(() => {
            wsReconnectTimer = null;
            connectWebSocket();
          }, delay);
        });
      };
    };

    connectSSE();
    connectWebSocket();

    return () => {
      disposed = true;
      clearTimers();
      closeEventSource();
      closeWebSocket();
      revokeCurrentFrameUrl();
    };
  }, [executionId, isInitialTerminal, enabled, manualConnectNonce, revokeCurrentFrameUrl]);

  return {
    sseState,
    wsState,
    sseReplayMode,
    lastSequenceId,
    lastHeartbeatAt,
    liveJob,
    liveResult,
    livePhase,
    liveBrowserSession,
    liveMetric,
    liveSteps,
    logs: logState.logs,
    truncatedLogCount: logState.truncatedLogCount,
    framePreview,
    streamError,
    reconnectAttempt,
    reconnectStreams,
  };
}
