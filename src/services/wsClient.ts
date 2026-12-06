import type { WSDiagnostics, WSEvent } from '../types';
import { computeWsBackoffDelay } from '../utils/monitoringAnalytics';

export type WSConnectionState = 'disconnected' | 'connecting' | 'connected';

export interface WSClientOptions {
  wsBaseUrl: string;
  organizationId: string;
  token: string;
  onEvent: (event: WSEvent) => void;
  onStateChange?: (state: WSConnectionState) => void;
  onDiagnosticsChange?: (diagnostics: WSDiagnostics) => void;
}

/**
 * Derives a WebSocket base URL (ws:// or wss://) from an explicit WS URL or HTTP API base URL.
 */
export function resolveWsBaseUrl(apiBaseUrl: string, explicitWsUrl?: string): string {
  const explicit = (explicitWsUrl || '').trim().replace(/\/+$/, '');
  if (explicit) return explicit;
  const trimmedApi = apiBaseUrl.trim().replace(/\/+$/, '');
  if (!trimmedApi) return '';
  if (trimmedApi.startsWith('https://')) {
    return 'wss://' + trimmedApi.slice('https://'.length);
  }
  if (trimmedApi.startsWith('http://')) {
    return 'ws://' + trimmedApi.slice('http://'.length);
  }
  return '';
}

/**
 * Authenticated, organization-scoped WebSocket client for the Go control server.
 * Uses bounded exponential backoff with jitter on unexpected disconnects and tracks diagnostics.
 */
export class MCQueenWSClient {
  private readonly opts: WSClientOptions;
  private socket: WebSocket | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private attempts = 0;
  private intentionallyClosed = false;
  private diagnostics: WSDiagnostics = {
    state: 'disconnected',
    reconnectAttempts: 0,
  };

  constructor(opts: WSClientOptions) {
    this.opts = opts;
  }

  public getDiagnostics(): WSDiagnostics {
    return { ...this.diagnostics };
  }

  private emitDiagnostics(patch: Partial<WSDiagnostics>): void {
    this.diagnostics = { ...this.diagnostics, ...patch };
    this.opts.onDiagnosticsChange?.({ ...this.diagnostics });
  }

  private updateState(state: WSConnectionState): void {
    this.opts.onStateChange?.(state);
    this.emitDiagnostics({ state });
  }

  public connect(): void {
    if (typeof WebSocket === 'undefined' || !this.opts.wsBaseUrl || !this.opts.token) {
      this.emitDiagnostics({
        state: 'disconnected',
        lastError: !this.opts.wsBaseUrl
          ? 'WebSocket endpoint is not configured.'
          : !this.opts.token
            ? 'Authenticated session token required.'
            : 'WebSocket API unavailable in current runtime.',
      });
      this.opts.onStateChange?.('disconnected');
      return;
    }
    this.intentionallyClosed = false;
    this.openSocket();
  }

  public manualReconnect(): void {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.socket) {
      try {
        this.socket.close(1000, 'manual_reconnect');
      } catch {
        // ignore already closed socket
      }
      this.socket = null;
    }
    this.attempts = 0;
    this.emitDiagnostics({ reconnectAttempts: 0, lastError: undefined });
    this.connect();
  }

  public disconnect(): void {
    this.intentionallyClosed = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.socket) {
      try {
        this.socket.close(1000, 'client_disconnect');
      } catch {
        // ignore already closed socket
      }
      this.socket = null;
    }
    this.updateState('disconnected');
  }

  private openSocket(): void {
    this.updateState('connecting');
    const params = new URLSearchParams({
      organizationId: this.opts.organizationId,
      token: this.opts.token,
    });
    const url = `${this.opts.wsBaseUrl}/api/v1/ws?${params.toString()}`;

    try {
      const ws = new WebSocket(url);
      this.socket = ws;

      ws.onopen = () => {
        this.attempts = 0;
        this.emitDiagnostics({
          state: 'connected',
          reconnectAttempts: 0,
          lastConnectedAt: new Date().toISOString(),
          lastError: undefined,
        });
        this.opts.onStateChange?.('connected');
      };

      ws.onmessage = (msg) => {
        try {
          const parsed = JSON.parse(String(msg.data)) as WSEvent;
          if (parsed && parsed.type && parsed.organizationId === this.opts.organizationId) {
            this.emitDiagnostics({
              lastEventAt: parsed.timestamp || new Date().toISOString(),
              lastEventType: parsed.type,
            });
            this.opts.onEvent(parsed);
          }
        } catch {
          // ignore malformed frames
        }
      };

      ws.onerror = () => {
        this.emitDiagnostics({
          lastError: 'WebSocket transport encountered a connection interruption.',
        });
      };

      ws.onclose = (ev) => {
        this.socket = null;
        if (this.intentionallyClosed) {
          this.updateState('disconnected');
          return;
        }
        const reason = ev?.reason ? ` (${ev.reason})` : '';
        this.emitDiagnostics({
          state: 'disconnected',
          lastError: `Disconnected${reason || ' unexpectedly'}; scheduling reconnect.`,
        });
        this.opts.onStateChange?.('disconnected');
        this.scheduleReconnect();
      };
    } catch {
      this.emitDiagnostics({
        state: 'disconnected',
        lastError: 'Failed to open WebSocket connection.',
      });
      this.opts.onStateChange?.('disconnected');
      this.scheduleReconnect();
    }
  }

  private scheduleReconnect(): void {
    if (this.intentionallyClosed || this.attempts >= 6) return;
    this.attempts += 1;
    const jitter = Math.floor(Math.random() * 400);
    const delay = computeWsBackoffDelay(this.attempts, jitter);
    this.emitDiagnostics({ reconnectAttempts: this.attempts });
    this.reconnectTimer = setTimeout(() => {
      if (!this.intentionallyClosed) {
        this.openSocket();
      }
    }, delay);
  }
}
