import { WSMessageSchema, type WSMessage } from '../types/soc';
import { useConnectionStore } from '../stores/connection.store';
import { useSessionStore } from '../stores/session.store';

export type SOCMessageListener = (message: WSMessage) => void;

const MAX_BACKOFF_MS = 30_000;
const BASE_BACKOFF_MS = 1_000;
const RELEASE_GRACE_MS = 120;

export class SOCWebSocketClient {
  private socket: WebSocket | null = null;
  private listeners = new Set<SOCMessageListener>();
  private refCount = 0;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private releaseTimer: ReturnType<typeof setTimeout> | null = null;
  private manuallyStopped = false;

  subscribe(listener: SOCMessageListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  acquire(): void {
    if (this.releaseTimer) {
      clearTimeout(this.releaseTimer);
      this.releaseTimer = null;
    }
    this.refCount += 1;
    this.manuallyStopped = false;
    if (!this.socket || (this.socket.readyState !== WebSocket.OPEN && this.socket.readyState !== WebSocket.CONNECTING)) {
      this.openSocket();
    }
  }

  release(): void {
    this.refCount = Math.max(0, this.refCount - 1);
    if (this.refCount > 0) return;

    // Small grace period avoids tear-down thrash during React 19 Strict Mode double-effects.
    this.releaseTimer = setTimeout(() => {
      this.releaseTimer = null;
      if (this.refCount === 0) {
        this.forceDisconnect();
      }
    }, RELEASE_GRACE_MS);
  }

  forceDisconnect(): void {
    this.manuallyStopped = true;
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.socket) {
      try {
        this.socket.close(1000, 'client_disconnect');
      } catch {
        // Ignore close errors
      }
      this.socket = null;
    }
    useConnectionStore.getState().setStatus('disconnected');
  }

  private buildUrl(): string {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const lastSeq = useConnectionStore.getState().lastSequence;
    const base = `${protocol}//${window.location.host}/ws/soc`;
    return lastSeq > 0 ? `${base}?last_sequence=${encodeURIComponent(String(lastSeq))}` : base;
  }

  private openSocket(): void {
    const sessionState = useSessionStore.getState();
    if (!sessionState.session?.authenticated || sessionState.authExpired) {
      return;
    }
    if (this.socket && (this.socket.readyState === WebSocket.OPEN || this.socket.readyState === WebSocket.CONNECTING)) {
      return;
    }
    if (typeof WebSocket === 'undefined') {
      return;
    }

    const connStore = useConnectionStore.getState();
    const isRetry = connStore.reconnectAttempt > 0;
    connStore.setStatus(isRetry ? 'reconnecting' : 'connecting');
    connStore.setError(null);

    let ws: WebSocket;
    try {
      ws = new WebSocket(this.buildUrl());
    } catch (err) {
      connStore.setStatus('degraded');
      connStore.setError(err instanceof Error ? err.message : 'WebSocket initialization failed');
      this.scheduleReconnect();
      return;
    }

    this.socket = ws;

    ws.onopen = () => {
      if (this.socket !== ws) return;
      const store = useConnectionStore.getState();
      store.setStatus('connected');
      store.setReconnectAttempt(0);
      store.setError(null);
    };

    ws.onmessage = (event) => {
      if (this.socket !== ws) return;
      let rawJson: unknown;
      try {
        rawJson = JSON.parse(String(event.data));
      } catch {
        return;
      }

      const parsed = WSMessageSchema.safeParse(rawJson);
      if (!parsed.success) {
        return;
      }
      const msg = parsed.data;

      // Defense-in-depth: ignore cross-tenant messages on client side too.
      const sessionTenant = useSessionStore.getState().session?.tenant_id;
      if (msg.tenant_id && sessionTenant && msg.tenant_id !== sessionTenant) {
        return;
      }

      const conn = useConnectionStore.getState();
      conn.recordSequence(msg.sequence);

      if (msg.type === 'heartbeat') {
        if (msg.nonce && ws.readyState === WebSocket.OPEN) {
          ws.send(JSON.stringify({ type: 'heartbeat_ack', nonce: msg.nonce }));
        }
      } else if (msg.type === 'resync.required') {
        conn.incrementResync();
        conn.setStatus('resyncing');
        // After listener processes reconciliation, status returns to connected.
        setTimeout(() => {
          if (this.socket === ws && ws.readyState === WebSocket.OPEN) {
            useConnectionStore.getState().setStatus('connected');
          }
        }, 150);
      }

      this.listeners.forEach((listener) => {
        try {
          listener(msg);
        } catch {
          // Isolate listener errors
        }
      });
    };

    ws.onerror = () => {
      if (this.socket !== ws) return;
      useConnectionStore.getState().setError('Notification channel error');
    };

    ws.onclose = (event) => {
      if (this.socket !== ws) return;
      this.socket = null;
      const store = useConnectionStore.getState();

      if (this.manuallyStopped || this.refCount === 0) {
        store.setStatus('disconnected');
        return;
      }

      // Policy / Auth close frame (1008): avoid infinite reconnect loop with stale session.
      if (event.code === 1008) {
        store.setStatus('failed');
        store.setError('WebSocket authorization rejected (1008)');
        useSessionStore.getState().markSessionExpired();
        return;
      }

      store.setStatus('reconnecting');
      this.scheduleReconnect();
    };
  }

  private scheduleReconnect(): void {
    if (this.manuallyStopped || this.refCount === 0 || this.reconnectTimer) {
      return;
    }
    const store = useConnectionStore.getState();
    const attempt = store.reconnectAttempt + 1;
    store.setReconnectAttempt(attempt);
    const exponential = Math.min(MAX_BACKOFF_MS, BASE_BACKOFF_MS * 2 ** Math.min(attempt - 1, 5));
    const jitter = Math.floor(Math.random() * 500);
    const delayMs = exponential + jitter;

    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (!this.manuallyStopped && this.refCount > 0) {
        this.openSocket();
      }
    }, delayMs);
  }
}

export const socWebSocket = new SOCWebSocketClient();
