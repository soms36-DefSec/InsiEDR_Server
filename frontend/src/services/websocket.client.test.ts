import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SOCWebSocketClient } from './websocket.client';
import { useConnectionStore } from '../stores/connection.store';
import { useSessionStore } from '../stores/session.store';

class MockWebSocket {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;
  static instances: MockWebSocket[] = [];

  readonly url: string;
  readyState = MockWebSocket.CONNECTING;
  sent: string[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  onclose: ((ev: { code: number }) => void) | null = null;

  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
  }

  open(): void {
    this.readyState = MockWebSocket.OPEN;
    this.onopen?.();
  }

  emitJson(payload: unknown): void {
    this.onmessage?.({ data: JSON.stringify(payload) });
  }

  send(data: string): void {
    this.sent.push(data);
  }

  close(code = 1000): void {
    this.readyState = MockWebSocket.CLOSED;
    this.onclose?.({ code });
  }
}

describe('SOCWebSocketClient', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    MockWebSocket.instances = [];
    vi.stubGlobal('WebSocket', MockWebSocket);
    useConnectionStore.getState().reset();
    useSessionStore.getState().setSession({
      authenticated: true,
      auth_required: true,
      tenant_id: 'tenant-alpha',
      actor: 'analyst-1',
      roles: ['soc_analyst'],
      permissions: ['events:read'],
    });
    useSessionStore.getState().clearAuthExpired();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it('connects to /ws/soc, acks heartbeats, and filters cross-tenant notifications', () => {
    const client = new SOCWebSocketClient();
    const received: string[] = [];
    const unsub = client.subscribe((msg) => {
      received.push(`${msg.type}:${msg.sequence}`);
    });

    client.acquire();
    expect(MockWebSocket.instances).toHaveLength(1);
    const sock = MockWebSocket.instances[0];
    expect(sock.url).toContain('/ws/soc');
    sock.open();

    expect(useConnectionStore.getState().status).toBe('connected');

    // Heartbeat with nonce triggers heartbeat_ack
    sock.emitJson({
      version: 1,
      type: 'heartbeat',
      sequence: 5,
      tenant_id: 'tenant-alpha',
      nonce: 'abc-123',
    });
    expect(sock.sent).toHaveLength(1);
    expect(JSON.parse(sock.sent[0])).toEqual({ type: 'heartbeat_ack', nonce: 'abc-123' });

    // Cross-tenant notification must be ignored
    sock.emitJson({
      version: 1,
      type: 'telemetry.available',
      sequence: 99,
      tenant_id: 'tenant-beta',
      committed_events: 10,
    });
    expect(received).not.toContain('telemetry.available:99');
    expect(useConnectionStore.getState().lastSequence).toBe(5);

    // Same-tenant notification is delivered
    sock.emitJson({
      version: 1,
      type: 'telemetry.available',
      sequence: 6,
      tenant_id: 'tenant-alpha',
      committed_events: 4,
    });
    expect(received).toContain('telemetry.available:6');
    expect(useConnectionStore.getState().lastSequence).toBe(6);

    unsub();
    client.forceDisconnect();
  });

  it('handles close code 1008 by marking authExpired and stopping reconnect loop', () => {
    const client = new SOCWebSocketClient();
    client.acquire();
    const sock = MockWebSocket.instances[0];
    sock.open();
    sock.close(1008);

    expect(useConnectionStore.getState().status).toBe('failed');
    expect(useSessionStore.getState().authExpired).toBe(true);

    vi.advanceTimersByTime(60_000);
    expect(MockWebSocket.instances).toHaveLength(1);
  });

  it('avoids Strict Mode disconnect churn during immediate release + re-acquire', () => {
    const client = new SOCWebSocketClient();
    client.acquire();
    const sock = MockWebSocket.instances[0];
    sock.open();

    client.release();
    client.acquire();
    vi.advanceTimersByTime(500);

    expect(MockWebSocket.instances).toHaveLength(1);
    expect(useConnectionStore.getState().status).toBe('connected');
    client.forceDisconnect();
  });
});
