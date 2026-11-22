import { useCallback, useEffect, useEffectEvent, useRef, useState } from 'react';

export type DashboardEventType = 'telemetry_changed' | 'agent_status' | 'threat_alert' | 'review_changed';
export type DashboardConnectionState = 'connecting' | 'connected' | 'reconnecting' | 'failed' | 'disconnected';
export type DashboardEvent =
  | { type: DashboardEventType; id?: string; data: Record<string, unknown> }
  | { type: 'resync' };
export type DashboardCommand =
  | { type: 'set_filters'; event_types: DashboardEventType[]; agent_id?: string }
  | { type: 'acknowledge_review'; as_of: string; agent_id: string; note?: string };

const eventTypes = new Set<string>(['telemetry_changed', 'agent_status', 'threat_alert', 'review_changed']);
const isObject = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

export function useDashboardWebSocket(enabled: boolean, onEvent: (event: DashboardEvent) => void) {
  const [state, setState] = useState<DashboardConnectionState>('connecting');
  const [generation, setGeneration] = useState(0);
  const deliver = useEffectEvent(onEvent);
  const active = useRef<WebSocket | null>(null);
  const nextRequest = useRef(0);
  const seen = useRef(new Set<string>());
  const filters = useRef<Extract<DashboardCommand, { type: 'set_filters' }> | null>(null);
  const pending = useRef(new Map<string, {
    complete: (error?: string) => void;
  }>());

  const sendCommand = useCallback((command: DashboardCommand): Promise<void> => {
    const socket = active.current;
    if (!socket || socket.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error('Dashboard WebSocket unavailable'));
    }
    if (socket.bufferedAmount > 65536 || pending.current.size >= 16) {
      return Promise.reject(new Error('Dashboard WebSocket is busy'));
    }
    const id = String(++nextRequest.current);
    return new Promise<void>((resolve, reject) => {
      const requests = pending.current;
      const complete = (error?: string) => {
        window.clearTimeout(timeout);
        requests.delete(id);
        if (error) reject(new Error(error));
        else resolve();
      };
      const timeout = window.setTimeout(() => complete('Command result timed out'), 10000);
      requests.set(id, { complete });
      try {
        socket.send(JSON.stringify({ ...command, request_id: id }));
      } catch {
        complete('Command could not be sent');
      }
    }).then(() => {
      if (command.type === 'set_filters') filters.current = command;
    });
  }, []);

  const retry = useCallback(() => {
    setState('connecting');
    setGeneration(value => value + 1);
  }, []);

  useEffect(() => {
    if (!enabled) return;
    setState('connecting');
    let stopped = false;
    let failures = 0;
    let socket: WebSocket | undefined;
    let retryTimer: number | undefined;
    let idleTimer: number | undefined;
    const requests = pending.current;
    const eventIds = seen.current;
    const rejectCommands = () => {
      requests.forEach(request => request.complete('Connection closed before command result'));
    };

    const reconnect = (code?: number) => {
      if (stopped) return;
      active.current = null;
      window.clearTimeout(idleTimer);
      rejectCommands();
      failures += 1;
      if (code === 1008 || failures >= 6) {
        setState('failed');
        return;
      }
      setState('reconnecting');
      const delay = Math.min(30000, 500 * 2 ** (failures - 1));
      retryTimer = window.setTimeout(connect, delay * (0.5 + Math.random() * 0.5));
    };

    const connect = () => {
      const url = new URL('/api/v1/ws/dashboard', window.location.href);
      url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
      let current: WebSocket;
      try {
        current = new WebSocket(url);
      } catch {
        reconnect();
        return;
      }
      socket = current;
      const closeIfIdle = (delay: number) => {
        window.clearTimeout(idleTimer);
        idleTimer = window.setTimeout(() => current.close(4000, 'Dashboard heartbeat timed out'), delay);
      };
      closeIfIdle(8000);
      current.onclose = ({ code }) => reconnect(code);
      current.onmessage = ({ data }: MessageEvent<unknown>) => {
        if (stopped || socket !== current || typeof data !== 'string') return;
        let message: unknown;
        try {
          message = JSON.parse(data);
        } catch {
          return;
        }
        if (!isObject(message) || typeof message.type !== 'string') return;
        if (message.type === 'ready') {
          active.current = current;
          closeIfIdle(35000);
          if (filters.current) {
            void sendCommand(filters.current).catch(() => current.close(4001, 'Filter restore failed'));
          }
          setState('connected');
          deliver({ type: 'resync' });
        } else if (message.type === 'ping' && typeof message.nonce === 'string') {
          failures = 0; // Reset only after the connection survives a heartbeat.
          closeIfIdle(35000);
          if (current.readyState === WebSocket.OPEN) {
            current.send(JSON.stringify({ type: 'pong', nonce: message.nonce }));
          }
        } else if (message.type === 'resync') {
          deliver({ type: 'resync' });
        } else if (message.type === 'result' && typeof message.request_id === 'string' && typeof message.ok === 'boolean') {
          requests.get(message.request_id)?.complete(message.ok ? undefined : String(message.error ?? 'Command failed'));
        } else if (eventTypes.has(message.type) && isObject(message.data)) {
          const id = typeof message.id === 'string' ? message.id : undefined;
          if (id) {
            if (eventIds.has(id)) return;
            eventIds.add(id);
            if (eventIds.size > 512) {
              const oldest = eventIds.values().next().value;
              if (oldest !== undefined) eventIds.delete(oldest);
            }
          }
          deliver({ type: message.type as DashboardEventType, id, data: message.data });
        }
      };
    };
    connect();
    return () => {
      stopped = true;
      window.clearTimeout(retryTimer);
      window.clearTimeout(idleTimer);
      active.current = null;
      rejectCommands();
      if (socket) {
        socket.onclose = null;
        socket.onmessage = null;
        socket.close();
      }
    };
  }, [enabled, generation, sendCommand]);

  return { state: enabled ? state : 'disconnected' as const, retry, sendCommand };
}
