import { act, renderHook } from '@testing-library/react';
import { QueryClient, QueryClientProvider, type InfiniteData } from '@tanstack/react-query';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { ApiError, fetchEventsTail } from '../../services/api.client';
import type { EventSearchResponse, EventTailResponse, SecurityEvent } from '../../types/soc';
import { DEFAULT_QUERY_STATE } from './filterParams';
import {
  eventSearchQueryKey,
  highestShownSeq,
  mergeTailIntoFirstPage,
  useLiveTail,
} from './useEventQuery';

vi.mock('../../services/api.client', async () => {
  const actual = await vi.importActual<typeof import('../../services/api.client')>('../../services/api.client');
  return { ...actual, fetchEventsTail: vi.fn() };
});

function ev(id: number, seq: number, time: string): SecurityEvent {
  return {
    event_id: String(id),
    payload_id: `p${seq}`,
    event_time: time,
    ingest_time: time,
    ingest_seq: seq,
    endpoint_id: 'ep',
    hostname: 'H',
    user_name: 'alice',
    event_type: 'process-watcher',
    event_action: 'create',
    severity: 10,
    process_name: 'a.exe',
    status: 'success',
    summary_preview: '',
  };
}

function page(items: SecurityEvent[], snapshotSeq = 0): EventSearchResponse {
  return {
    items,
    pagination: { next_cursor: null, has_more: false, snapshot: 'snap' },
    meta: {
      query_time_ms: 40,
      partial: false,
      data_lag_ms: 900,
      snapshot_seq: snapshotSeq,
      latest_seq: snapshotSeq,
      watermark: `commit-${snapshotSeq}`,
      backend: 'postgres',
    },
  };
}

function data(pages: EventSearchResponse[]): InfiniteData<EventSearchResponse, unknown> {
  return { pages, pageParams: pages.map(() => undefined) };
}

function tail(items: SecurityEvent[], over: Partial<EventTailResponse> = {}): EventTailResponse {
  const maxSeq = Math.max(0, ...items.map((i) => i.ingest_seq));
  return {
    items,
    last_seq: maxSeq,
    has_more: false,
    watermark: maxSeq,
    meta: { query_time_ms: 3, data_lag_ms: 120, backend: 'postgres' },
    ...over,
  };
}

describe('mergeTailIntoFirstPage', () => {
  it('prepends new rows newest first and de-duplicates by event_id', () => {
    const cached = data([page([ev(2, 2, '2026-11-28T10:00:02Z'), ev(1, 1, '2026-11-28T10:00:01Z')], 2)]);
    const merged = mergeTailIntoFirstPage(
      cached,
      tail([ev(2, 2, '2026-11-28T10:00:02Z'), ev(3, 3, '2026-11-28T10:00:03Z'), ev(4, 4, '2026-11-28T10:00:04Z')]),
    );
    expect(merged?.pages[0].items.map((i) => i.event_id)).toEqual(['4', '3', '2', '1']);
    expect(merged?.pages[0].meta.query_time_ms).toBe(3);
    expect(merged?.pages[0].meta.data_lag_ms).toBe(120);
    expect(merged?.pages[0].meta.latest_seq).toBe(4);
  });

  it('returns null when the cap would be exceeded', () => {
    const cached = data([page([ev(1, 1, '2026-11-28T10:00:01Z'), ev(2, 2, '2026-11-28T10:00:02Z')])]);
    expect(mergeTailIntoFirstPage(cached, tail([ev(3, 3, '2026-11-28T10:00:03Z')]), 2)).toBeNull();
  });

  it('uses the higher of shown rows and the page snapshot as the resume point', () => {
    expect(highestShownSeq(data([page([ev(1, 7, '2026-11-28T10:00:01Z')], 5)]))).toBe(7);
    expect(highestShownSeq(data([page([], 9)]))).toBe(9);
  });
});

describe('useLiveTail', () => {
  let qc: QueryClient;
  const key = eventSearchQueryKey(DEFAULT_QUERY_STATE);

  beforeEach(() => {
    vi.mocked(fetchEventsTail).mockReset();
    qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  });

  function wrapper({ children }: { children: ReactNode }) {
    return <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
  }

  it('fetches after the newest shown sequence and writes the merged page into the cache', async () => {
    qc.setQueryData(key, data([page([ev(1, 10, '2026-11-28T10:00:01Z')], 10)]));
    vi.mocked(fetchEventsTail).mockResolvedValue(tail([ev(2, 11, '2026-11-28T10:00:02Z')]));
    const { result } = renderHook(() => useLiveTail(DEFAULT_QUERY_STATE), { wrapper });

    let applied = false;
    await act(async () => {
      applied = await result.current();
    });

    expect(applied).toBe(true);
    expect(vi.mocked(fetchEventsTail).mock.calls[0][0].afterSeq).toBe(10);
    const cached = qc.getQueryData<InfiniteData<EventSearchResponse, unknown>>(key);
    expect(cached?.pages[0].items.map((i) => i.event_id)).toEqual(['2', '1']);
  });

  it('asks for a full refresh on a gap, an error or several loaded pages', async () => {
    qc.setQueryData(key, data([page([ev(1, 10, '2026-11-28T10:00:01Z')], 10)]));
    const { result } = renderHook(() => useLiveTail(DEFAULT_QUERY_STATE), { wrapper });

    vi.mocked(fetchEventsTail).mockResolvedValueOnce(tail([ev(2, 11, '2026-11-28T10:00:02Z')], { has_more: true }));
    await expect(result.current()).resolves.toBe(false);

    vi.mocked(fetchEventsTail).mockRejectedValueOnce(new Error('boom'));
    await expect(result.current()).resolves.toBe(false);

    qc.setQueryData(key, data([page([ev(1, 10, '2026-11-28T10:00:01Z')]), page([ev(0, 9, '2026-11-28T10:00:00Z')])]));
    await expect(result.current()).resolves.toBe(false);
    expect(fetchEventsTail).toHaveBeenCalledTimes(2);
  });

  it('defers quietly without falling back to full search on HTTP 429 rate limits', async () => {
    qc.setQueryData(key, data([page([ev(1, 10, '2026-11-28T10:00:01Z')], 10)]));
    const { result } = renderHook(() => useLiveTail(DEFAULT_QUERY_STATE), { wrapper });

    vi.mocked(fetchEventsTail).mockRejectedValueOnce(new ApiError('busy', 429, 'QUERY_ADMISSION_THROTTLED', 2));
    await expect(result.current()).resolves.toBe(true);
  });
});
