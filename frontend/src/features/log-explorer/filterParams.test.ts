import { describe, expect, it } from 'vitest';
import {
  buildEventSearchBody,
  parseQueryStateFromSearchParams,
  serializeQueryStateToSearchParams,
} from './filterParams';

describe('filterParams URL synchronization', () => {
  it('round-trips complex investigation parameters safely', () => {
    const raw = new URLSearchParams(
      'time=24h&q=powershell&scope=payload&sort=event_time_asc&endpoint_id=PC-01,PC-02&event_type=process,network&severity_min=70&hostname=WIN-042&user_name=alice&process_name=pwsh.exe',
    );
    const parsed = parseQueryStateFromSearchParams(raw);
    expect(parsed.timePreset).toBe('24h');
    expect(parsed.search).toBe('powershell');
    expect(parsed.searchScope).toBe('payload');
    expect(parsed.sort).toBe('event_time_asc');
    expect(parsed.filters.endpoint_ids).toEqual(['PC-01', 'PC-02']);
    expect(parsed.filters.event_types).toEqual(['process', 'network']);
    expect(parsed.filters.severity_min).toBe(70);
    expect(parsed.filters.hostname).toBe('WIN-042');
    expect(parsed.filters.user_name).toBe('alice');
    expect(parsed.filters.process_name).toBe('pwsh.exe');

    const serialized = serializeQueryStateToSearchParams(parsed);
    const reparsed = parseQueryStateFromSearchParams(serialized);
    expect(reparsed).toEqual(parsed);
  });

  it('builds a clean POST /api/v1/events/search request body', () => {
    const state = parseQueryStateFromSearchParams(new URLSearchParams('time=1h&severity_min=40'));
    const body = buildEventSearchBody(state, { limit: 100, cursor: 'cur-1', snapshot: 'snap-1' });
    expect(body.limit).toBe(100);
    expect(body.cursor).toBe('cur-1');
    expect(body.snapshot).toBe('snap-1');
    expect(body.filters.severity_min).toBe(40);
    expect(body.time_range.start).toBeTruthy();
    expect(body.time_range.end).toBeTruthy();
  });
});
