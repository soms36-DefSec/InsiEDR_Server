import { describe, expect, it } from 'vitest';
import { ApiError, isRateLimitError } from './api.client';
import { getSocQueryRetryDelay, shouldRetrySocQuery } from './query.client';

describe('query.client 429 backoff & retry policy', () => {
  it('detects 429 rate-limit errors accurately', () => {
    expect(isRateLimitError(new ApiError('busy', 429, 'QUERY_ADMISSION_THROTTLED', 2))).toBe(true);
    expect(isRateLimitError({ status: 429 })).toBe(true);
    expect(isRateLimitError(new ApiError('server error', 500))).toBe(false);
    expect(isRateLimitError(null)).toBe(false);
  });

  it('retries HTTP 429 up to 4 times and never retries 401/403/404/422', () => {
    const busy = new ApiError('busy', 429, 'QUERY_ADMISSION_THROTTLED', 2);
    expect(shouldRetrySocQuery(0, busy)).toBe(true);
    expect(shouldRetrySocQuery(3, busy)).toBe(true);
    expect(shouldRetrySocQuery(4, busy)).toBe(false);

    expect(shouldRetrySocQuery(0, new ApiError('unauth', 401))).toBe(false);
    expect(shouldRetrySocQuery(0, new ApiError('forbidden', 403))).toBe(false);
    expect(shouldRetrySocQuery(0, new ApiError('missing', 404))).toBe(false);
    expect(shouldRetrySocQuery(0, new ApiError('invalid', 422))).toBe(false);

    expect(shouldRetrySocQuery(0, new ApiError('unavailable', 503))).toBe(true);
    expect(shouldRetrySocQuery(1, new ApiError('unavailable', 503))).toBe(true);
    expect(shouldRetrySocQuery(2, new ApiError('unavailable', 503))).toBe(false);
  });

  it('uses Retry-After exponential backoff capped at 10 seconds', () => {
    const busyWithHeader = new ApiError('busy', 429, 'QUERY_ADMISSION_THROTTLED', 2);
    expect(getSocQueryRetryDelay(0, busyWithHeader)).toBe(2000);
    expect(getSocQueryRetryDelay(1, busyWithHeader)).toBe(3000);
    expect(getSocQueryRetryDelay(2, busyWithHeader)).toBe(4500);
    expect(getSocQueryRetryDelay(5, busyWithHeader)).toBe(10000);

    const busyWithoutHeader = new ApiError('busy', 429, 'QUERY_ADMISSION_THROTTLED', null);
    expect(getSocQueryRetryDelay(0, busyWithoutHeader)).toBe(2000);
  });
});
