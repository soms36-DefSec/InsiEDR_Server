import { QueryClient } from '@tanstack/react-query';

const NON_RETRYABLE_STATUSES = new Set([401, 403, 404, 422]);

export function shouldRetrySocQuery(failureCount: number, error: unknown): boolean {
  const status = (error as { status?: number } | null)?.status;
  if (status === 429) {
    return failureCount < 4;
  }
  if (typeof status === 'number' && NON_RETRYABLE_STATUSES.has(status)) {
    return false;
  }
  return failureCount < 2;
}

export function getSocQueryRetryDelay(attemptIndex: number, error: unknown): number {
  const errObj = error as { status?: number; retryAfterSeconds?: number | null } | null;
  const retryAfter = errObj?.retryAfterSeconds ? errObj.retryAfterSeconds * 1000 : 2000;
  return Math.min(retryAfter * Math.pow(1.5, attemptIndex), 10_000);
}

export function createSocQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 10_000,
        gcTime: 5 * 60_000,
        refetchOnWindowFocus: false,
        retry: shouldRetrySocQuery,
        retryDelay: getSocQueryRetryDelay,
      },
      mutations: {
        retry: false,
      },
    },
  });
}

export const queryClient = createSocQueryClient();
