import React from 'react';
import { AlertTriangle } from 'lucide-react';
import { isRateLimitError } from '../../services/api.client';

interface State {
  error: Error | null;
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    if (isRateLimitError(error)) {
      return { error: null };
    }
    return { error };
  }

  render() {
    if (this.state.error && !isRateLimitError(this.state.error)) {
      return (
        <div
          role="alert"
          className="m-4 rounded-md border border-rose-300 bg-white p-4 text-xs text-slate-900 shadow-xs"
        >
          <div className="flex items-center gap-2 font-semibold text-rose-800">
            <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>View failed to render cleanly</span>
          </div>
          <p className="mt-1 text-slate-600">{this.state.error.message}</p>
        </div>
      );
    }
    return this.props.children;
  }
}
