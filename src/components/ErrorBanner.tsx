import { AlertTriangle, X } from 'lucide-react';

interface ErrorBannerProps {
  title?: string;
  message: string;
  variant?: 'error' | 'warning';
  onDismiss?: () => void;
}

export function ErrorBanner({
  title = 'Analysis Error',
  message,
  variant = 'error',
  onDismiss,
}: ErrorBannerProps) {
  const isError = variant === 'error';

  return (
    <div
      role="alert"
      className={`flex items-start gap-3 rounded-lg border px-4 py-3 text-sm ${
        isError
          ? 'border-rose-500/40 bg-rose-950/50 text-rose-100'
          : 'border-amber-500/40 bg-amber-950/40 text-amber-100'
      }`}
    >
      <AlertTriangle
        className={`mt-0.5 h-4 w-4 shrink-0 ${
          isError ? 'text-rose-400' : 'text-amber-400'
        }`}
      />
      <div className="min-w-0 flex-1">
        <p className="font-medium leading-5">{title}</p>
        <p className="mt-0.5 break-words text-xs leading-5 opacity-90">
          {message}
        </p>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss message"
          className="rounded p-1 opacity-75 transition hover:bg-white/10 hover:opacity-100"
        >
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}
