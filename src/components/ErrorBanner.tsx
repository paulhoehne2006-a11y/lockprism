import { AlertTriangle, Info, X } from 'lucide-react';

export type ErrorBannerTone = 'error' | 'warning' | 'info';

export interface ErrorBannerProps {
  title?: string;
  message: string;
  tone?: ErrorBannerTone;
  /** Legacy alias for `tone`. */
  variant?: ErrorBannerTone;
  onDismiss?: () => void;
}

export function ErrorBanner({
  title,
  message,
  tone,
  variant,
  onDismiss,
}: ErrorBannerProps) {
  const resolvedTone: ErrorBannerTone = tone ?? variant ?? 'error';

  const containerClasses =
    resolvedTone === 'error'
      ? 'border-[#f43f5e]/25 bg-[#180f13] text-[#fda4af]'
      : resolvedTone === 'warning'
        ? 'border-[#eab308]/25 bg-[#17140d] text-[#fde047]'
        : 'border-white/[0.1] bg-[#12151c] text-[#f4f5f7]';

  const Icon = resolvedTone === 'info' ? Info : AlertTriangle;
  const iconClass =
    resolvedTone === 'error'
      ? 'text-[#f43f5e]'
      : resolvedTone === 'warning'
        ? 'text-[#eab308]'
        : 'text-[#2dd4bf]';

  return (
    <div
      role={resolvedTone === 'info' ? 'status' : 'alert'}
      className={`flex items-start gap-2.5 rounded-md border px-3 py-2 text-xs ${containerClasses}`}
    >
      <Icon className={`mt-0.5 h-3.5 w-3.5 shrink-0 ${iconClass}`} />
      <div className="min-w-0 flex-1 leading-relaxed">
        {title && (
          <span className="mr-1.5 font-medium text-[#f4f5f7]">{title}:</span>
        )}
        <span className="break-words text-[#d1d5db]">{message}</span>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss notification"
          className="shrink-0 rounded p-0.5 text-[#9ca3af] transition hover:bg-white/[0.08] hover:text-[#f4f5f7]"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  );
}
