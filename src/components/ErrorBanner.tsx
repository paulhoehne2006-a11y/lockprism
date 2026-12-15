import { AlertTriangle, Info, X } from 'lucide-react';
import { useT } from '../i18n';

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
  const { t } = useT();
  const resolvedTone: ErrorBannerTone = tone ?? variant ?? 'error';

  const containerClasses =
    resolvedTone === 'error'
      ? 'border-[#dc4c64]/30 bg-[#181014]'
      : resolvedTone === 'warning'
        ? 'border-[#d99b26]/30 bg-[#17140d]'
        : 'border-white/[0.1] bg-[#13161d]';

  const Icon = resolvedTone === 'info' ? Info : AlertTriangle;
  const iconClass =
    resolvedTone === 'error'
      ? 'text-[#dc4c64]'
      : resolvedTone === 'warning'
        ? 'text-[#d99b26]'
        : 'text-[#26b5a4]';

  return (
    <div
      role={resolvedTone === 'info' ? 'status' : 'alert'}
      className={`flex items-start gap-2.5 rounded-[6px] border px-3 py-2 text-xs ${containerClasses}`}
    >
      <Icon className={`mt-0.5 h-3.5 w-3.5 shrink-0 ${iconClass}`} />
      <div className="min-w-0 flex-1 leading-relaxed">
        {title && (
          <span className="mr-1.5 font-medium text-[#f3f4f6]">{title}:</span>
        )}
        <span className="break-words text-[#d1d5db]">{message}</span>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label={t.common.dismissNotification}
          className="shrink-0 rounded-[4px] p-0.5 text-[#9ca3af] transition hover:bg-white/[0.08] hover:text-[#f3f4f6]"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      )}
    </div>
  );
}
