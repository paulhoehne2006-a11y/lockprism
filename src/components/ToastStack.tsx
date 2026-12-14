import { X } from 'lucide-react';

export interface ToastItem {
  id: string;
  title: string;
  detail?: string;
  tone?: 'neutral' | 'success' | 'warning' | 'danger';
}

export interface ToastStackProps {
  toasts: ToastItem[];
  onDismiss: (id: string) => void;
}

function getToneDotClass(tone: ToastItem['tone']): string {
  switch (tone) {
    case 'success':
      return 'bg-[#34d399]';
    case 'warning':
      return 'bg-[#eab308]';
    case 'danger':
      return 'bg-[#f43f5e]';
    case 'neutral':
    default:
      return 'bg-[#9ca3af]';
  }
}

export function ToastStack({ toasts, onDismiss }: ToastStackProps) {
  if (toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      aria-label="Notifications"
      className="pointer-events-none fixed top-14 right-4 z-50 flex w-[min(360px,calc(100vw-2rem))] flex-col gap-2"
    >
      {toasts.map((toast) => (
        <div
          key={toast.id}
          role="status"
          className="animate-lp-fade-up pointer-events-auto flex items-start gap-2.5 rounded-lg border border-white/[0.1] bg-[#10131a] px-3.5 py-2.5 shadow-2xl hairline-top"
        >
          <span
            className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${getToneDotClass(
              toast.tone,
            )}`}
            aria-hidden="true"
          />
          <div className="min-w-0 flex-1">
            <p className="text-xs font-medium text-[#f4f5f7]">{toast.title}</p>
            {toast.detail && (
              <p className="mt-0.5 break-words text-[11px] leading-relaxed text-[#9ca3af]">
                {toast.detail}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={() => onDismiss(toast.id)}
            aria-label={`Dismiss notification: ${toast.title}`}
            className="shrink-0 rounded p-0.5 text-[#6b7280] transition hover:bg-white/[0.06] hover:text-[#f4f5f7]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ))}
    </div>
  );
}
