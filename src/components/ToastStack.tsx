import { X } from 'lucide-react';
import { useT } from '../i18n';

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
      return 'bg-[#26b5a4]';
    case 'warning':
      return 'bg-[#d99b26]';
    case 'danger':
      return 'bg-[#dc4c64]';
    case 'neutral':
    default:
      return 'bg-[#9ca3af]';
  }
}

export function ToastStack({ toasts, onDismiss }: ToastStackProps) {
  const { t } = useT();
  if (toasts.length === 0) return null;

  return (
    <div
      aria-live="polite"
      aria-label={t.toasts.regionAria}
      className="pointer-events-none fixed bottom-4 right-4 z-50 flex w-[min(360px,calc(100vw-2rem))] flex-col gap-2 md:bottom-10"
    >
      {toasts.map((toast) => (
        <div
          key={toast.id}
          role="status"
          className="animate-lp-fade-up pointer-events-auto flex items-start gap-2.5 rounded-[8px] border border-white/[0.12] bg-[#13161d] px-3.5 py-2.5 shadow-xl shadow-black/60"
        >
          <span
            className={`mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full ${getToneDotClass(
              toast.tone,
            )}`}
            aria-hidden="true"
          />
          <div className="min-w-0 flex-1">
            <p className="text-xs font-medium text-[#f3f4f6]">{toast.title}</p>
            {toast.detail && (
              <p className="mt-0.5 break-words text-[11px] leading-relaxed text-[#9ca3af]">
                {toast.detail}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={() => onDismiss(toast.id)}
            aria-label={t.toasts.dismissAria(toast.title)}
            className="shrink-0 rounded-[4px] p-0.5 text-[#717887] transition hover:bg-white/[0.06] hover:text-[#f3f4f6]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      ))}
    </div>
  );
}
