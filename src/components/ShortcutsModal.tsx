import { useEffect } from 'react';
import { Keyboard, X } from 'lucide-react';
import { useT } from '../i18n';

export interface ShortcutsModalProps {
  isOpen: boolean;
  onClose: () => void;
}

export function ShortcutsModal({ isOpen, onClose }: ShortcutsModalProps) {
  const { t } = useT();

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const rows = [
    { keys: ['⌘', 'K'], label: t.shortcuts.rows.palette, scope: t.shortcuts.scopes.global },
    { keys: ['1'], label: t.shortcuts.rows.graph, scope: t.shortcuts.scopes.views },
    { keys: ['2'], label: t.shortcuts.rows.table, scope: t.shortcuts.scopes.views },
    { keys: ['3'], label: t.shortcuts.rows.bsi, scope: t.shortcuts.scopes.views },
    { keys: ['4'], label: t.shortcuts.rows.studio, scope: t.shortcuts.scopes.views },
    { keys: ['5'], label: t.shortcuts.rows.diff, scope: t.shortcuts.scopes.views },
    { keys: ['↑', '↓'], label: t.shortcuts.rows.move, scope: t.shortcuts.scopes.palette },
    { keys: ['↵'], label: t.shortcuts.rows.execute, scope: t.shortcuts.scopes.palette },
    { keys: ['Esc'], label: t.shortcuts.rows.close, scope: t.shortcuts.scopes.global },
    { keys: ['?'], label: t.shortcuts.rows.help, scope: t.shortcuts.scopes.global },
  ];

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={t.shortcuts.dialogAria}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#090a0d]/80 px-4 py-6 backdrop-blur-sm"
    >
      <div className="animate-lp-fade-up w-full max-w-lg rounded-[8px] border border-white/[0.12] bg-[#13161d] shadow-xl shadow-black/60">
        <div className="flex items-center justify-between border-b border-white/[0.08] px-5 py-3.5">
          <div className="flex items-center gap-2">
            <Keyboard className="h-4 w-4 text-[#9ca3af]" />
            <h2 className="font-display text-sm font-semibold tracking-tight text-[#f3f4f6]">
              {t.shortcuts.title}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t.shortcuts.closeAria}
            className="rounded-[6px] p-1 text-[#9ca3af] transition hover:bg-white/[0.06] hover:text-[#f3f4f6]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="divide-y divide-white/[0.06] px-5 py-1.5">
          {rows.map((row) => (
            <div
              key={row.label}
              className="flex items-center justify-between gap-4 py-2.5"
            >
              <div className="min-w-0">
                <p className="text-xs text-[#f3f4f6]">{row.label}</p>
                <p className="text-[11px] text-[#717887]">{row.scope}</p>
              </div>
              <div className="flex shrink-0 items-center gap-1">
                {row.keys.map((keyLabel) => (
                  <kbd
                    key={keyLabel}
                    className="inline-flex h-6 min-w-[24px] items-center justify-center rounded-[4px] border border-white/[0.12] bg-[#191d26] px-1.5 font-mono text-[11px] font-medium text-[#f3f4f6]"
                  >
                    {keyLabel}
                  </kbd>
                ))}
              </div>
            </div>
          ))}
        </div>

        <div className="flex items-center justify-between border-t border-white/[0.08] px-5 py-2.5 text-[11px] text-[#717887]">
          <span>{t.shortcuts.footerPaused}</span>
          <span>{t.shortcuts.footerClose}</span>
        </div>
      </div>
    </div>
  );
}
