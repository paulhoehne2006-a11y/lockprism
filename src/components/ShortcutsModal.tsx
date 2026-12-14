import { useEffect } from 'react';
import { Keyboard, X } from 'lucide-react';

export interface ShortcutsModalProps {
  isOpen: boolean;
  onClose: () => void;
}

interface ShortcutRow {
  keys: string[];
  label: string;
  scope: string;
}

const SHORTCUT_ROWS: ShortcutRow[] = [
  {
    keys: ['⌘', 'K'],
    label: 'Open global command palette (or Ctrl+K)',
    scope: 'Global',
  },
  {
    keys: ['1'],
    label: 'Switch to Supply Chain Graph',
    scope: 'Views',
  },
  {
    keys: ['2'],
    label: 'Switch to Explorer & Chokepoints',
    scope: 'Views',
  },
  {
    keys: ['3'],
    label: 'Switch to BSI / EU CRA Audit',
    scope: 'Views',
  },
  {
    keys: ['4'],
    label: 'Switch to SBOM / VEX Studio',
    scope: 'Views',
  },
  {
    keys: ['5'],
    label: 'Switch to Compare Lockfiles',
    scope: 'Views',
  },
  {
    keys: ['↑', '↓'],
    label: 'Move selection inside Command Palette',
    scope: 'Palette',
  },
  {
    keys: ['↵'],
    label: 'Execute command or focus package in graph',
    scope: 'Palette',
  },
  {
    keys: ['Esc'],
    label: 'Close modal, palette, popover, or inspector drawer',
    scope: 'Global',
  },
  {
    keys: ['?'],
    label: 'Toggle this keyboard shortcuts reference',
    scope: 'Global',
  },
];

export function ShortcutsModal({ isOpen, onClose }: ShortcutsModalProps) {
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

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Keyboard Shortcuts"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#08090c]/80 px-4 py-6 backdrop-blur-sm"
    >
      <div className="animate-lp-fade-up w-full max-w-lg rounded-xl border border-white/[0.12] bg-[#12151c]/95 shadow-2xl backdrop-blur-xl hairline-top">
        <div className="flex items-center justify-between border-b border-white/[0.08] px-5 py-3.5">
          <div className="flex items-center gap-2.5">
            <Keyboard className="h-4 w-4 text-[#2dd4bf]" />
            <h2 className="font-display text-sm font-semibold tracking-tight text-[#f4f5f7]">
              Keyboard Shortcuts
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close keyboard shortcuts"
            className="rounded-md p-1 text-[#6b7280] transition hover:bg-white/[0.06] hover:text-[#f4f5f7]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="divide-y divide-white/[0.06] px-5 py-2">
          {SHORTCUT_ROWS.map((row) => (
            <div
              key={row.label}
              className="flex items-center justify-between gap-4 py-2.5"
            >
              <div className="min-w-0">
                <p className="text-xs text-[#f4f5f7]">{row.label}</p>
                <p className="text-[10px] font-mono uppercase tracking-wider text-[#6b7280]">
                  {row.scope}
                </p>
              </div>
              <div className="flex shrink-0 items-center gap-1">
                {row.keys.map((keyLabel) => (
                  <kbd
                    key={keyLabel}
                    className="inline-flex min-w-[24px] items-center justify-center rounded border border-white/[0.12] bg-[#181c26] px-1.5 py-0.5 font-mono text-[11px] font-medium text-[#f4f5f7]"
                  >
                    {keyLabel}
                  </kbd>
                ))}
              </div>
            </div>
          ))}
        </div>

        <div className="flex items-center justify-between border-t border-white/[0.08] px-5 py-2.5 text-[11px] text-[#6b7280]">
          <span>Shortcuts are paused while typing in inputs</span>
          <span className="font-mono">Esc to close</span>
        </div>
      </div>
    </div>
  );
}
