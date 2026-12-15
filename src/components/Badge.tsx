import type { ReactNode } from 'react';
import type { SeverityLevel } from '../core/types';

export type BadgeTone = 'neutral' | 'accent' | 'warning' | 'high' | 'danger';

export interface BadgeProps {
  children: ReactNode;
  tone?: BadgeTone;
  mono?: boolean;
  title?: string;
  className?: string;
}

const TONE_CLASSES: Record<BadgeTone, string> = {
  neutral: 'border-white/[0.1] bg-white/[0.04] text-[#a1a8b6]',
  accent: 'border-[#26b5a4]/30 bg-[#26b5a4]/10 text-[#62d4c5]',
  warning: 'border-[#d99b26]/30 bg-[#d99b26]/10 text-[#e8be6b]',
  high: 'border-[#d96b27]/30 bg-[#d96b27]/10 text-[#ee9c68]',
  danger: 'border-[#dc4c64]/30 bg-[#dc4c64]/10 text-[#f18f9f]',
};

/**
 * Unified compact badge (consistent 20px height, 4px radius, 10px font size).
 */
export function Badge({
  children,
  tone = 'neutral',
  mono = false,
  title,
  className = '',
}: BadgeProps) {
  return (
    <span
      title={title}
      className={`inline-flex h-5 shrink-0 items-center justify-center gap-1 whitespace-nowrap rounded-[4px] border px-1.5 text-[10px] font-medium leading-none tabular ${
        mono ? 'font-mono' : 'font-sans'
      } ${TONE_CLASSES[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

export function severityToBadgeTone(severity: SeverityLevel): BadgeTone {
  switch (severity) {
    case 'CRITICAL':
      return 'danger';
    case 'HIGH':
      return 'high';
    case 'MEDIUM':
      return 'warning';
    case 'NONE':
      return 'accent';
    case 'LOW':
    case 'UNKNOWN':
    default:
      return 'neutral';
  }
}
