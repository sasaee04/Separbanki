import { AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';
import type { ThreatVerdict } from '../security/analyzer';

export function getVerdictMeta(verdict: ThreatVerdict) {
  switch (verdict) {
    case 'safe':
      return {
        label: 'امن',
        shortLabel: 'سبز · امن',
        textClass: 'text-emerald-800 dark:text-emerald-300',
        strongTextClass: 'text-emerald-900 dark:text-emerald-200',
        surfaceClass:
          'bg-emerald-50/80 border-emerald-200 dark:bg-emerald-950/35 dark:border-emerald-900/70',
        barClass: 'bg-emerald-600 dark:bg-emerald-500',
        lampClass: 'bg-emerald-600',
        Icon: CheckCircle2,
      };
    case 'suspicious':
      return {
        label: 'مشکوک',
        shortLabel: 'زرد · مشکوک',
        textClass: 'text-amber-800 dark:text-amber-300',
        strongTextClass: 'text-amber-900 dark:text-amber-200',
        surfaceClass:
          'bg-amber-50/80 border-amber-200 dark:bg-amber-950/35 dark:border-amber-900/70',
        barClass: 'bg-amber-600 dark:bg-amber-500',
        lampClass: 'bg-amber-500',
        Icon: AlertTriangle,
      };
    case 'dangerous':
      return {
        label: 'خطرناک',
        shortLabel: 'قرمز · خطرناک',
        textClass: 'text-red-800 dark:text-red-300',
        strongTextClass: 'text-red-900 dark:text-red-200',
        surfaceClass: 'bg-red-50/90 border-red-200 dark:bg-red-950/40 dark:border-red-900/70',
        barClass: 'bg-red-600 dark:bg-red-500',
        lampClass: 'bg-red-600',
        Icon: ShieldAlert,
      };
  }
}

interface TrafficLightIndicatorProps {
  verdict: ThreatVerdict;
  size?: 'sm' | 'md';
}

export function TrafficLightIndicator({ verdict, size = 'md' }: TrafficLightIndicatorProps) {
  const dotSize = size === 'sm' ? 'h-2.5 w-2.5' : 'h-3.5 w-3.5';
  const containerPad = size === 'sm' ? 'px-2 py-1 gap-1.5' : 'px-2.5 py-2 gap-2';

  return (
    <div
      className={`inline-flex items-center rounded-lg bg-slate-900 dark:bg-slate-950 border border-slate-800 ${containerPad}`}
      aria-label={`چراغ وضعیت امنیتی: ${getVerdictMeta(verdict).label}`}
      role="img"
    >
      <span
        className={`${dotSize} rounded-full transition-opacity ${
          verdict === 'dangerous' ? 'bg-red-500 opacity-100' : 'bg-red-500/25 opacity-40'
        }`}
      />
      <span
        className={`${dotSize} rounded-full transition-opacity ${
          verdict === 'suspicious' ? 'bg-amber-400 opacity-100' : 'bg-amber-400/25 opacity-40'
        }`}
      />
      <span
        className={`${dotSize} rounded-full transition-opacity ${
          verdict === 'safe' ? 'bg-emerald-400 opacity-100' : 'bg-emerald-400/25 opacity-40'
        }`}
      />
    </div>
  );
}
