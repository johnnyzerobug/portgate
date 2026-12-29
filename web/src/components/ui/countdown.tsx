import { useEffect, useState } from 'react';
import { Clock } from 'lucide-react';
import { cn, formatCountdownSec } from '@/lib/utils';
import { useServerClockOffsetMs } from '@/realtime/realtimeStore';

export interface ServerCountdownProps {
  expiresAtMs: number | null | undefined;
  className?: string;
  showIcon?: boolean;
  expiredText?: string;
  emptyText?: string;
}

/**
 * Displays remaining duration calibrated against server authority clock offset
 * received from SSE `connected` and `traffic.tick` events.
 */
export function ServerCountdown({
  expiresAtMs,
  className,
  showIcon = false,
  expiredText = '已到期',
  emptyText = '待生效',
}: ServerCountdownProps) {
  const clockOffsetMs = useServerClockOffsetMs();
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    if (!expiresAtMs) return;
    const timer = setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => clearInterval(timer);
  }, [expiresAtMs]);

  if (!expiresAtMs) {
    return <span className={cn('text-slate-500', className)}>{emptyText}</span>;
  }

  const serverNow = nowMs + clockOffsetMs;
  const remainingSec = Math.floor((expiresAtMs - serverNow) / 1000);

  if (remainingSec <= 0) {
    return (
      <span className={cn('inline-flex items-center gap-1 font-mono text-rose-400', className)}>
        {showIcon && <Clock className="h-3 w-3" />}
        {expiredText}
      </span>
    );
  }

  const isExpiringSoon = remainingSec <= 15 * 60;

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 font-mono tabular-nums',
        isExpiringSoon ? 'text-amber-300' : 'text-slate-200',
        className,
      )}
    >
      {showIcon && <Clock className="h-3 w-3" />}
      {formatCountdownSec(remainingSec)}
    </span>
  );
}
