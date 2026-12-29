import * as React from 'react';
import { AlertTriangle, ShieldAlert } from 'lucide-react';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from './dialog';
import { Button } from './button';
import { Input } from './input';
import { Label } from './label';

export interface ConfirmDialogImpact {
  onlineSessions?: number;
  activeMappings?: number;
  activeConnections?: number;
  note?: string;
}

export interface ConfirmDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  variant?: 'destructive' | 'warning';
  impact?: ConfirmDialogImpact;
  /** Optional text the admin must enter (e.g. identity name) before high-risk delete */
  requireConfirmText?: string;
  confirmTextPlaceholder?: string;
  /** Optional reason input (e.g. disconnect reason) */
  reasonLabel?: string;
  reasonPlaceholder?: string;
  loading?: boolean;
  onConfirm: (reason?: string) => void | Promise<void>;
}

export function ConfirmDialog({
  open,
  onOpenChange,
  title,
  description,
  confirmLabel = '确认执行',
  cancelLabel = '取消',
  variant = 'destructive',
  impact,
  requireConfirmText,
  confirmTextPlaceholder,
  reasonLabel,
  reasonPlaceholder,
  loading = false,
  onConfirm,
}: ConfirmDialogProps) {
  const [typedText, setTypedText] = React.useState('');
  const [reason, setReason] = React.useState('');

  React.useEffect(() => {
    if (!open) {
      setTypedText('');
      setReason('');
    }
  }, [open]);

  const confirmDisabled =
    loading || (Boolean(requireConfirmText) && typedText.trim() !== requireConfirmText);

  const hasImpactMetrics =
    impact &&
    (impact.onlineSessions !== undefined ||
      impact.activeMappings !== undefined ||
      impact.activeConnections !== undefined ||
      Boolean(impact.note));

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-md border-rose-500/30">
        <DialogHeader>
          <div className="flex items-center gap-2.5">
            <div
              className={
                variant === 'destructive'
                  ? 'flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-rose-500/15 text-rose-400'
                  : 'flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-amber-500/15 text-amber-400'
              }
            >
              {variant === 'destructive' ? (
                <ShieldAlert className="h-4 w-4" />
              ) : (
                <AlertTriangle className="h-4 w-4" />
              )}
            </div>
            <DialogTitle>{title}</DialogTitle>
          </div>
          <DialogDescription className="pt-1">{description}</DialogDescription>
        </DialogHeader>

        {hasImpactMetrics && (
          <div
            data-testid="confirm-impact-summary"
            className="rounded-md border border-rose-500/30 bg-rose-950/25 p-3"
          >
            <div className="text-[11px] font-medium uppercase tracking-wider text-rose-300">
              受影响实时范围
            </div>
            <div className="mt-2 grid grid-cols-3 gap-2">
              {impact.onlineSessions !== undefined && (
                <div className="rounded bg-slate-950/60 px-2.5 py-1.5">
                  <div className="text-[11px] text-slate-400">在线会话</div>
                  <div className="mt-0.5 font-mono text-base font-semibold tabular-nums text-rose-300">
                    {impact.onlineSessions}
                  </div>
                </div>
              )}
              {impact.activeMappings !== undefined && (
                <div className="rounded bg-slate-950/60 px-2.5 py-1.5">
                  <div className="text-[11px] text-slate-400">活跃映射</div>
                  <div className="mt-0.5 font-mono text-base font-semibold tabular-nums text-amber-300">
                    {impact.activeMappings}
                  </div>
                </div>
              )}
              {impact.activeConnections !== undefined && (
                <div className="rounded bg-slate-950/60 px-2.5 py-1.5">
                  <div className="text-[11px] text-slate-400">活跃连接</div>
                  <div className="mt-0.5 font-mono text-base font-semibold tabular-nums text-rose-300">
                    {impact.activeConnections}
                  </div>
                </div>
              )}
            </div>
            {impact.note && <p className="mt-2 text-xs text-rose-200/90">{impact.note}</p>}
          </div>
        )}

        {reasonLabel && (
          <div className="space-y-1.5">
            <Label htmlFor="confirm-dialog-reason">{reasonLabel}</Label>
            <Input
              id="confirm-dialog-reason"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder={reasonPlaceholder ?? '可选操作原因（将写入审计日志）'}
              maxLength={255}
            />
          </div>
        )}

        {requireConfirmText && (
          <div className="space-y-1.5">
            <Label htmlFor="confirm-dialog-check">
              请输入 <code className="rounded bg-slate-800 px-1.5 py-0.5 text-rose-300">{requireConfirmText}</code> 以确认
            </Label>
            <Input
              id="confirm-dialog-check"
              value={typedText}
              onChange={(e) => setTypedText(e.target.value)}
              placeholder={confirmTextPlaceholder ?? requireConfirmText}
              autoComplete="off"
            />
          </div>
        )}

        <DialogFooter>
          <Button
            type="button"
            variant="outline"
            onClick={() => onOpenChange(false)}
            disabled={loading}
          >
            {cancelLabel}
          </Button>
          <Button
            type="button"
            variant={variant === 'destructive' ? 'destructive' : 'warning'}
            disabled={confirmDisabled}
            onClick={() => onConfirm(reason.trim() || undefined)}
          >
            {loading ? '执行中...' : confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
