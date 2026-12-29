import { useEffect, useState, type FormEvent } from 'react';
import type { IdentityItem, IdentityMutationRequest } from '@/types/api';
import {
  ALLOWED_PROTOCOLS,
  ALLOWED_PROTOCOL_LABELS,
  APPROVAL_MODES,
  APPROVAL_MODE_LABELS,
  type AllowedProtocols,
  type ApprovalMode,
} from '@/types/protocol';
import {
  validateIdentityForm,
  type IdentityFormErrors,
  type IdentityFormValues,
} from '@/lib/validation';
import {
  formatDurationSec,
  fromDatetimeLocalValue,
  toDatetimeLocalValue,
} from '@/lib/utils';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Label } from '@/components/ui/label';

export interface IdentityFormDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  editing?: IdentityItem | null;
  loading?: boolean;
  serverError?: string | null;
  onSubmit: (payload: IdentityMutationRequest) => void | Promise<void>;
}

const DEFAULT_VALUES: IdentityFormValues = {
  name: '',
  group_tag: '',
  remark: '',
  approval_mode: 'manual',
  max_concurrent_sessions: 3,
  max_mappings_per_session: 10,
  allowed_protocols: 'both',
  max_single_duration_sec: 28800,
  max_total_duration_sec: 86400,
  bandwidth_limit_kbps: 0,
  total_expires_at_ms: null,
};

export function IdentityFormDialog({
  open,
  onOpenChange,
  editing,
  loading = false,
  serverError,
  onSubmit,
}: IdentityFormDialogProps) {
  const [values, setValues] = useState<IdentityFormValues>(DEFAULT_VALUES);
  const [expiryInput, setExpiryInput] = useState('');
  const [errors, setErrors] = useState<IdentityFormErrors>({});

  useEffect(() => {
    if (open) {
      if (editing) {
        setValues({
          name: editing.name,
          group_tag: editing.group_tag,
          remark: editing.remark,
          approval_mode: editing.approval_mode,
          max_concurrent_sessions: editing.max_concurrent_sessions,
          max_mappings_per_session: editing.max_mappings_per_session,
          allowed_protocols: editing.allowed_protocols,
          max_single_duration_sec: editing.max_single_duration_sec,
          max_total_duration_sec: editing.max_total_duration_sec,
          bandwidth_limit_kbps: editing.bandwidth_limit_kbps,
          total_expires_at_ms: editing.total_expires_at_ms,
        });
        setExpiryInput(toDatetimeLocalValue(editing.total_expires_at_ms));
      } else {
        setValues(DEFAULT_VALUES);
        setExpiryInput('');
      }
      setErrors({});
    }
  }, [open, editing]);

  const setField = <K extends keyof IdentityFormValues>(key: K, value: IdentityFormValues[K]) => {
    setValues((prev) => ({ ...prev, [key]: value }));
    setErrors((prev) => {
      if (!prev[key]) return prev;
      const next = { ...prev };
      delete next[key];
      return next;
    });
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const totalExpires = expiryInput.trim() ? fromDatetimeLocalValue(expiryInput) : null;
    const candidate: IdentityFormValues = {
      ...values,
      total_expires_at_ms: totalExpires,
    };

    const validationErrors = validateIdentityForm(candidate);
    if (expiryInput.trim() && totalExpires === null) {
      validationErrors.total_expires_at_ms = '请输入合法的有效截止时间';
    }

    if (Object.keys(validationErrors).length > 0) {
      setErrors(validationErrors);
      return;
    }

    onSubmit({
      name: candidate.name.trim(),
      group_tag: candidate.group_tag.trim(),
      remark: candidate.remark.trim(),
      approval_mode: candidate.approval_mode,
      max_concurrent_sessions: candidate.max_concurrent_sessions,
      max_mappings_per_session: candidate.max_mappings_per_session,
      allowed_protocols: candidate.allowed_protocols,
      max_single_duration_sec: candidate.max_single_duration_sec,
      max_total_duration_sec: candidate.max_total_duration_sec,
      bandwidth_limit_kbps: candidate.bandwidth_limit_kbps,
      total_expires_at_ms: candidate.total_expires_at_ms,
    });
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] max-w-2xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>{editing ? `编辑标识：${editing.name}` : '新建客户端标识'}</DialogTitle>
          <DialogDescription>
            标识决定现场交付包的审批模式、并发会话数、单会话映射条数、时长上限与限速策略。
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSubmit} className="space-y-4">
          {serverError && (
            <div
              role="alert"
              className="rounded-md border border-rose-500/40 bg-rose-950/30 px-3 py-2 text-xs text-rose-200"
            >
              {serverError}
            </div>
          )}

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="identity-name">标识名称 *</Label>
              <Input
                id="identity-name"
                value={values.name}
                onChange={(e) => setField('name', e.target.value)}
                placeholder="例如：A厂交付组-张三"
              />
              {errors.name && (
                <p role="alert" className="text-[11px] text-rose-400">
                  {errors.name}
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="identity-group">分组标签</Label>
              <Input
                id="identity-group"
                value={values.group_tag}
                onChange={(e) => setField('group_tag', e.target.value)}
                placeholder="例如：华东产线 / 售后运维"
              />
              {errors.group_tag && (
                <p role="alert" className="text-[11px] text-rose-400">
                  {errors.group_tag}
                </p>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="identity-approval-mode">审批模式</Label>
              <select
                id="identity-approval-mode"
                value={values.approval_mode}
                onChange={(e) => setField('approval_mode', e.target.value as ApprovalMode)}
                className="flex h-8 w-full rounded-md border border-slate-700/80 bg-slate-950/70 px-2.5 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500/60"
              >
                {APPROVAL_MODES.map((mode) => (
                  <option key={mode} value={mode}>
                    {APPROVAL_MODE_LABELS[mode]}
                  </option>
                ))}
              </select>
              <p className="text-[11px] text-slate-500">
                {values.approval_mode === 'auto'
                  ? '配额内新会话、增量变更与续期自动批准放行'
                  : '新会话、新增/修改映射与续期均需管理员审批后生效'}
              </p>
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="identity-protocols">允许传输协议</Label>
              <select
                id="identity-protocols"
                value={values.allowed_protocols}
                onChange={(e) => setField('allowed_protocols', e.target.value as AllowedProtocols)}
                className="flex h-8 w-full rounded-md border border-slate-700/80 bg-slate-950/70 px-2.5 text-xs text-slate-100 focus:outline-none focus:ring-2 focus:ring-sky-500/60"
              >
                {ALLOWED_PROTOCOLS.map((proto) => (
                  <option key={proto} value={proto}>
                    {ALLOWED_PROTOCOL_LABELS[proto]}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div className="space-y-1.5">
              <Label htmlFor="identity-max-sessions">最大并发会话数</Label>
              <Input
                id="identity-max-sessions"
                type="number"
                min={1}
                value={values.max_concurrent_sessions}
                onChange={(e) => setField('max_concurrent_sessions', Number(e.target.value))}
              />
              {errors.max_concurrent_sessions && (
                <p role="alert" className="text-[11px] text-rose-400">
                  {errors.max_concurrent_sessions}
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="identity-max-mappings">单会话最大映射数</Label>
              <Input
                id="identity-max-mappings"
                type="number"
                min={1}
                value={values.max_mappings_per_session}
                onChange={(e) => setField('max_mappings_per_session', Number(e.target.value))}
              />
              {errors.max_mappings_per_session && (
                <p role="alert" className="text-[11px] text-rose-400">
                  {errors.max_mappings_per_session}
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="identity-bw">单隧道限速 (KB/s)</Label>
              <Input
                id="identity-bw"
                type="number"
                min={0}
                value={values.bandwidth_limit_kbps}
                onChange={(e) => setField('bandwidth_limit_kbps', Number(e.target.value))}
              />
              <p className="text-[11px] text-slate-500">0 表示不限速</p>
              {errors.bandwidth_limit_kbps && (
                <p role="alert" className="text-[11px] text-rose-400">
                  {errors.bandwidth_limit_kbps}
                </p>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="identity-single-duration">单次最大时长（秒）</Label>
              <Input
                id="identity-single-duration"
                type="number"
                min={60}
                value={values.max_single_duration_sec}
                onChange={(e) => setField('max_single_duration_sec', Number(e.target.value))}
              />
              <p className="text-[11px] text-slate-500">
                约 {formatDurationSec(values.max_single_duration_sec)}
              </p>
              {errors.max_single_duration_sec && (
                <p role="alert" className="text-[11px] text-rose-400">
                  {errors.max_single_duration_sec}
                </p>
              )}
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="identity-total-duration">单会话累计最长有效时长（秒）</Label>
              <Input
                id="identity-total-duration"
                type="number"
                min={60}
                value={values.max_total_duration_sec}
                onChange={(e) => setField('max_total_duration_sec', Number(e.target.value))}
              />
              <p className="text-[11px] text-slate-500">
                约 {formatDurationSec(values.max_total_duration_sec)}
              </p>
              {errors.max_total_duration_sec && (
                <p role="alert" className="text-[11px] text-rose-400">
                  {errors.max_total_duration_sec}
                </p>
              )}
            </div>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="identity-total-expiry">标识总有效期（留空表示长期有效）</Label>
            <div className="flex items-center gap-2">
              <Input
                id="identity-total-expiry"
                type="datetime-local"
                value={expiryInput}
                onChange={(e) => setExpiryInput(e.target.value)}
              />
              {expiryInput && (
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setExpiryInput('')}
                >
                  设为长期有效
                </Button>
              )}
            </div>
            {errors.total_expires_at_ms && (
              <p role="alert" className="text-[11px] text-rose-400">
                {errors.total_expires_at_ms}
              </p>
            )}
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="identity-remark">备注</Label>
            <Textarea
              id="identity-remark"
              value={values.remark}
              onChange={(e) => setField('remark', e.target.value)}
              placeholder="用途说明、责任人或现场项目背景"
              maxLength={255}
            />
            {errors.remark && (
              <p role="alert" className="text-[11px] text-rose-400">
                {errors.remark}
              </p>
            )}
          </div>

          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              onClick={() => onOpenChange(false)}
              disabled={loading}
            >
              取消
            </Button>
            <Button type="submit" disabled={loading}>
              {loading ? '保存中...' : editing ? '保存策略变更' : '创建标识'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
