import { ArrowRight, Clock, Minus, Pencil, Plus } from 'lucide-react';
import type { ApprovalPayload, ApprovalRequestItem } from '@/types/api';
import { formatDurationSec, formatTimestamp } from '@/lib/utils';
import { ProtocolBadge } from '@/components/ui/status-badges';

function resolveApprovalPayload(item: ApprovalRequestItem): ApprovalPayload {
  if (item.payload && typeof item.payload === 'object') {
    return item.payload;
  }
  if (item.payload_json) {
    try {
      return JSON.parse(item.payload_json) as ApprovalPayload;
    } catch {
      return {};
    }
  }
  return {};
}

export function ApprovalDiffView({ item }: { item: ApprovalRequestItem }) {
  const payload = resolveApprovalPayload(item);

  if (item.request_type === 'session_renew') {
    const extendSec = payload.extend_duration_sec ?? item.requested_duration_sec ?? 0;
    return (
      <div
        data-testid={`approval-renew-${item.id}`}
        className="rounded-md border border-amber-500/30 bg-amber-950/20 p-3 text-xs"
      >
        <div className="flex flex-wrap items-center gap-2 font-medium text-amber-200">
          <Clock className="h-3.5 w-3.5 text-amber-400" />
          <span>申请延长会话时长：{formatDurationSec(extendSec)}</span>
          {payload.current_expires_at_ms && (
            <span className="font-mono text-[11px] text-slate-400">
              （原到期 {formatTimestamp(payload.current_expires_at_ms)}）
            </span>
          )}
        </div>
        {payload.reason && (
          <p className="mt-1.5 text-slate-300">续期说明：{payload.reason}</p>
        )}
      </div>
    );
  }

  if (item.request_type === 'new_session') {
    const mappings = payload.mappings ?? [];
    return (
      <div data-testid={`approval-new-session-${item.id}`} className="space-y-1.5">
        <div className="text-[11px] font-medium text-slate-400">
          申请初始化 {mappings.length} 条 Socket 映射：
        </div>
        {mappings.length === 0 ? (
          <div className="rounded border border-slate-800 bg-slate-950/50 px-3 py-2 text-xs text-slate-500">
            未携带初始映射列表
          </div>
        ) : (
          <div className="space-y-1">
            {mappings.map((m, idx) => (
              <div
                key={m.local_rule_id ?? `${m.protocol}-${m.target_ip}-${m.target_port}-${idx}`}
                className="flex flex-wrap items-center gap-2 rounded border border-sky-500/25 bg-sky-950/20 px-2.5 py-1.5 text-xs"
              >
                <ProtocolBadge protocol={m.protocol} />
                <code className="font-mono text-slate-100">
                  {m.target_ip}:{m.target_port}
                </code>
                {m.remark && <span className="text-slate-400">· {m.remark}</span>}
              </div>
            ))}
          </div>
        )}
      </div>
    );
  }

  // `mapping_delta`: highlight added (+), modified (~), removed (-)
  const added = payload.added ?? [];
  const modified = payload.modified ?? payload.updated ?? [];
  const removed = payload.removed ?? [];

  const totalChanges = added.length + modified.length + removed.length;

  return (
    <div data-testid={`approval-delta-${item.id}`} className="space-y-2">
      <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
        <span>映射增量变更差异：</span>
        {added.length > 0 && <span className="font-medium text-emerald-400">+{added.length} 新增</span>}
        {modified.length > 0 && <span className="font-medium text-amber-300">~{modified.length} 修改</span>}
        {removed.length > 0 && <span className="font-medium text-rose-400">-{removed.length} 删除</span>}
      </div>

      {totalChanges === 0 ? (
        <div className="rounded border border-slate-800 bg-slate-950/50 px-3 py-2 text-xs text-slate-500">
          无结构化映射差异明细
        </div>
      ) : (
        <div className="space-y-1.5">
          {added.map((m, idx) => (
            <div
              key={`add-${m.local_rule_id ?? idx}`}
              data-diff-kind="added"
              className="flex flex-wrap items-center gap-2 rounded-md border border-emerald-500/35 bg-emerald-950/30 px-2.5 py-1.5 text-xs text-emerald-100"
            >
              <span className="inline-flex items-center gap-1 rounded bg-emerald-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                <Plus className="h-3 w-3" />
                新增
              </span>
              <ProtocolBadge protocol={m.protocol} />
              <code className="font-mono font-medium">
                {m.target_ip}:{m.target_port}
              </code>
              {m.remark && <span className="text-emerald-200/80">· {m.remark}</span>}
            </div>
          ))}

          {modified.map((diff, idx) => (
            <div
              key={`mod-${diff.local_rule_id ?? idx}`}
              data-diff-kind="modified"
              className="flex flex-wrap items-center gap-2 rounded-md border border-amber-500/35 bg-amber-950/30 px-2.5 py-1.5 text-xs text-amber-100"
            >
              <span className="inline-flex items-center gap-1 rounded bg-amber-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-amber-300">
                <Pencil className="h-3 w-3" />
                修改
              </span>
              <ProtocolBadge protocol={diff.before.protocol} />
              <code className="font-mono text-slate-400 line-through">
                {diff.before.target_ip}:{diff.before.target_port}
              </code>
              <ArrowRight className="h-3.5 w-3.5 text-amber-400" />
              {diff.after.protocol !== diff.before.protocol && (
                <ProtocolBadge protocol={diff.after.protocol} />
              )}
              <code className="font-mono font-medium text-amber-200">
                {diff.after.target_ip}:{diff.after.target_port}
              </code>
              {diff.after.remark && (
                <span className="text-amber-200/80">· {diff.after.remark}</span>
              )}
            </div>
          ))}

          {removed.map((m, idx) => (
            <div
              key={`rem-${m.local_rule_id ?? idx}`}
              data-diff-kind="removed"
              className="flex flex-wrap items-center gap-2 rounded-md border border-rose-500/35 bg-rose-950/30 px-2.5 py-1.5 text-xs text-rose-100"
            >
              <span className="inline-flex items-center gap-1 rounded bg-rose-500/20 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                <Minus className="h-3 w-3" />
                删除
              </span>
              <ProtocolBadge protocol={m.protocol} />
              <code className="font-mono text-rose-200/80 line-through">
                {m.target_ip}:{m.target_port}
              </code>
              {m.public_port && (
                <span className="font-mono text-[11px] text-rose-300/80">
                  （释放公网端口 :{m.public_port}）
                </span>
              )}
              {m.remark && <span className="text-rose-200/75">· {m.remark}</span>}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
