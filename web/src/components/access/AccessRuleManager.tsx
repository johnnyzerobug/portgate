import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Plus, ShieldCheck, Trash2 } from 'lucide-react';
import { createAccessRule, deleteAccessRule, fetchAccessRules } from '@/api/endpoints';
import { getErrorMessage } from '@/api/client';
import { queryKeys } from '@/api/queryKeys';
import type { AccessRuleItem } from '@/types/api';
import { SCOPE_TYPE_LABELS, type ScopeType } from '@/types/protocol';
import { validateCidr } from '@/lib/validation';
import { formatTimestamp } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Badge } from '@/components/ui/badge';
import { pushToast } from '@/components/ui/toast-store';

export interface AccessRuleManagerProps {
  scopeType: ScopeType;
  scopeId?: string;
  /** Optional preloaded rules (e.g. from SessionDetail) to avoid redundant initial query */
  initialRules?: AccessRuleItem[];
  title?: string;
  description?: string;
  onChanged?: () => void;
}

export function AccessRuleManager({
  scopeType,
  scopeId = '',
  initialRules,
  title,
  description,
  onChanged,
}: AccessRuleManagerProps) {
  const queryClient = useQueryClient();
  const [cidr, setCidr] = useState('');
  const [remark, setRemark] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  const queryParams = {
    scope_type: scopeType,
    ...(scopeType !== 'global' ? { scope_id: scopeId } : {}),
  };

  const { data: rules = initialRules ?? [], isLoading } = useQuery({
    queryKey: queryKeys.accessRules(queryParams),
    queryFn: () => fetchAccessRules(queryParams),
    initialData: initialRules,
  });

  const createMutation = useMutation({
    mutationFn: () =>
      createAccessRule({
        scope_type: scopeType,
        ...(scopeType !== 'global' ? { scope_id: scopeId } : {}),
        cidr: cidr.trim(),
        remark: remark.trim() || undefined,
      }),
    onSuccess: () => {
      setCidr('');
      setRemark('');
      setFormError(null);
      pushToast({
        title: '来源白名单已添加并热生效',
        variant: 'success',
      });
      void queryClient.invalidateQueries({ queryKey: queryKeys.accessRulesAll });
      onChanged?.();
    },
    onError: (err) => {
      setFormError(getErrorMessage(err));
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteAccessRule(id),
    onSuccess: () => {
      pushToast({ title: '已移除白名单规则', variant: 'default' });
      void queryClient.invalidateQueries({ queryKey: queryKeys.accessRulesAll });
      onChanged?.();
    },
    onError: (err) => {
      pushToast({
        title: '删除规则失败',
        description: getErrorMessage(err),
        variant: 'destructive',
      });
    },
  });

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    const validationErr = validateCidr(cidr);
    if (validationErr) {
      setFormError(validationErr);
      return;
    }
    if (remark.length > 255) {
      setFormError('备注最多 255 个字符');
      return;
    }
    setFormError(null);
    createMutation.mutate();
  };

  return (
    <div className="space-y-3">
      {(title || description) && (
        <div>
          {title && (
            <div className="flex items-center gap-2 text-sm font-medium text-slate-100">
              <ShieldCheck className="h-4 w-4 text-sky-400" />
              <span>{title}</span>
              <Badge variant="outline">{SCOPE_TYPE_LABELS[scopeType]}</Badge>
            </div>
          )}
          {description && <p className="mt-1 text-xs text-slate-400">{description}</p>}
        </div>
      )}

      <form onSubmit={handleSubmit} className="flex flex-col gap-2 sm:flex-row sm:items-start">
        <div className="flex-1 space-y-1">
          <Input
            aria-label="来源白名单 CIDR"
            placeholder="输入 IPv4/IPv6 CIDR，如 203.0.113.10/32 或 10.0.0.0/24"
            value={cidr}
            onChange={(e) => {
              setCidr(e.target.value);
              if (formError) setFormError(null);
            }}
          />
          {formError && (
            <p role="alert" className="text-[11px] text-rose-400">
              {formError}
            </p>
          )}
        </div>
        <Input
          aria-label="白名单备注"
          className="sm:w-48"
          placeholder="备注（如公司出口 IP）"
          value={remark}
          maxLength={255}
          onChange={(e) => setRemark(e.target.value)}
        />
        <Button type="submit" disabled={createMutation.isPending}>
          <Plus className="h-3.5 w-3.5" />
          添加规则
        </Button>
      </form>

      {isLoading ? (
        <div className="py-4 text-center text-xs text-slate-500">加载白名单规则中...</div>
      ) : rules.length === 0 ? (
        <div className="rounded-md border border-dashed border-slate-800 bg-slate-950/40 px-3 py-4 text-center text-xs text-slate-400">
          当前作用域未配置启用规则（按三级优先级回退上级白名单；三级均空时默认放行全部来源）
        </div>
      ) : (
        <div className="divide-y divide-slate-800/80 rounded-md border border-slate-800 bg-slate-950/50">
          {rules.map((rule) => (
            <div
              key={rule.id}
              className="flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-xs"
            >
              <div className="flex flex-wrap items-center gap-2">
                <code className="rounded bg-slate-900 px-2 py-0.5 font-mono text-sky-300">
                  {rule.cidr}
                </code>
                {rule.remark && <span className="text-slate-300">{rule.remark}</span>}
                <span className="text-[11px] text-slate-500">
                  {formatTimestamp(rule.created_at_ms)}
                </span>
              </div>
              <Button
                type="button"
                variant="ghost"
                size="icon-sm"
                aria-label={`删除白名单 ${rule.cidr}`}
                disabled={deleteMutation.isPending}
                onClick={() => deleteMutation.mutate(rule.id)}
              >
                <Trash2 className="h-3.5 w-3.5 text-slate-400 hover:text-rose-400" />
              </Button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
