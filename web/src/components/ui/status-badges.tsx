import { Badge, type BadgeProps } from './badge';
import {
  APPROVAL_MODE_LABELS,
  APPROVAL_STATUS_LABELS,
  APPROVAL_TYPE_LABELS,
  IDENTITY_STATUS_LABELS,
  LEASE_STATUS_LABELS,
  MAPPING_STATUS_LABELS,
  SESSION_STATUS_LABELS,
  TARGET_HEALTH_LABELS,
  type ApprovalMode,
  type ApprovalStatus,
  type ApprovalType,
  type IdentityStatus,
  type LeaseStatus,
  type MappingProtocol,
  type MappingStatus,
  type SessionStatus,
  type TargetHealth,
} from '@/types/protocol';

const SESSION_BADGE_MAP: Record<SessionStatus, BadgeProps['variant']> = {
  active: 'success',
  pending_approval: 'warning',
  pending_renewal: 'warning',
  reconnecting: 'default',
  expired: 'secondary',
  rejected: 'destructive',
  force_closed: 'destructive',
  closed: 'secondary',
};

export function SessionStatusBadge({ status }: { status: SessionStatus }) {
  return (
    <Badge variant={SESSION_BADGE_MAP[status] ?? 'secondary'}>
      <span
        className={
          status === 'active'
            ? 'h-1.5 w-1.5 rounded-full bg-emerald-400'
            : status === 'pending_approval' || status === 'pending_renewal'
              ? 'h-1.5 w-1.5 rounded-full bg-amber-400'
              : status === 'reconnecting'
                ? 'h-1.5 w-1.5 rounded-full bg-sky-400'
                : 'h-1.5 w-1.5 rounded-full bg-slate-500'
        }
      />
      {SESSION_STATUS_LABELS[status] ?? status}
    </Badge>
  );
}

const MAPPING_BADGE_MAP: Record<MappingStatus, BadgeProps['variant']> = {
  listening: 'success',
  pending_approval: 'warning',
  paused_by_admin: 'secondary',
  rejected: 'destructive',
  released: 'outline',
};

export function MappingStatusBadge({ status }: { status: MappingStatus }) {
  return <Badge variant={MAPPING_BADGE_MAP[status] ?? 'secondary'}>{MAPPING_STATUS_LABELS[status] ?? status}</Badge>;
}

const HEALTH_BADGE_MAP: Record<TargetHealth, BadgeProps['variant']> = {
  ok: 'success',
  unreachable: 'destructive',
  unknown: 'secondary',
};

export function TargetHealthBadge({ health, message }: { health: TargetHealth; message?: string }) {
  return (
    <Badge variant={HEALTH_BADGE_MAP[health] ?? 'secondary'} title={message || undefined}>
      {TARGET_HEALTH_LABELS[health] ?? health}
    </Badge>
  );
}

export function ApprovalModeBadge({ mode }: { mode: ApprovalMode }) {
  return (
    <Badge variant={mode === 'auto' ? 'default' : 'warning'}>
      {APPROVAL_MODE_LABELS[mode] ?? mode}
    </Badge>
  );
}

export function IdentityStatusBadge({ status }: { status: IdentityStatus }) {
  return (
    <Badge variant={status === 'enabled' ? 'success' : 'destructive'}>
      {IDENTITY_STATUS_LABELS[status] ?? status}
    </Badge>
  );
}

export function ApprovalTypeBadge({ type }: { type: ApprovalType }) {
  const variant: BadgeProps['variant'] =
    type === 'new_session' ? 'default' : type === 'mapping_delta' ? 'purple' : 'warning';
  return <Badge variant={variant}>{APPROVAL_TYPE_LABELS[type] ?? type}</Badge>;
}

export function ApprovalStatusBadge({ status }: { status: ApprovalStatus }) {
  const variant: BadgeProps['variant'] =
    status === 'pending'
      ? 'warning'
      : status === 'approved'
        ? 'success'
        : status === 'rejected'
          ? 'destructive'
          : 'secondary';
  return <Badge variant={variant}>{APPROVAL_STATUS_LABELS[status] ?? status}</Badge>;
}

export function ProtocolBadge({ protocol }: { protocol: MappingProtocol }) {
  return (
    <Badge variant={protocol === 'tcp' ? 'default' : 'purple'} className="font-mono uppercase">
      {protocol}
    </Badge>
  );
}

export function LeaseStatusBadge({ status }: { status: LeaseStatus }) {
  return (
    <Badge variant={status === 'allocated' ? 'success' : 'warning'}>
      {LEASE_STATUS_LABELS[status] ?? status}
    </Badge>
  );
}
