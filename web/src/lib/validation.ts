import type { AllowedProtocols, ApprovalMode } from '@/types/protocol';

export const VALIDATION_LIMITS = {
  ADMIN_USERNAME_MIN: 3,
  ADMIN_USERNAME_MAX: 32,
  ADMIN_PASSWORD_MIN: 10,
  IDENTITY_NAME_MIN: 1,
  IDENTITY_NAME_MAX: 64,
  GROUP_TAG_MAX: 32,
  REMARK_MAX: 255,
  DECISION_NOTE_MAX: 255,
  PORT_MIN: 1,
  PORT_MAX: 65535,
  COOLDOWN_MIN_SEC: 60,
  COOLDOWN_MAX_SEC: 86400,
  GEOIP_MAX_BYTES: 128 * 1024 * 1024,
} as const;

export function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

export function validateAdminUsername(username: string): string | null {
  if (username.length < VALIDATION_LIMITS.ADMIN_USERNAME_MIN || username.length > VALIDATION_LIMITS.ADMIN_USERNAME_MAX) {
    return `管理员用户名长度需为 ${VALIDATION_LIMITS.ADMIN_USERNAME_MIN}-${VALIDATION_LIMITS.ADMIN_USERNAME_MAX} 个字符`;
  }
  if (!/^[A-Za-z0-9_.-]+$/.test(username)) {
    return '管理员用户名仅允许字母、数字、下划线、连字符和点号';
  }
  return null;
}

export function validateAdminPassword(password: string): string | null {
  if (password.length < VALIDATION_LIMITS.ADMIN_PASSWORD_MIN) {
    return `密码长度至少为 ${VALIDATION_LIMITS.ADMIN_PASSWORD_MIN} 位`;
  }
  return null;
}

export function isValidIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith('0')) return false;
    const num = Number(part);
    return num >= 0 && num <= 255;
  });
}

export function isValidIpv6(ip: string): boolean {
  if (!ip || ip.includes('%') || ip.includes(' ')) return false;
  const doubleColonCount = (ip.match(/::/g) || []).length;
  if (doubleColonCount > 1) return false;

  const [leftRaw, rightRaw] = ip.split('::');
  const parsePart = (raw: string | undefined): string[] => {
    if (!raw) return [];
    return raw.split(':');
  };

  const left = parsePart(leftRaw);
  const right = rightRaw !== undefined ? parsePart(rightRaw) : [];

  // Handle embedded IPv4 suffix (e.g. ::ffff:192.0.2.1)
  const checkSegments = (segments: string[], allowIpv4Last: boolean): number | null => {
    let count = 0;
    for (let i = 0; i < segments.length; i += 1) {
      const seg = segments[i];
      if (!seg) return null;
      if (allowIpv4Last && i === segments.length - 1 && seg.includes('.')) {
        if (!isValidIpv4(seg)) return null;
        count += 2;
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(seg)) return null;
        count += 1;
      }
    }
    return count;
  };

  if (doubleColonCount === 0) {
    const total = checkSegments(left, true);
    return total === 8;
  }

  const leftCount = checkSegments(left, right.length === 0);
  const rightCount = checkSegments(right, true);
  if (leftCount === null || rightCount === null) return false;
  return leftCount + rightCount < 8;
}

/**
 * Validates IPv4/IPv6 CIDR matching backend `ipnet::IpNet` strict rules.
 * Must include prefix length `/0..=32` (IPv4) or `/0..=128` (IPv6), no whitespace.
 */
export function validateCidr(raw: string): string | null {
  if (!raw || raw !== raw.trim()) {
    return 'CIDR 不能为空且不可包含首尾空白字符';
  }
  const slashIdx = raw.indexOf('/');
  if (slashIdx === -1 || raw.indexOf('/', slashIdx + 1) !== -1) {
    return '请输入带掩码前缀的 CIDR 格式（如 203.0.113.10/32 或 10.0.0.0/24）';
  }
  const addr = raw.slice(0, slashIdx);
  const prefixStr = raw.slice(slashIdx + 1);
  if (!/^\d{1,3}$/.test(prefixStr)) {
    return 'CIDR 掩码前缀必须为合法非负整数';
  }
  const prefix = Number(prefixStr);

  if (addr.includes(':')) {
    if (!isValidIpv6(addr)) {
      return 'IPv6 地址格式无效';
    }
    if (prefix < 0 || prefix > 128) {
      return 'IPv6 掩码长度必须在 0-128 之间';
    }
    return null;
  }

  if (!isValidIpv4(addr)) {
    return 'IPv4 地址格式无效';
  }
  if (prefix < 0 || prefix > 32) {
    return 'IPv4 掩码长度必须在 0-32 之间';
  }
  return null;
}

export interface IdentityFormValues {
  name: string;
  group_tag: string;
  remark: string;
  approval_mode: ApprovalMode;
  max_concurrent_sessions: number;
  max_mappings_per_session: number;
  allowed_protocols: AllowedProtocols;
  max_single_duration_sec: number;
  max_total_duration_sec: number;
  bandwidth_limit_kbps: number;
  total_expires_at_ms: number | null;
}

export type IdentityFormErrors = Partial<Record<keyof IdentityFormValues, string>>;

export function validateIdentityForm(values: IdentityFormValues): IdentityFormErrors {
  const errors: IdentityFormErrors = {};
  const trimmedName = values.name.trim();

  if (
    trimmedName.length < VALIDATION_LIMITS.IDENTITY_NAME_MIN ||
    trimmedName.length > VALIDATION_LIMITS.IDENTITY_NAME_MAX
  ) {
    errors.name = `标识名称长度需为 ${VALIDATION_LIMITS.IDENTITY_NAME_MIN}-${VALIDATION_LIMITS.IDENTITY_NAME_MAX} 个字符`;
  } else if (hasControlChars(values.name)) {
    errors.name = '标识名称不可包含控制字符';
  }

  if (values.group_tag.length > VALIDATION_LIMITS.GROUP_TAG_MAX) {
    errors.group_tag = `分组标签最多 ${VALIDATION_LIMITS.GROUP_TAG_MAX} 个字符`;
  } else if (hasControlChars(values.group_tag)) {
    errors.group_tag = '分组标签不可包含控制字符';
  }

  if (values.remark.length > VALIDATION_LIMITS.REMARK_MAX) {
    errors.remark = `备注最多 ${VALIDATION_LIMITS.REMARK_MAX} 个字符`;
  } else if (hasControlChars(values.remark)) {
    errors.remark = '备注不可包含控制字符';
  }

  if (!Number.isInteger(values.max_concurrent_sessions) || values.max_concurrent_sessions < 1) {
    errors.max_concurrent_sessions = '最大并发会话数必须为 >= 1 的整数';
  }

  if (!Number.isInteger(values.max_mappings_per_session) || values.max_mappings_per_session < 1) {
    errors.max_mappings_per_session = '单会话最大映射数必须为 >= 1 的整数';
  }

  if (!Number.isInteger(values.max_single_duration_sec) || values.max_single_duration_sec < 60) {
    errors.max_single_duration_sec = '单次最大时长必须至少为 60 秒';
  }

  if (!Number.isInteger(values.max_total_duration_sec) || values.max_total_duration_sec < 60) {
    errors.max_total_duration_sec = '累计最长有效时长必须至少为 60 秒';
  } else if (
    Number.isInteger(values.max_single_duration_sec) &&
    values.max_total_duration_sec < values.max_single_duration_sec
  ) {
    errors.max_total_duration_sec = '累计最长有效时长不可小于单次最大时长';
  }

  if (!Number.isInteger(values.bandwidth_limit_kbps) || values.bandwidth_limit_kbps < 0) {
    errors.bandwidth_limit_kbps = '限速值必须为 >= 0 的整数（0 表示不限速）';
  }

  if (values.total_expires_at_ms !== null && !Number.isFinite(values.total_expires_at_ms)) {
    errors.total_expires_at_ms = '标识总有效期时间格式无效';
  }

  return errors;
}

export function validatePortPoolConfig(input: {
  ranges: Array<{ start: number; end: number }>;
  reserved_ports: number[];
  cooldown_sec: number;
}): string | null {
  if (!input.ranges.length) {
    return '至少需要配置一个公网端口区间';
  }
  for (const r of input.ranges) {
    if (
      !Number.isInteger(r.start) ||
      !Number.isInteger(r.end) ||
      r.start < VALIDATION_LIMITS.PORT_MIN ||
      r.end > VALIDATION_LIMITS.PORT_MAX ||
      r.start > r.end
    ) {
      return `端口区间 ${r.start}-${r.end} 无效，需满足 1 <= 起始 <= 结束 <= 65535`;
    }
  }
  for (const p of input.reserved_ports) {
    if (!Number.isInteger(p) || p < VALIDATION_LIMITS.PORT_MIN || p > VALIDATION_LIMITS.PORT_MAX) {
      return `保留端口 ${p} 超出 1-65535 有效范围`;
    }
  }
  if (
    !Number.isInteger(input.cooldown_sec) ||
    input.cooldown_sec < VALIDATION_LIMITS.COOLDOWN_MIN_SEC ||
    input.cooldown_sec > VALIDATION_LIMITS.COOLDOWN_MAX_SEC
  ) {
    return `端口冷却时长需在 ${VALIDATION_LIMITS.COOLDOWN_MIN_SEC}-${VALIDATION_LIMITS.COOLDOWN_MAX_SEC} 秒之间`;
  }
  return null;
}
