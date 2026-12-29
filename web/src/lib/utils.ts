import { clsx, type ClassValue } from 'clsx';
import { twMerge } from 'tailwind-merge';

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatBytes(bytes: number | null | undefined): string {
  if (bytes == null || !Number.isFinite(bytes) || bytes <= 0) {
    return '0 B';
  }
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let value = bytes;
  let idx = 0;
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024;
    idx += 1;
  }
  const digits = idx === 0 ? 0 : value >= 100 ? 1 : 2;
  return `${value.toFixed(digits)} ${units[idx]}`;
}

export function formatBps(bps: number | null | undefined): string {
  if (bps == null || !Number.isFinite(bps) || bps <= 0) {
    return '0 bps';
  }
  const units = ['bps', 'Kbps', 'Mbps', 'Gbps', 'Tbps'];
  let value = bps;
  let idx = 0;
  while (value >= 1000 && idx < units.length - 1) {
    value /= 1000;
    idx += 1;
  }
  const digits = idx === 0 ? 0 : value >= 100 ? 1 : 2;
  return `${value.toFixed(digits)} ${units[idx]}`;
}

export function formatDurationSec(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds <= 0) {
    return '0 秒';
  }
  const total = Math.floor(seconds);
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const secs = total % 60;

  const parts: string[] = [];
  if (days > 0) parts.push(`${days} 天`);
  if (hours > 0) parts.push(`${hours} 小时`);
  if (minutes > 0) parts.push(`${minutes} 分钟`);
  if (secs > 0 && days === 0 && hours === 0) parts.push(`${secs} 秒`);
  return parts.join(' ') || '0 秒';
}

export function formatCountdownSec(remainingSec: number): string {
  if (remainingSec <= 0) {
    return '00:00:00';
  }
  const total = Math.floor(remainingSec);
  const days = Math.floor(total / 86400);
  const hours = Math.floor((total % 86400) / 3600);
  const minutes = Math.floor((total % 3600) / 60);
  const secs = total % 60;

  const pad = (n: number) => String(n).padStart(2, '0');
  if (days > 0) {
    return `${days}d ${pad(hours)}:${pad(minutes)}:${pad(secs)}`;
  }
  return `${pad(hours)}:${pad(minutes)}:${pad(secs)}`;
}

export function formatTimestamp(tsMs: number | null | undefined): string {
  if (!tsMs || !Number.isFinite(tsMs)) {
    return '—';
  }
  const d = new Date(tsMs);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatPublicAddress(host: string, port: number | null | undefined): string {
  if (!port) return '未分配';
  const trimmed = host.trim() || '0.0.0.0';
  if (trimmed.includes(':') && !trimmed.startsWith('[')) {
    return `[${trimmed}]:${port}`;
  }
  return `${trimmed}:${port}`;
}

export function formatGeoLocation(geo: {
  geo_source: string;
  country?: string;
  country_code?: string;
  city?: string;
  geo_country?: string;
  geo_country_code?: string;
  geo_city?: string;
}): string {
  if (geo.geo_source === 'lan') {
    return 'LAN / 私有网段';
  }
  const country = geo.country || geo.geo_country || geo.country_code || geo.geo_country_code || '';
  const city = geo.city || geo.geo_city || '';
  if (country && city) return `${country} · ${city}`;
  if (country) return country;
  if (city) return city;
  return '未知位置';
}

export async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const textarea = document.createElement('textarea');
    textarea.value = text;
    textarea.style.position = 'fixed';
    textarea.style.opacity = '0';
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

export function toDatetimeLocalValue(tsMs: number | null | undefined): string {
  if (!tsMs) return '';
  const d = new Date(tsMs);
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function fromDatetimeLocalValue(val: string): number | null {
  if (!val.trim()) return null;
  const parsed = Date.parse(val);
  return Number.isFinite(parsed) ? parsed : null;
}
