import type { ApiErrorBody, ApiResponse, FieldErrorDetail } from '@/types/api';
import { ERROR_CODE_DEFAULT_MESSAGES, type ErrorCode } from '@/types/protocol';

const API_BASE = '/api/v1';

let csrfToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setCsrfToken(token: string | null): void {
  csrfToken = token && token.trim().length > 0 ? token.trim() : null;
}

export function getCsrfToken(): string | null {
  return csrfToken;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

export class ApiError extends Error {
  public readonly status: number;
  public readonly code: ErrorCode | string;
  public readonly traceId: string;
  public readonly details?: FieldErrorDetail[];

  constructor(params: {
    status: number;
    code: ErrorCode | string;
    message: string;
    traceId: string;
    details?: FieldErrorDetail[];
  }) {
    super(params.message);
    this.name = 'ApiError';
    this.status = params.status;
    this.code = params.code;
    this.traceId = params.traceId;
    this.details = params.details;
  }

  public get isUnauthorized(): boolean {
    return this.status === 401 || this.code === 'AUTH_UNAUTHORIZED';
  }

  public get isAccountLocked(): boolean {
    return this.code === 'AUTH_ACCOUNT_LOCKED';
  }
}

export function getErrorMessage(err: unknown, fallback = '操作失败，请稍后重试'): string {
  if (err instanceof ApiError) {
    if (err.message) return err.message;
    const mapped = ERROR_CODE_DEFAULT_MESSAGES[err.code as ErrorCode];
    return mapped ?? fallback;
  }
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return fallback;
}

export function buildQueryString(params?: object): string {
  if (!params) return '';
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params as Record<string, unknown>)) {
    if (value === undefined || value === null || value === '') continue;
    search.set(key, String(value));
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : '';
}

export interface RequestOptions {
  method?: 'GET' | 'HEAD' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
  body?: unknown;
  query?: object;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  /** Skip triggering global unauthorized redirect handler (e.g. auth/status or login). */
  skipAuthRedirect?: boolean;
}

function isMutatingMethod(method: string): boolean {
  const upper = method.toUpperCase();
  return upper !== 'GET' && upper !== 'HEAD';
}

function buildSecurityHeaders(method: string, extra?: Record<string, string>): Headers {
  const headers = new Headers(extra);
  if (isMutatingMethod(method)) {
    headers.set('X-Requested-With', 'XMLHttpRequest');
    if (csrfToken) {
      headers.set('X-CSRF-Token', csrfToken);
    }
  }
  return headers;
}

async function parseErrorResponse(response: Response): Promise<ApiError> {
  let body: Partial<ApiErrorBody> | null = null;
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    try {
      body = (await response.json()) as Partial<ApiErrorBody>;
    } catch {
      body = null;
    }
  } else {
    try {
      const text = await response.text();
      if (text.trim().startsWith('{')) {
        body = JSON.parse(text) as Partial<ApiErrorBody>;
      }
    } catch {
      body = null;
    }
  }

  const code = body?.code || (response.status === 401 ? 'AUTH_UNAUTHORIZED' : 'INTERNAL_ERROR');
  const defaultMsg =
    ERROR_CODE_DEFAULT_MESSAGES[code as ErrorCode] || `请求失败（HTTP ${response.status}）`;
  const message = body?.message || defaultMsg;
  const traceId = body?.trace_id || response.headers.get('x-trace-id') || '';

  return new ApiError({
    status: response.status,
    code,
    message,
    traceId,
    details: body?.details,
  });
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = options.method ?? 'GET';
  const url = `${API_BASE}${path}${buildQueryString(options.query)}`;
  const headers = buildSecurityHeaders(method, options.headers);

  let bodyInit: BodyInit | undefined;
  if (options.body instanceof FormData) {
    bodyInit = options.body;
  } else if (options.body !== undefined) {
    headers.set('Content-Type', 'application/json');
    bodyInit = JSON.stringify(options.body);
  }

  const response = await fetch(url, {
    method,
    headers,
    body: bodyInit,
    credentials: 'include',
    signal: options.signal,
  });

  if (!response.ok) {
    const apiErr = await parseErrorResponse(response);
    if (apiErr.isUnauthorized && !options.skipAuthRedirect && unauthorizedHandler) {
      unauthorizedHandler();
    }
    throw apiErr;
  }

  if (response.status === 204) {
    return null as T;
  }

  const text = await response.text();
  if (!text.trim()) {
    return null as T;
  }

  const envelope = JSON.parse(text) as ApiResponse<T>;
  return envelope.data;
}

export interface PackageDownloadResult {
  filename: string;
  sha256: string | null;
  blob: Blob;
}

export async function downloadBinaryFile(
  path: string,
  query?: object,
  fallbackFilename = 'portgate-client.zip',
): Promise<PackageDownloadResult> {
  const url = `${API_BASE}${path}${buildQueryString(query)}`;
  const response = await fetch(url, {
    method: 'GET',
    credentials: 'include',
  });

  if (!response.ok) {
    const apiErr = await parseErrorResponse(response);
    if (apiErr.isUnauthorized && unauthorizedHandler) {
      unauthorizedHandler();
    }
    throw apiErr;
  }

  const disposition = response.headers.get('content-disposition') || '';
  const match =
    disposition.match(/filename\*=UTF-8''([^;]+)/i) ||
    disposition.match(/filename="?([^";]+)"?/i);
  const filename = match?.[1] ? decodeURIComponent(match[1]) : fallbackFilename;
  const sha256 = response.headers.get('x-package-sha256');
  const blob = await response.blob();

  return { filename, sha256, blob };
}

export function triggerBrowserDownload(blob: Blob, filename: string): void {
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = objectUrl;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
}
