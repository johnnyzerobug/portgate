import { useSyncExternalStore } from 'react';

export type ToastVariant = 'default' | 'success' | 'warning' | 'destructive';

export interface ToastItem {
  id: string;
  title: string;
  description?: string;
  variant: ToastVariant;
  actionLabel?: string;
  actionHref?: string;
  createdAt: number;
}

type Listener = () => void;

const listeners = new Set<Listener>();
let toasts: ToastItem[] = [];
let nextId = 1;

function emit(): void {
  for (const listener of listeners) {
    listener();
  }
}

export function pushToast(input: {
  title: string;
  description?: string;
  variant?: ToastVariant;
  actionLabel?: string;
  actionHref?: string;
  durationMs?: number;
}): string {
  const id = `toast-${nextId++}`;
  const item: ToastItem = {
    id,
    title: input.title,
    description: input.description,
    variant: input.variant ?? 'default',
    actionLabel: input.actionLabel,
    actionHref: input.actionHref,
    createdAt: Date.now(),
  };

  toasts = [item, ...toasts].slice(0, 5);
  emit();

  const durationMs = input.durationMs ?? 5000;
  if (durationMs > 0) {
    setTimeout(() => {
      dismissToast(id);
    }, durationMs);
  }
  return id;
}

export function dismissToast(id: string): void {
  const next = toasts.filter((t) => t.id !== id);
  if (next.length !== toasts.length) {
    toasts = next;
    emit();
  }
}

export function clearToasts(): void {
  if (toasts.length > 0) {
    toasts = [];
    emit();
  }
}

export function getToastsSnapshot(): ToastItem[] {
  return toasts;
}

export function useToasts(): ToastItem[] {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    getToastsSnapshot,
    getToastsSnapshot,
  );
}
