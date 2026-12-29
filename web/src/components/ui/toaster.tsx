import { Link } from 'react-router-dom';
import { AlertTriangle, CheckCircle2, Info, X, XCircle } from 'lucide-react';
import { dismissToast, useToasts, type ToastVariant } from './toast-store';
import { cn } from '@/lib/utils';

const VARIANT_STYLES: Record<ToastVariant, string> = {
  default: 'border-slate-700/80 bg-slate-900/95 text-slate-100',
  success: 'border-emerald-500/40 bg-slate-900/95 text-emerald-50',
  warning: 'border-amber-500/50 bg-slate-900/95 text-amber-50',
  destructive: 'border-rose-500/50 bg-slate-900/95 text-rose-50',
};

function ToastIcon({ variant }: { variant: ToastVariant }) {
  switch (variant) {
    case 'success':
      return <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-400" />;
    case 'warning':
      return <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />;
    case 'destructive':
      return <XCircle className="h-4 w-4 shrink-0 text-rose-400" />;
    default:
      return <Info className="h-4 w-4 shrink-0 text-sky-400" />;
  }
}

export function Toaster() {
  const items = useToasts();

  if (items.length === 0) return null;

  return (
    <div
      aria-live="polite"
      className="pointer-events-none fixed bottom-4 right-4 z-[100] flex w-full max-w-sm flex-col gap-2"
    >
      {items.map((item) => (
        <div
          key={item.id}
          role="status"
          className={cn(
            'pointer-events-auto flex items-start gap-3 rounded-lg border px-4 py-3 shadow-2xl backdrop-blur-md transition-all',
            VARIANT_STYLES[item.variant],
          )}
        >
          <div className="mt-0.5">
            <ToastIcon variant={item.variant} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-sm font-medium leading-5">{item.title}</div>
            {item.description && (
              <p className="mt-1 text-xs leading-4 text-slate-300">{item.description}</p>
            )}
            {item.actionHref && item.actionLabel && (
              <Link
                to={item.actionHref}
                onClick={() => dismissToast(item.id)}
                className="mt-2 inline-block text-xs font-medium text-sky-400 underline-offset-4 hover:text-sky-300 hover:underline"
              >
                {item.actionLabel}
              </Link>
            )}
          </div>
          <button
            type="button"
            aria-label="关闭提示"
            onClick={() => dismissToast(item.id)}
            className="rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      ))}
    </div>
  );
}
