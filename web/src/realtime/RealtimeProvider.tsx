import { useEffect, type ReactNode } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { sseManager } from './sseManager';
import { realtimeStore } from './realtimeStore';

export interface RealtimeProviderProps {
  enabled: boolean;
  children: ReactNode;
}

export function RealtimeProvider({ enabled, children }: RealtimeProviderProps) {
  const queryClient = useQueryClient();

  useEffect(() => {
    if (enabled) {
      sseManager.start(queryClient);
    } else {
      sseManager.stop();
      realtimeStore.reset();
    }
    return () => {
      sseManager.stop();
    };
  }, [enabled, queryClient]);

  return <>{children}</>;
}
