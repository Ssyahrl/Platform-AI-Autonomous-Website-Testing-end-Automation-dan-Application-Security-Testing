import { useQueryClient } from '@tanstack/react-query';
import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import {
  ApiClientError,
  refreshSessionSingleFlight,
  registerApiAuthHooks,
  sentriqApiClient,
} from '../services/apiClient';
import type { LoginRequest, UserProfile } from '../types/api';

export type AuthStatus = 'loading' | 'authenticated' | 'unauthenticated';

export interface AuthContextValue {
  status: AuthStatus;
  user: UserProfile | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  sessionExpired: boolean;
  forbiddenMessage: string | null;
  login: (payload: LoginRequest) => Promise<UserProfile>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<UserProfile | null>;
  clearSessionExpired: () => void;
  clearForbiddenMessage: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<AuthStatus>('loading');
  const [user, setUser] = useState<UserProfile | null>(null);
  const [sessionExpired, setSessionExpired] = useState(false);
  const [forbiddenMessage, setForbiddenMessage] = useState<string | null>(null);
  const hadSessionRef = useRef(false);

  const clearAuthState = useCallback(
    (expired: boolean) => {
      hadSessionRef.current = false;
      setUser(null);
      setStatus('unauthenticated');
      setSessionExpired(expired);
      queryClient.clear();
    },
    [queryClient],
  );

  useEffect(() => {
    return registerApiAuthHooks({
      onSessionRefreshed: (refreshedUser) => {
        hadSessionRef.current = true;
        setUser(refreshedUser);
        setStatus('authenticated');
        setSessionExpired(false);
      },
      onSessionExpired: () => {
        clearAuthState(hadSessionRef.current);
      },
      onForbidden: (err) => {
        setForbiddenMessage(err.message || 'You do not have permission to access this resource.');
      },
    });
  }, [clearAuthState]);

  useEffect(() => {
    let cancelled = false;

    async function bootstrapSession() {
      try {
        const me = await sentriqApiClient.getMe({ skipAuthRefresh: true });
        if (cancelled) return;
        hadSessionRef.current = true;
        setUser(me);
        setStatus('authenticated');
        setSessionExpired(false);
        return;
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiClientError && err.status === 401) {
          try {
            const refreshed = await refreshSessionSingleFlight();
            if (cancelled) return;
            hadSessionRef.current = true;
            setUser(refreshed.user);
            setStatus('authenticated');
            setSessionExpired(false);
            return;
          } catch {
            if (cancelled) return;
          }
        }
      }

      if (!cancelled) {
        hadSessionRef.current = false;
        setUser(null);
        setStatus('unauthenticated');
        setSessionExpired(false);
      }
    }

    void bootstrapSession();
    return () => {
      cancelled = true;
    };
  }, []);

  const login = useCallback(async (payload: LoginRequest): Promise<UserProfile> => {
    const res = await sentriqApiClient.login(payload);
    hadSessionRef.current = true;
    setUser(res.user);
    setStatus('authenticated');
    setSessionExpired(false);
    setForbiddenMessage(null);
    return res.user;
  }, []);

  const logout = useCallback(async (): Promise<void> => {
    try {
      await sentriqApiClient.logout();
    } catch {
      // Clear client session state even if backend session already expired or was revoked.
    } finally {
      clearAuthState(false);
      setForbiddenMessage(null);
    }
  }, [clearAuthState]);

  const refreshSession = useCallback(async (): Promise<UserProfile | null> => {
    try {
      const res = await refreshSessionSingleFlight();
      hadSessionRef.current = true;
      setUser(res.user);
      setStatus('authenticated');
      setSessionExpired(false);
      return res.user;
    } catch {
      clearAuthState(hadSessionRef.current);
      return null;
    }
  }, [clearAuthState]);

  const clearSessionExpired = useCallback(() => setSessionExpired(false), []);
  const clearForbiddenMessage = useCallback(() => setForbiddenMessage(null), []);

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      user,
      isAuthenticated: status === 'authenticated' && user !== null,
      isLoading: status === 'loading',
      sessionExpired,
      forbiddenMessage,
      login,
      logout,
      refreshSession,
      clearSessionExpired,
      clearForbiddenMessage,
    }),
    [
      status,
      user,
      sessionExpired,
      forbiddenMessage,
      login,
      logout,
      refreshSession,
      clearSessionExpired,
      clearForbiddenMessage,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside <AuthProvider>');
  }
  return ctx;
}
