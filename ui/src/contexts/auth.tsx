import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';

import { AUTH_EXPIRED_EVENT, ApiError, apiRequest } from '@/api/client';
import type { LoginResult, User } from '@/types/sign';

interface AuthContextValue {
  user: User | null;
  loading: boolean;
  isAuthenticated: boolean;
  login: (username: string, password: string, challengeId?: string) => Promise<User>;
  loginWithEmailCode: (email: string, emailCode: string) => Promise<User>;
  registerAccount: (username: string, email: string, password: string, challengeId?: string, emailCode?: string) => Promise<User>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<User | null>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider ({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshUser = useCallback(async () => {
    try {
      const current = await apiRequest<User>({ url: '/me' });
      setUser(current);
      return current;
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        setUser(null);
      }
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refreshUser();
    const expire = () => {
      setUser(null);
      setLoading(false);
    };
    window.addEventListener(AUTH_EXPIRED_EVENT, expire);
    return () => window.removeEventListener(AUTH_EXPIRED_EVENT, expire);
  }, [refreshUser]);

  const login = useCallback(async (username: string, password: string, challengeId?: string) => {
    const result = await apiRequest<LoginResult>({
      method: 'POST',
      url: '/auth/login',
      data: { username, password, challenge_id: challengeId || '' },
    });
    setUser(result.user);
    return result.user;
  }, []);

  const loginWithEmailCode = useCallback(async (email: string, emailCode: string) => {
    const result = await apiRequest<LoginResult>({
      method: 'POST',
      url: '/auth/login/email',
      data: { email, code: emailCode },
    });
    setUser(result.user);
    return result.user;
  }, []);

  const registerAccount = useCallback(async (username: string, email: string, password: string, challengeId?: string, emailCode?: string) => {
    const result = await apiRequest<LoginResult>({
      method: 'POST',
      url: '/auth/register',
      data: { username, email, password, challenge_id: challengeId || '', email_code: emailCode || '' },
    });
    setUser(result.user);
    return result.user;
  }, []);

  const logout = useCallback(async () => {
    try {
      await apiRequest<null>({ method: 'POST', url: '/auth/logout' });
    } finally {
      setUser(null);
    }
  }, []);

  const value = useMemo<AuthContextValue>(() => ({
    user,
    loading,
    isAuthenticated: Boolean(user),
    login,
    loginWithEmailCode,
    registerAccount,
    logout,
    refreshUser,
  }), [user, loading, login, loginWithEmailCode, registerAccount, logout, refreshUser]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useSignAuth () {
  const context = useContext(AuthContext);
  if (!context) throw new Error('useSignAuth must be used inside AuthProvider');
  return context;
}
