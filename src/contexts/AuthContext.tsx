import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import type {
  AuthMode,
  AuthSessionData,
  AuthUser,
  ForgotPasswordResult,
  Organization,
  RegisterPayload,
  RegisterResult,
  ResetPasswordPayload,
  ResetPasswordResult,
  VerifyEmailResult,
} from '../types';
import { API_CONFIG, authApi, setRuntimeApiConfig } from '../services/apiClient';

interface AuthContextValue {
  backendConfigured: boolean;
  authMode: AuthMode;
  authUser: AuthUser | null;
  authOrganizations: Organization[];
  isAuthenticated: boolean;
  isRestoringSession: boolean;
  register: (payload: RegisterPayload) => Promise<RegisterResult>;
  login: (email: string, password: string) => Promise<AuthSessionData>;
  refreshSession: () => Promise<AuthSessionData | null>;
  logout: () => Promise<void>;
  verifyEmail: (token: string) => Promise<VerifyEmailResult>;
  forgotPassword: (email: string) => Promise<ForgotPasswordResult>;
  resetPassword: (payload: ResetPasswordPayload) => Promise<ResetPasswordResult>;
  enterDemoMode: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const backendConfigured = Boolean(API_CONFIG.baseUrl);

  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [authOrganizations, setAuthOrganizations] = useState<Organization[]>([]);
  const [authMode, setAuthMode] = useState<AuthMode>('anonymous');
  const [isRestoringSession, setIsRestoringSession] = useState<boolean>(backendConfigured);

  const applyLiveSession = useCallback((session: AuthSessionData) => {
    // Store short-lived JWT access token strictly in JS memory (never localStorage/sessionStorage).
    setRuntimeApiConfig({ authToken: session.accessToken });
    setAuthUser(session.user);
    setAuthOrganizations(session.organizations || []);
    setAuthMode('live');
  }, []);

  const clearLiveSession = useCallback(() => {
    setRuntimeApiConfig({ authToken: '' });
    setAuthUser(null);
    setAuthOrganizations([]);
    setAuthMode('anonymous');
  }, []);

  const refreshSession = useCallback(async (): Promise<AuthSessionData | null> => {
    if (!API_CONFIG.baseUrl) {
      return null;
    }
    try {
      const res = await authApi.refresh();
      applyLiveSession(res.data);
      return res.data;
    } catch {
      clearLiveSession();
      return null;
    }
  }, [applyLiveSession, clearLiveSession]);

  // Attempt automatic HttpOnly refresh-cookie session restoration on mount when backend is configured.
  useEffect(() => {
    let active = true;
    if (!API_CONFIG.baseUrl) {
      setIsRestoringSession(false);
      return () => {
        active = false;
      };
    }

    (async () => {
      try {
        const res = await authApi.refresh();
        if (active) {
          applyLiveSession(res.data);
        }
      } catch {
        if (active) {
          clearLiveSession();
        }
      } finally {
        if (active) {
          setIsRestoringSession(false);
        }
      }
    })();

    return () => {
      active = false;
    };
  }, [applyLiveSession, clearLiveSession]);

  const register = useCallback(async (payload: RegisterPayload): Promise<RegisterResult> => {
    const res = await authApi.register(payload);
    return res.data;
  }, []);

  const login = useCallback(
    async (email: string, password: string): Promise<AuthSessionData> => {
      const res = await authApi.login(email, password);
      applyLiveSession(res.data);
      return res.data;
    },
    [applyLiveSession],
  );

  const logout = useCallback(async (): Promise<void> => {
    if (API_CONFIG.baseUrl && authMode === 'live') {
      try {
        await authApi.logout();
      } catch {
        // Proceed clearing client memory state even if network failed.
      }
    }
    clearLiveSession();
  }, [authMode, clearLiveSession]);

  const verifyEmail = useCallback(async (token: string): Promise<VerifyEmailResult> => {
    const res = await authApi.verifyEmail(token);
    return res.data;
  }, []);

  const forgotPassword = useCallback(async (email: string): Promise<ForgotPasswordResult> => {
    const res = await authApi.forgotPassword(email);
    return res.data;
  }, []);

  const resetPassword = useCallback(
    async (payload: ResetPasswordPayload): Promise<ResetPasswordResult> => {
      const res = await authApi.resetPassword(payload);
      clearLiveSession();
      return res.data;
    },
    [clearLiveSession],
  );

  const enterDemoMode = useCallback(() => {
    setRuntimeApiConfig({ authToken: '' });
    setAuthUser(null);
    setAuthOrganizations([]);
    setAuthMode('demo');
  }, []);

  return (
    <AuthContext.Provider
      value={{
        backendConfigured,
        authMode,
        authUser,
        authOrganizations,
        isAuthenticated: authMode === 'live' && authUser !== null,
        isRestoringSession,
        register,
        login,
        refreshSession,
        logout,
        verifyEmail,
        forgotPassword,
        resetPassword,
        enterDemoMode,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
