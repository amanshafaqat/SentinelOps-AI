import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import {
  apiFetch,
  extractApiErrorMessage,
  refreshAccessToken,
  registerAuthHandlers,
  setAccessToken,
} from '../lib/apiClient';

export interface AuthUserProfile {
  id: string;
  email: string;
  username: string;
  role: string;
  organization_id: string;
  organization_name: string;
  is_active: boolean;
  permissions: string[];
  created_at?: string | null;
}

export interface AuthPolicyStatus {
  admin_setup_required: boolean;
  password_min_length: number;
  login_rate_limit_attempts: number;
  login_rate_limit_window_seconds: number;
}

interface AuthSessionPayload {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in_seconds: number;
  user: AuthUserProfile;
}

interface AuthContextValue {
  user: AuthUserProfile | null;
  loadingSession: boolean;
  policyStatus: AuthPolicyStatus | null;
  login: (email: string, password: string) => Promise<void>;
  register: (payload: {
    email: string;
    username: string;
    password: string;
    organization_name: string;
  }) => Promise<void>;
  bootstrapAdmin: (payload: {
    email: string;
    username: string;
    password: string;
    organization_name: string;
  }) => Promise<void>;
  logout: () => Promise<void>;
  refreshPolicyStatus: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<AuthUserProfile | null>(null);
  const [loadingSession, setLoadingSession] = useState<boolean>(true);
  const [policyStatus, setPolicyStatus] = useState<AuthPolicyStatus | null>(null);

  const refreshPolicyStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/v1/auth/status', { credentials: 'include' });
      if (res.ok) {
        const data: AuthPolicyStatus = await res.json();
        setPolicyStatus(data);
      }
    } catch {
      // Non-fatal
    }
  }, []);

  useEffect(() => {
    registerAuthHandlers({
      onAuthExpired: () => {
        setAccessToken(null);
        setUser(null);
      },
      onSessionUpdated: (session: AuthSessionPayload) => {
        if (session?.user) {
          setUser(session.user);
        }
      },
    });

    let mounted = true;
    (async () => {
      await refreshPolicyStatus();
      const token = await refreshAccessToken();
      if (mounted && token) {
        const meRes = await apiFetch('/api/v1/auth/me');
        if (meRes.ok) {
          const profile: AuthUserProfile = await meRes.json();
          if (mounted) setUser(profile);
        }
      }
      if (mounted) setLoadingSession(false);
    })();

    return () => {
      mounted = false;
    };
  }, [refreshPolicyStatus]);

  const applySession = (session: AuthSessionPayload) => {
    setAccessToken(session.access_token);
    setUser(session.user);
  };

  const login = async (email: string, password: string) => {
    const res = await fetch('/api/v1/auth/login', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const retryAfter = res.headers.get('Retry-After');
      const baseMsg = extractApiErrorMessage(data, 'Authentication failed.');
      if (res.status === 429 && retryAfter) {
        throw new Error(`${baseMsg} (Retry-After: ${retryAfter}s)`);
      }
      throw new Error(baseMsg);
    }
    applySession(data as AuthSessionPayload);
  };

  const register = async (payload: {
    email: string;
    username: string;
    password: string;
    organization_name: string;
  }) => {
    const res = await fetch('/api/v1/auth/register', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(extractApiErrorMessage(data, 'Account registration failed.'));
    }
    applySession(data as AuthSessionPayload);
    await refreshPolicyStatus();
  };

  const bootstrapAdmin = async (payload: {
    email: string;
    username: string;
    password: string;
    organization_name: string;
  }) => {
    const res = await fetch('/api/v1/auth/bootstrap-admin', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(extractApiErrorMessage(data, 'Administrator setup failed.'));
    }
    applySession(data as AuthSessionPayload);
    await refreshPolicyStatus();
  };

  const logout = async () => {
    try {
      await fetch('/api/v1/auth/logout', {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
    } finally {
      setAccessToken(null);
      setUser(null);
    }
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        loadingSession,
        policyStatus,
        login,
        register,
        bootstrapAdmin,
        logout,
        refreshPolicyStatus,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return ctx;
}
