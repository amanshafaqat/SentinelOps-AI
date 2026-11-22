import React, { useState, useEffect } from 'react';
import {
  ShieldAlert,
  Lock,
  Mail,
  User,
  Building2,
  KeyRound,
  AlertTriangle,
  ArrowRight,
  Loader2,
  ShieldCheck,
  UserPlus,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';

type AuthMode = 'login' | 'register' | 'bootstrap';

export const AuthGate: React.FC = () => {
  const { policyStatus, login, register, bootstrapAdmin } = useAuth();
  const [mode, setMode] = useState<AuthMode>('login');
  const [email, setEmail] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [organizationName, setOrganizationName] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (policyStatus?.admin_setup_required) {
      setMode((prev) => (prev === 'login' ? 'bootstrap' : prev));
    } else if (mode === 'bootstrap') {
      setMode('login');
    }
  }, [policyStatus?.admin_setup_required]);

  const validateClientPassword = (pwd: string): string | null => {
    const minLen = policyStatus?.password_min_length ?? 10;
    if (pwd.length < minLen) {
      return `Password must be at least ${minLen} characters.`;
    }
    if (!/[A-Z]/.test(pwd) || !/[a-z]/.test(pwd) || !/[0-9]/.test(pwd)) {
      return 'Password must include uppercase, lowercase, and numeric characters.';
    }
    return null;
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (mode !== 'login') {
      const pwdErr = validateClientPassword(password);
      if (pwdErr) {
        setError(pwdErr);
        return;
      }
    }

    setSubmitting(true);
    try {
      if (mode === 'login') {
        await login(email.trim(), password);
      } else if (mode === 'register') {
        await register({
          email: email.trim(),
          username: username.trim(),
          password,
          organization_name: organizationName.trim(),
        });
      } else {
        await bootstrapAdmin({
          email: email.trim(),
          username: username.trim(),
          password,
          organization_name: organizationName.trim() || 'SentinelOps Core',
        });
      }
    } catch (err: any) {
      setError(err.message || 'Unable to complete authentication request.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex flex-col justify-center items-center px-4 py-10">
      <div className="w-full max-w-md space-y-6">
        {/* Brand Header */}
        <div className="flex flex-col items-center text-center space-y-2">
          <div className="p-3 bg-rose-500/10 border border-rose-500/30 rounded-xl text-rose-400">
            <ShieldAlert className="w-7 h-7" />
          </div>
          <div className="font-bold tracking-wider text-slate-100 text-2xl uppercase font-mono">
            SentinelOps<span className="text-cyan-400">.AI</span>
          </div>
          <p className="text-xs text-slate-400 font-mono max-w-sm">
            Authenticated Multi-Tenant SOC Operations &amp; Incident Response Platform
          </p>
        </div>

        {/* Auth Card */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5 shadow-2xl">
          {/* Mode Tabs */}
          <div className="flex border-b border-slate-800 text-xs font-mono">
            <button
              type="button"
              onClick={() => {
                setMode('login');
                setError(null);
              }}
              className={`flex-1 pb-2.5 border-b-2 transition cursor-pointer flex items-center justify-center gap-1.5 ${
                mode === 'login'
                  ? 'border-cyan-400 text-cyan-400 font-semibold'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <Lock className="w-3.5 h-3.5" />
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('register');
                setError(null);
              }}
              className={`flex-1 pb-2.5 border-b-2 transition cursor-pointer flex items-center justify-center gap-1.5 ${
                mode === 'register'
                  ? 'border-cyan-400 text-cyan-400 font-semibold'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <UserPlus className="w-3.5 h-3.5" />
              Create Org Account
            </button>
            {policyStatus?.admin_setup_required && (
              <button
                type="button"
                onClick={() => {
                  setMode('bootstrap');
                  setError(null);
                }}
                className={`flex-1 pb-2.5 border-b-2 transition cursor-pointer flex items-center justify-center gap-1.5 ${
                  mode === 'bootstrap'
                    ? 'border-amber-400 text-amber-400 font-semibold'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                <KeyRound className="w-3.5 h-3.5" />
                Admin Setup
              </button>
            )}
          </div>

          {mode === 'bootstrap' && (
            <div className="p-3 rounded-lg bg-amber-950/30 border border-amber-800/60 text-xs text-amber-200 font-mono space-y-1">
              <div className="font-semibold text-amber-400 flex items-center gap-1.5">
                <ShieldCheck className="w-4 h-4" />
                Initial Administrator Initialization
              </div>
              <p className="text-[11px] text-amber-200/80">
                No administrator exists yet. Create the first system administrator account to govern users, security limits, and global audit logs.
              </p>
            </div>
          )}

          {mode === 'register' && (
            <div className="p-3 rounded-lg bg-slate-950/80 border border-slate-800 text-[11px] text-slate-300 font-mono">
              Self-registration provisions a new isolated organization workspace and assigns the standard{' '}
              <strong className="text-cyan-400">soc_analyst</strong> role.
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="p-3 rounded-lg bg-rose-950/60 border border-rose-800 text-rose-200 text-xs font-mono flex items-start gap-2"
            >
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-mono text-slate-300 mb-1.5" htmlFor="auth-email">
                Work Email
              </label>
              <div className="relative">
                <Mail className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  id="auth-email"
                  type="email"
                  required
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@organization.io"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>

            {mode !== 'login' && (
              <>
                <div>
                  <label className="block text-xs font-mono text-slate-300 mb-1.5" htmlFor="auth-username">
                    Analyst Handle / Username
                  </label>
                  <div className="relative">
                    <User className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      id="auth-username"
                      type="text"
                      required
                      minLength={2}
                      maxLength={64}
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                      placeholder="j.smith"
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-mono text-slate-300 mb-1.5" htmlFor="auth-org">
                    Organization Workspace
                  </label>
                  <div className="relative">
                    <Building2 className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                    <input
                      id="auth-org"
                      type="text"
                      required={mode === 'register'}
                      minLength={2}
                      maxLength={128}
                      value={organizationName}
                      onChange={(e) => setOrganizationName(e.target.value)}
                      placeholder={mode === 'bootstrap' ? 'SentinelOps Core' : 'Acme Security Operations'}
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                </div>
              </>
            )}

            <div>
              <label className="block text-xs font-mono text-slate-300 mb-1.5" htmlFor="auth-password">
                Password
              </label>
              <div className="relative">
                <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  id="auth-password"
                  type="password"
                  required
                  autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>
              {mode !== 'login' && (
                <p className="text-[11px] font-mono text-slate-500 mt-1">
                  Minimum {policyStatus?.password_min_length ?? 10} chars with uppercase, lowercase, and digit.
                </p>
              )}
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full py-2.5 px-4 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-mono font-semibold transition flex items-center justify-center gap-2 cursor-pointer"
            >
              {submitting ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  <span>Authenticating...</span>
                </>
              ) : (
                <>
                  <span>
                    {mode === 'login'
                      ? 'Sign In to Workspace'
                      : mode === 'register'
                      ? 'Create Workspace & Sign In'
                      : 'Initialize Admin & Workspace'}
                  </span>
                  <ArrowRight className="w-4 h-4" />
                </>
              )}
            </button>
          </form>

          <div className="pt-3 border-t border-slate-800 flex items-center justify-between text-[11px] font-mono text-slate-500">
            <span>
              Rate limit: {policyStatus?.login_rate_limit_attempts ?? 5} attempts /{' '}
              {policyStatus?.login_rate_limit_window_seconds ?? 300}s
            </span>
            <span>HttpOnly Refresh Session</span>
          </div>
        </div>
      </div>
    </div>
  );
};
