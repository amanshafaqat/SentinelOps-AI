import React, { useState, useEffect, useCallback } from 'react';
import {
  Users,
  Sliders,
  ScrollText,
  UserPlus,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Shield,
  Save,
  X,
} from 'lucide-react';
import { apiFetch, extractApiErrorMessage } from '../lib/apiClient';
import { useAuth } from '../context/AuthContext';

interface AdminUserRow {
  id: string;
  email: string;
  username: string;
  role: string;
  organization_id: string;
  organization_name: string | null;
  is_active: boolean;
  created_at: string | null;
}

interface SystemConfig {
  app_name: string;
  app_env: string;
  app_version: string;
  access_token_expire_minutes: number;
  refresh_token_expire_days: number;
  login_rate_limit_attempts: number;
  login_rate_limit_window_seconds: number;
  gemini_rate_limit_per_minute: number;
  total_organizations: number;
  total_users: number;
  active_refresh_tokens: number;
}

interface AuthAuditRow {
  id: string;
  organization_id: string | null;
  user_id: string | null;
  actor_email: string | null;
  action: string;
  status: string;
  client_ip: string | null;
  details: string | null;
  created_at: string | null;
}

interface SocAuditRow {
  id: string;
  incident_id: string;
  organization_id?: string | null;
  action: string;
  previous_value: string | null;
  new_value: string | null;
  notes: string | null;
  actor: string;
  created_at: string;
}

export const AdminConsole: React.FC = () => {
  const { user } = useAuth();
  const [section, setSection] = useState<'users' | 'config' | 'audit'>('users');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Users state
  const [users, setUsers] = useState<AdminUserRow[]>([]);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [newEmail, setNewEmail] = useState('');
  const [newUsername, setNewUsername] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState('soc_analyst');
  const [newOrgName, setNewOrgName] = useState('');

  // Config state
  const [config, setConfig] = useState<SystemConfig | null>(null);
  const [rateLimitAttempts, setRateLimitAttempts] = useState<number>(5);
  const [rateLimitWindow, setRateLimitWindow] = useState<number>(300);
  const [accessTtl, setAccessTtl] = useState<number>(60);
  const [savingConfig, setSavingConfig] = useState(false);

  // Audit logs state
  const [authLogs, setAuthLogs] = useState<AuthAuditRow[]>([]);
  const [socLogs, setSocLogs] = useState<SocAuditRow[]>([]);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch('/api/v1/admin/users');
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(extractApiErrorMessage(data, 'Failed to fetch users.'));
      setUsers(data.users || []);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  const loadConfig = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiFetch('/api/v1/admin/system-config');
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(extractApiErrorMessage(data, 'Failed to load system config.'));
      setConfig(data);
      setRateLimitAttempts(data.login_rate_limit_attempts);
      setRateLimitWindow(data.login_rate_limit_window_seconds);
      setAccessTtl(data.access_token_expire_minutes);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  const loadAuditLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [authRes, socRes] = await Promise.all([
        apiFetch('/api/v1/admin/audit-logs?limit=100'),
        apiFetch('/api/v1/audit/logs?limit=100'),
      ]);
      const authData = await authRes.json().catch(() => ({}));
      const socData = await socRes.json().catch(() => ({}));
      if (!authRes.ok) throw new Error(extractApiErrorMessage(authData, 'Failed to load auth audit logs.'));
      if (!socRes.ok) throw new Error(extractApiErrorMessage(socData, 'Failed to load global SOC audit logs.'));
      setAuthLogs(authData.logs || []);
      setSocLogs(socData.logs || []);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (section === 'users') loadUsers();
    if (section === 'config') loadConfig();
    if (section === 'audit') loadAuditLogs();
  }, [section, loadUsers, loadConfig, loadAuditLogs]);

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const body: Record<string, any> = {
        email: newEmail.trim(),
        username: newUsername.trim(),
        password: newPassword,
        role: newRole,
      };
      if (newOrgName.trim()) {
        body.organization_name = newOrgName.trim();
      }
      const res = await apiFetch('/api/v1/admin/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(extractApiErrorMessage(data, 'Failed to create user.'));
      setShowCreateModal(false);
      setNewEmail('');
      setNewUsername('');
      setNewPassword('');
      setNewOrgName('');
      setNotice(`Created user ${data.email} (${data.role}).`);
      setTimeout(() => setNotice(null), 4000);
      loadUsers();
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleRoleChange = async (userId: string, role: string) => {
    setError(null);
    try {
      const res = await apiFetch(`/api/v1/admin/users/${userId}/role`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ role }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(extractApiErrorMessage(data, 'Role update failed.'));
      setUsers((prev) => prev.map((u) => (u.id === userId ? data : u)));
      setNotice(`Updated role for ${data.email} to ${data.role}.`);
      setTimeout(() => setNotice(null), 3500);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleToggleActive = async (target: AdminUserRow) => {
    setError(null);
    try {
      const res = await apiFetch(`/api/v1/admin/users/${target.id}/status`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ is_active: !target.is_active }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(extractApiErrorMessage(data, 'Status update failed.'));
      setUsers((prev) => prev.map((u) => (u.id === target.id ? data : u)));
      setNotice(`Account ${data.email} ${data.is_active ? 'activated' : 'deactivated & sessions revoked'}.`);
      setTimeout(() => setNotice(null), 3500);
    } catch (err: any) {
      setError(err.message);
    }
  };

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingConfig(true);
    setError(null);
    try {
      const res = await apiFetch('/api/v1/admin/system-config', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          login_rate_limit_attempts: Number(rateLimitAttempts),
          login_rate_limit_window_seconds: Number(rateLimitWindow),
          access_token_expire_minutes: Number(accessTtl),
        }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(extractApiErrorMessage(data, 'Failed to save system config.'));
      setConfig(data);
      setNotice('System security configuration updated.');
      setTimeout(() => setNotice(null), 4000);
    } catch (err: any) {
      setError(err.message);
    } finally {
      setSavingConfig(false);
    }
  };

  if (user?.role !== 'admin') {
    return (
      <div className="p-8 rounded-xl bg-slate-900 border border-rose-900/60 text-center space-y-2 font-mono">
        <AlertTriangle className="w-8 h-8 text-rose-400 mx-auto" />
        <h3 className="text-sm font-bold text-slate-100">Administrator Access Required</h3>
        <p className="text-xs text-slate-400">Only users assigned the admin role may view user directory, policy controls, or global audit logs.</p>
      </div>
    );
  }

  return (
    <div className="space-y-5 font-mono">
      {/* Header */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 sm:p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-400">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <h2 className="text-base font-bold text-slate-100">Administrator Security Console</h2>
            <p className="text-xs text-slate-400">
              Manage workspace users, authentication rate-limit policies, and global cross-tenant audit logs.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <button
            onClick={() => {
              if (section === 'users') loadUsers();
              if (section === 'config') loadConfig();
              if (section === 'audit') loadAuditLogs();
            }}
            disabled={loading}
            className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
          {section === 'users' && (
            <button
              onClick={() => setShowCreateModal(true)}
              className="px-3.5 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
            >
              <UserPlus className="w-3.5 h-3.5" />
              Provision User
            </button>
          )}
        </div>
      </div>

      {/* Sub-navigation */}
      <div className="flex items-center gap-4 border-b border-slate-800 text-xs">
        {[
          { id: 'users', label: 'User Management', icon: Users },
          { id: 'config', label: 'System Config & Limits', icon: Sliders },
          { id: 'audit', label: 'Global Audit Logs', icon: ScrollText },
        ].map((item) => {
          const Icon = item.icon;
          const active = section === item.id;
          return (
            <button
              key={item.id}
              onClick={() => setSection(item.id as any)}
              className={`pb-2.5 flex items-center gap-1.5 border-b-2 transition cursor-pointer ${
                active
                  ? 'border-amber-400 text-amber-400 font-semibold'
                  : 'border-transparent text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5" />
              {item.label}
            </button>
          );
        })}
      </div>

      {notice && (
        <div className="p-3 rounded-lg bg-emerald-950/70 border border-emerald-800 text-emerald-300 text-xs flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      {error && (
        <div className="p-3 rounded-lg bg-rose-950/70 border border-rose-800 text-rose-200 text-xs flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
            <span>{error}</span>
          </div>
          <button onClick={() => setError(null)} className="underline text-xs cursor-pointer">
            Dismiss
          </button>
        </div>
      )}

      {/* Users Table */}
      {section === 'users' && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-collapse">
              <thead>
                <tr className="bg-slate-950/80 border-b border-slate-800 text-slate-400 uppercase text-[11px]">
                  <th className="py-3 px-4">User / Email</th>
                  <th className="py-3 px-4">Organization</th>
                  <th className="py-3 px-4">Role</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Access Control</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {users.map((u) => (
                  <tr key={u.id} className="hover:bg-slate-800/30">
                    <td className="py-3 px-4">
                      <div className="font-semibold text-slate-100">{u.username}</div>
                      <div className="text-[11px] text-slate-400">{u.email}</div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="text-slate-200">{u.organization_name || u.organization_id}</div>
                      <div className="text-[10px] text-slate-500">{u.organization_id}</div>
                    </td>
                    <td className="py-3 px-4">
                      <select
                        value={u.role}
                        onChange={(e) => handleRoleChange(u.id, e.target.value)}
                        className="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                      >
                        <option value="admin">admin</option>
                        <option value="lead_analyst">lead_analyst</option>
                        <option value="soc_analyst">soc_analyst</option>
                        <option value="viewer">viewer</option>
                      </select>
                    </td>
                    <td className="py-3 px-4">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-semibold border ${
                          u.is_active
                            ? 'bg-emerald-950/70 text-emerald-300 border-emerald-800'
                            : 'bg-rose-950/70 text-rose-300 border-rose-800'
                        }`}
                      >
                        {u.is_active ? 'ACTIVE' : 'DISABLED'}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right">
                      <button
                        onClick={() => handleToggleActive(u)}
                        disabled={u.id === user.id && u.is_active}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200 border border-slate-700 text-[11px] cursor-pointer"
                      >
                        {u.is_active ? 'Deactivate' : 'Reactivate'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* System Config */}
      {section === 'config' && config && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <h3 className="text-xs uppercase tracking-wider text-slate-400 font-semibold">
              Platform Telemetry Summary
            </h3>
            <div className="space-y-2 text-xs">
              <div className="flex justify-between p-2 rounded bg-slate-950 border border-slate-800">
                <span className="text-slate-400">Environment</span>
                <span className="text-cyan-400 font-semibold">{config.app_env}</span>
              </div>
              <div className="flex justify-between p-2 rounded bg-slate-950 border border-slate-800">
                <span className="text-slate-400">Organizations</span>
                <span className="text-slate-100 font-bold">{config.total_organizations}</span>
              </div>
              <div className="flex justify-between p-2 rounded bg-slate-950 border border-slate-800">
                <span className="text-slate-400">Registered Users</span>
                <span className="text-slate-100 font-bold">{config.total_users}</span>
              </div>
              <div className="flex justify-between p-2 rounded bg-slate-950 border border-slate-800">
                <span className="text-slate-400">Active Refresh Sessions</span>
                <span className="text-emerald-400 font-bold">{config.active_refresh_tokens}</span>
              </div>
              <div className="flex justify-between p-2 rounded bg-slate-950 border border-slate-800">
                <span className="text-slate-400">Refresh TTL</span>
                <span className="text-slate-200">{config.refresh_token_expire_days} days</span>
              </div>
            </div>
          </div>

          <form
            onSubmit={handleSaveConfig}
            className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
          >
            <h3 className="text-xs uppercase tracking-wider text-slate-400 font-semibold">
              Authentication &amp; Rate Limiting Policy
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
              <div>
                <label className="block text-slate-300 mb-1.5">Failed Login Limit</label>
                <input
                  type="number"
                  min={3}
                  max={50}
                  value={rateLimitAttempts}
                  onChange={(e) => setRateLimitAttempts(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-300 mb-1.5">Rate Limit Window (sec)</label>
                <input
                  type="number"
                  min={30}
                  max={3600}
                  value={rateLimitWindow}
                  onChange={(e) => setRateLimitWindow(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-300 mb-1.5">Access JWT TTL (min)</label>
                <input
                  type="number"
                  min={5}
                  max={1440}
                  value={accessTtl}
                  onChange={(e) => setAccessTtl(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-slate-100"
                />
              </div>
            </div>
            <div className="flex justify-end pt-2 border-t border-slate-800">
              <button
                type="submit"
                disabled={savingConfig}
                className="px-4 py-2 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold flex items-center gap-1.5 cursor-pointer"
              >
                <Save className="w-3.5 h-3.5" />
                {savingConfig ? 'Saving Policy...' : 'Save Security Policy'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Global Audit Logs */}
      {section === 'audit' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <h3 className="text-xs font-bold text-amber-400 uppercase tracking-wider">
              Authentication &amp; Admin Audit Trail ({authLogs.length})
            </h3>
            <div className="space-y-2 max-h-96 overflow-y-auto pr-1 text-xs">
              {authLogs.map((log) => (
                <div key={log.id} className="p-2.5 rounded bg-slate-950 border border-slate-800 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-100">{log.action}</span>
                    <span
                      className={`text-[10px] uppercase font-bold ${
                        log.status === 'success'
                          ? 'text-emerald-400'
                          : log.status === 'blocked'
                          ? 'text-rose-400'
                          : 'text-amber-400'
                      }`}
                    >
                      {log.status}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {log.actor_email || 'anonymous'} {log.client_ip ? `(${log.client_ip})` : ''}
                  </div>
                  {log.details && <p className="text-[11px] text-slate-300">{log.details}</p>}
                </div>
              ))}
            </div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <h3 className="text-xs font-bold text-cyan-400 uppercase tracking-wider">
              Global Incident &amp; Case Audit Trail ({socLogs.length})
            </h3>
            <div className="space-y-2 max-h-96 overflow-y-auto pr-1 text-xs">
              {socLogs.map((log) => (
                <div key={log.id} className="p-2.5 rounded bg-slate-950 border border-slate-800 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-slate-100">{log.action}</span>
                    <span className="text-[10px] text-slate-500">
                      {log.created_at ? new Date(log.created_at).toLocaleString() : ''}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">
                    Actor: <strong className="text-cyan-300">{log.actor}</strong> &bull; Incident: {log.incident_id.slice(0, 8)}...
                  </div>
                  {log.notes && <p className="text-[11px] text-slate-300">{log.notes}</p>}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Provision User Modal */}
      {showCreateModal && (
        <div className="fixed inset-0 z-50 bg-slate-950/80 backdrop-blur-xs flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-md w-full p-5 space-y-4">
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-sm font-bold text-slate-100">Provision User Account</h3>
              <button
                onClick={() => setShowCreateModal(false)}
                className="p-1 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreateUser} className="space-y-3 text-xs">
              <div>
                <label className="block text-slate-300 mb-1">Email</label>
                <input
                  type="email"
                  required
                  value={newEmail}
                  onChange={(e) => setNewEmail(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-300 mb-1">Username</label>
                <input
                  type="text"
                  required
                  value={newUsername}
                  onChange={(e) => setNewUsername(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-slate-100"
                />
              </div>
              <div>
                <label className="block text-slate-300 mb-1">Password</label>
                <input
                  type="password"
                  required
                  minLength={10}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded px-3 py-2 text-slate-100"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-slate-300 mb-1">Role</label>
                  <select
                    value={newRole}
                    onChange={(e) => setNewRole(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-2 text-slate-100"
                  >
                    <option value="soc_analyst">soc_analyst</option>
                    <option value="lead_analyst">lead_analyst</option>
                    <option value="viewer">viewer</option>
                    <option value="admin">admin</option>
                  </select>
                </div>
                <div>
                  <label className="block text-slate-300 mb-1">New Org (optional)</label>
                  <input
                    type="text"
                    value={newOrgName}
                    onChange={(e) => setNewOrgName(e.target.value)}
                    placeholder="Same org if blank"
                    className="w-full bg-slate-950 border border-slate-800 rounded px-2.5 py-2 text-slate-100"
                  />
                </div>
              </div>
              <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setShowCreateModal(false)}
                  className="px-3 py-1.5 rounded bg-slate-800 text-slate-300 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="px-4 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white font-semibold cursor-pointer"
                >
                  Create User
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
