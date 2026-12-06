import React, { useMemo, useState } from 'react';
import {
  ArrowRightLeft,
  CheckCircle2,
  Copy,
  Crown,
  Mail,
  Minus,
  Plus,
  Trash2,
} from 'lucide-react';
import { useAppState } from '../../contexts/AppStateContext';
import { useRouter } from '../../contexts/RouterContext';
import type { Role, TeamAssignableRole, User } from '../../types';
import { hasPermission } from '../../utils/tunnelState';
import {
  TEAM_ASSIGNABLE_ROLES,
  canChangeMemberRole,
  canManageOrganization,
  canRemoveMember,
  canTransferOwnership,
  isOrgAdmin,
  validateInvitationInput,
} from '../../utils/orgPermissions';
import { Button, Panel } from '../../components/ui/Primitives';
import { ConfirmDialog, Modal } from '../../components/ui/Modal';

const MATRIX_ROLES: Role[] = ['Super Admin', 'Organization Admin', 'Developer', 'Viewer'];

const PERMISSION_ROWS: Array<{ label: string; action: Parameters<typeof hasPermission>[1] }> = [
  { label: 'Create & Edit Tunnels / Routes', action: 'tunnels:write' },
  { label: 'Delete Tunnels', action: 'tunnels:delete' },
  { label: 'Register & Remove Connectors', action: 'connectors:write' },
  { label: 'Manage Domains & DNS Records', action: 'dns:write' },
  { label: 'Edit Security Policies & IP Rules', action: 'security:write' },
  { label: 'Invite & Manage Organization Members', action: 'users:manage' },
  { label: 'Generate & Revoke API Tokens', action: 'tokens:write' },
  { label: 'Manage Organization Settings & Ownership', action: 'org:billing' },
];

export const UsersPage: React.FC = () => {
  const {
    apiStatus,
    users,
    invitations,
    currentUser,
    activeOrg,
    inviteMember,
    updateUserRole,
    removeUser,
    transferOwnership,
    switchCurrentRole,
    addToast,
  } = useAppState();
  const { navigate } = useRouter();

  const [inviteOpen, setInviteOpen] = useState(false);
  const [email, setEmail] = useState('');
  const [role, setRole] = useState<TeamAssignableRole>('Developer');
  const [error, setError] = useState('');
  const [createdInviteToken, setCreatedInviteToken] = useState<string | null>(null);
  const [removeTarget, setRemoveTarget] = useState<User | null>(null);
  const [transferTarget, setTransferTarget] = useState<User | null>(null);

  const actorId = currentUser.userId || currentUser.id;
  const canManage = canManageOrganization(currentUser.role);
  const transferPerm = canTransferOwnership(activeOrg, actorId, currentUser.role);

  const activeAdminCount = useMemo(
    () => users.filter((u) => u.status === 'Active' && isOrgAdmin(u.role)).length,
    [users],
  );
  const pendingInvitesCount = useMemo(
    () => invitations.filter((i) => i.status === 'Pending').length,
    [invitations],
  );

  const handleInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    const check = validateInvitationInput({ email, role });
    if (!check.valid) {
      setError(Object.values(check.errors)[0]);
      return;
    }
    setError('');
    const created = await inviteMember(email, role);
    if (created) {
      setEmail('');
      setRole('Developer');
      if (created.devInviteToken) {
        setCreatedInviteToken(created.devInviteToken);
      } else {
        setInviteOpen(false);
      }
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Team Members &amp; Roles
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Manage members, roles, ownership, and invitations for {activeOrg.name}.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <Button variant="secondary" onClick={() => navigate('/app/invitations')}>
            <Mail className="w-4 h-4" />
            <span>Invitations ({pendingInvitesCount})</span>
          </Button>
          <Button
            disabled={!canManage}
            onClick={() => {
              setCreatedInviteToken(null);
              setError('');
              setInviteOpen(true);
            }}
          >
            <Plus className="w-4 h-4" />
            <span>Invite Member</span>
          </Button>
        </div>
      </div>

      {/* Role Preview Selector (available only in explicit offline demo fallback mode) */}
      {apiStatus === 'demo-fallback' && (
        <Panel className="p-4 flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <p className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              RBAC Role Preview (Demo Fallback Tool)
            </p>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Preview Viewer, Developer, Organization Admin, or Super Admin UI restrictions. Live sessions enforce server-side PostgreSQL roles.
            </p>
          </div>
          <div className="flex flex-wrap lg:flex-nowrap shrink-0 gap-1.5">
            {MATRIX_ROLES.map((r) => (
              <button
                key={r}
                type="button"
                onClick={() => switchCurrentRole(r)}
                className={`px-3 py-1.5 text-xs font-medium rounded-lg cursor-pointer whitespace-nowrap ${
                  currentUser.role === r
                    ? 'bg-orange-500 text-slate-950 font-semibold'
                    : 'bg-slate-100 dark:bg-[#141E33] text-slate-600 dark:text-slate-300'
                }`}
              >
                {r}
              </button>
            ))}
          </div>
        </Panel>
      )}

      {/* Members Directory */}
      <Panel className="overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
            Organization Members ({users.length})
          </h2>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Self-role modification and last-admin removal are blocked server-side.
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                <th className="py-3 px-5">Member</th>
                <th className="py-3 px-5">Role</th>
                <th className="py-3 px-5">Status</th>
                <th className="py-3 px-5">Joined</th>
                <th className="py-3 px-5">MFA</th>
                <th className="py-3 px-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {users.map((u) => {
                const targetId = u.userId || u.id;
                const isSelf = targetId === actorId;
                const isOwner = Boolean(
                  u.isOwner || (activeOrg.ownerUserId && activeOrg.ownerUserId === targetId),
                );
                const roleCheck = canChangeMemberRole({
                  actorId,
                  actorRole: currentUser.role,
                  target: u,
                  org: activeOrg,
                  activeAdminCount,
                });
                const removeCheck = canRemoveMember({
                  actorId,
                  actorRole: currentUser.role,
                  target: u,
                  org: activeOrg,
                  activeAdminCount,
                });
                const canTransferToThis =
                  transferPerm.allowed && !isOwner && u.status === 'Active';

                return (
                  <tr key={u.id}>
                    <td className="py-3.5 px-5">
                      <div className="flex items-center gap-2.5">
                        <span className="w-8 h-8 rounded-lg bg-slate-100 dark:bg-[#141E33] border border-slate-200 dark:border-slate-700 font-display text-xs font-bold text-orange-600 dark:text-orange-400 flex items-center justify-center shrink-0">
                          {u.name.slice(0, 1).toUpperCase()}
                        </span>
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <p className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                              {u.name}
                            </p>
                            {isOwner && (
                              <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-mono bg-amber-500/15 text-amber-700 dark:text-amber-400">
                                <Crown className="w-3 h-3" />
                                Owner
                              </span>
                            )}
                            {isSelf && (
                              <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-cyan-500/12 text-cyan-700 dark:text-cyan-400">
                                You
                              </span>
                            )}
                          </div>
                          <p className="text-xs font-mono text-slate-500 truncate">{u.email}</p>
                        </div>
                      </div>
                    </td>
                    <td className="py-3.5 px-5">
                      {u.role === 'Super Admin' ? (
                        <span className="inline-block px-2.5 py-1 text-xs font-mono rounded-lg bg-orange-500/12 text-orange-600 dark:text-orange-400 border border-orange-500/25">
                          Super Admin (Platform)
                        </span>
                      ) : (
                        <select
                          aria-label={`Role for ${u.name}`}
                          title={roleCheck.reason || `Change role for ${u.name}`}
                          disabled={!roleCheck.allowed}
                          value={u.role}
                          onChange={(e) => updateUserRole(targetId, e.target.value as TeamAssignableRole)}
                          className="px-2.5 py-1.5 text-xs rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-700 text-slate-800 dark:text-slate-200 disabled:opacity-50"
                        >
                          {TEAM_ASSIGNABLE_ROLES.map((r) => (
                            <option key={r} value={r}>
                              {r}
                            </option>
                          ))}
                        </select>
                      )}
                    </td>
                    <td className="py-3.5 px-5 text-xs text-slate-600 dark:text-slate-300">
                      <span
                        className={`inline-block mr-1.5 w-1.5 h-1.5 rounded-full ${
                          u.status === 'Active' ? 'bg-emerald-500' : 'bg-amber-500'
                        }`}
                      />
                      {u.status} · {u.lastActive}
                    </td>
                    <td className="py-3.5 px-5 text-xs font-mono text-slate-500">
                      {(u.joinedAt || '2026-08-14').slice(0, 10)}
                    </td>
                    <td className="py-3.5 px-5 text-xs font-mono">
                      <span
                        className={
                          u.mfaEnabled
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-amber-600 dark:text-amber-400'
                        }
                      >
                        {u.mfaEnabled ? 'Enabled' : 'Not configured'}
                      </span>
                    </td>
                    <td className="py-3.5 px-5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {canTransferToThis && (
                          <button
                            type="button"
                            onClick={() => setTransferTarget(u)}
                            title={`Transfer organization ownership to ${u.name}`}
                            aria-label={`Transfer ownership to ${u.name}`}
                            className="p-1.5 text-slate-500 hover:text-cyan-500 cursor-pointer"
                          >
                            <ArrowRightLeft className="w-4 h-4" />
                          </button>
                        )}
                        <button
                          type="button"
                          disabled={!removeCheck.allowed}
                          title={removeCheck.reason || `Remove ${u.name}`}
                          onClick={() => setRemoveTarget(u)}
                          aria-label={`Remove ${u.name}`}
                          className="p-1.5 text-slate-500 hover:text-rose-500 disabled:opacity-35 cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Panel>

      {/* RBAC Permissions Matrix */}
      <Panel className="overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
            Role Permissions Matrix
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Enforced server-side per organization in Go &amp; PostgreSQL authorization middleware. Platform Super Admin is strictly separate and cannot be assigned via organization invite or role endpoints.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                <th className="py-3 px-5">Permission</th>
                {MATRIX_ROLES.map((r) => (
                  <th key={r} className="py-3 px-4 text-center">
                    {r}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {PERMISSION_ROWS.map((row) => (
                <tr key={row.label}>
                  <td className="py-3 px-5 font-medium text-slate-800 dark:text-slate-200">
                    {row.label}
                  </td>
                  {MATRIX_ROLES.map((r) => (
                    <td key={r} className="py-3 px-4 text-center">
                      {hasPermission(r, row.action) ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-500 mx-auto" aria-label="Allowed" />
                      ) : (
                        <Minus className="w-4 h-4 text-slate-400 mx-auto" aria-label="Not allowed" />
                      )}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Panel>

      {/* Invite Member Modal */}
      <Modal
        open={inviteOpen}
        onClose={() => setInviteOpen(false)}
        title={`Invite Member to ${activeOrg.name}`}
        description="Creates a single-use expiring SHA-256 hashed invitation token."
      >
        {createdInviteToken ? (
          <div className="space-y-4">
            <p className="text-sm text-slate-700 dark:text-slate-300">
              Invitation recorded. Copy this single-use dev/demo token now:
            </p>
            <div className="p-3 rounded-lg bg-slate-950 text-cyan-300 font-mono text-xs break-all">
              {createdInviteToken}
            </div>
            <div className="flex justify-end gap-2">
              <Button
                variant="secondary"
                size="sm"
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(createdInviteToken);
                    addToast({ title: 'Invitation token copied', variant: 'info' });
                  } catch {
                    // ignore
                  }
                }}
              >
                <Copy className="w-3.5 h-3.5" />
                <span>Copy</span>
              </Button>
              <Button size="sm" onClick={() => setInviteOpen(false)}>
                Done
              </Button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleInvite} className="space-y-4">
            <div>
              <label htmlFor="inv-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Email Address
              </label>
              <input
                id="inv-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="samira@mcqueenlink.local"
                className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="inv-role" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Assigned Organization Role
              </label>
              <select
                id="inv-role"
                value={role}
                onChange={(e) => setRole(e.target.value as TeamAssignableRole)}
                className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              >
                {TEAM_ASSIGNABLE_ROLES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
            {error && <p className="text-xs text-rose-500">{error}</p>}
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="secondary" onClick={() => setInviteOpen(false)}>
                Cancel
              </Button>
              <Button type="submit">Send Invitation</Button>
            </div>
          </form>
        )}
      </Modal>

      <ConfirmDialog
        open={Boolean(removeTarget)}
        onClose={() => setRemoveTarget(null)}
        onConfirm={() => {
          if (removeTarget) removeUser(removeTarget.userId || removeTarget.id);
        }}
        title={`Remove ${removeTarget?.name || ''}?`}
        description="Revokes this member's access to the current organization immediately."
        confirmLabel="Remove Member"
      />

      <ConfirmDialog
        open={Boolean(transferTarget)}
        onClose={() => setTransferTarget(null)}
        onConfirm={() => {
          if (transferTarget) {
            void transferOwnership(activeOrg.id, transferTarget.userId || transferTarget.id);
          }
        }}
        title={`Transfer ownership to ${transferTarget?.name || ''}?`}
        description="Transfers organization ownership and promotes this member to Organization Admin."
        confirmLabel="Transfer Ownership"
      />
    </div>
  );
};
