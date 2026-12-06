import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRightLeft,
  Building2,
  Cable,
  Check,
  Copy,
  Cpu,
  Crown,
  Globe,
  Mail,
  Plus,
  RefreshCw,
  Settings,
  ShieldCheck,
  Trash2,
  Users,
  X,
} from 'lucide-react';
import { useAppState } from '../../contexts/AppStateContext';
import { useRouter } from '../../contexts/RouterContext';
import type { Organization, TeamAssignableRole } from '../../types';
import {
  TEAM_ASSIGNABLE_ROLES,
  canDeleteOrganization,
  canManageOrganization,
  canTransferOwnership,
  getOrgInitials,
  isSafeAvatarUrl,
  validateInvitationInput,
  validateOrganizationInput,
} from '../../utils/orgPermissions';
import { Button, Panel } from '../../components/ui/Primitives';
import { ConfirmDialog, Modal } from '../../components/ui/Modal';

export const OrgAvatar: React.FC<{ org: Organization; size?: 'sm' | 'md' | 'lg' }> = ({
  org,
  size = 'md',
}) => {
  const [imgFailed, setImgFailed] = useState(false);
  const sizeClass =
    size === 'sm'
      ? 'w-6 h-6 text-[10px] rounded-md'
      : size === 'lg'
        ? 'w-14 h-14 text-lg rounded-xl'
        : 'w-9 h-9 text-xs rounded-lg';

  const safeUrl = org.avatarUrl && isSafeAvatarUrl(org.avatarUrl) ? org.avatarUrl : '';
  if (safeUrl && !imgFailed) {
    return (
      <img
        src={safeUrl}
        alt={`${org.name} logo`}
        onError={() => setImgFailed(true)}
        className={`${sizeClass} object-cover shrink-0 border border-slate-200 dark:border-slate-700`}
      />
    );
  }

  return (
    <span
      className={`${sizeClass} shrink-0 font-display font-bold flex items-center justify-center bg-orange-500/15 text-orange-600 dark:text-orange-400 border border-orange-500/25`}
      aria-hidden="true"
    >
      {getOrgInitials(org.name)}
    </span>
  );
};

// ============================================================================
// 1. Organization Overview Page (/app/organization)
// ============================================================================
export const OrganizationOverviewPage: React.FC = () => {
  const {
    activeOrg,
    organizations,
    switchOrganization,
    createOrganization,
    users,
    invitations,
    myInvitations,
    tunnels,
    connectors,
    domains,
    auditLogs,
    currentUser,
  } = useAppState();
  const { navigate } = useRouter();

  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [avatarUrl, setAvatarUrl] = useState('');
  const [region, setRegion] = useState('Public Relay / Debian Linux');
  const [formError, setFormError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const owner = useMemo(
    () => users.find((u) => u.isOwner || (activeOrg.ownerUserId && (u.userId === activeOrg.ownerUserId || u.id === activeOrg.ownerUserId))),
    [users, activeOrg.ownerUserId],
  );
  const pendingInviteCount = invitations.filter((i) => i.status === 'Pending').length;
  const isAdmin = canManageOrganization(currentUser.role);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const check = validateOrganizationInput({ name, description, avatarUrl });
    if (!check.valid) {
      setFormError(Object.values(check.errors)[0]);
      return;
    }
    setSubmitting(true);
    setFormError('');
    const created = await createOrganization({ name, description, avatarUrl, region });
    setSubmitting(false);
    if (created) {
      setName('');
      setDescription('');
      setAvatarUrl('');
      setCreateOpen(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div className="flex items-start gap-4">
          <OrgAvatar org={activeOrg} size="lg" />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
                {activeOrg.name}
              </h1>
              <span className="text-xs font-mono px-2 py-0.5 rounded bg-slate-100 dark:bg-[#141E33] text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700">
                {activeOrg.isPersonal ? 'Personal Workspace' : 'Team Organization'}
              </span>
              <span className="text-xs font-mono px-2 py-0.5 rounded bg-emerald-500/12 text-emerald-700 dark:text-emerald-400">
                Free Public Platform
              </span>
            </div>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 max-w-2xl">
              {activeOrg.description || 'Tenant-isolated MCQUEENLINK workspace for self-hosted tunnels, connectors, and team access.'}
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <Button variant="secondary" onClick={() => navigate('/app/organization/settings')}>
            <Settings className="w-4 h-4" />
            <span>Org Settings</span>
          </Button>
          <Button onClick={() => setCreateOpen(true)}>
            <Plus className="w-4 h-4" />
            <span>New Organization</span>
          </Button>
        </div>
      </div>

      {/* KPI Metrics */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        {[
          { label: 'Active Members', value: users.length, icon: Users, sub: `${pendingInviteCount} pending invites`, to: '/app/users' },
          { label: 'Active Tunnels', value: tunnels.length, icon: Cable, sub: 'Scoped to this tenant', to: '/app/tunnels' },
          { label: 'Connectors', value: connectors.length, icon: Cpu, sub: 'Debian & Windows agents', to: '/app/connectors' },
          { label: 'Domains', value: domains.length, icon: Globe, sub: activeOrg.region, to: '/app/domains' },
        ].map((card) => {
          const Icon = card.icon;
          return (
            <button
              key={card.label}
              type="button"
              onClick={() => navigate(card.to)}
              className="text-left rounded-xl p-5 bg-white dark:bg-[#101829] border border-slate-200 dark:border-slate-800 hover:border-orange-500/50 transition-colors cursor-pointer"
            >
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-500 dark:text-slate-400">{card.label}</span>
                <Icon className="w-4 h-4 text-orange-500" aria-hidden="true" />
              </div>
              <p className="mt-2 font-display text-2xl font-bold text-slate-900 dark:text-white tabular-nums">
                {card.value}
              </p>
              <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 truncate">{card.sub}</p>
            </button>
          );
        })}
      </div>

      {/* Metadata & Workspace Switcher Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <Panel className="lg:col-span-2 p-6 space-y-5">
          <div className="flex items-center justify-between gap-2">
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Tenant Metadata &amp; Ownership
            </h2>
            {isAdmin && (
              <button
                type="button"
                onClick={() => navigate('/app/organization/settings')}
                className="text-xs font-medium text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
              >
                Edit profile &amp; ownership
              </button>
            )}
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800">
              <p className="text-slate-500">Organization ID</p>
              <p className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100">{activeOrg.id}</p>
            </div>
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800">
              <p className="text-slate-500">Tenant Slug</p>
              <p className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100">{activeOrg.slug}</p>
            </div>
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800">
              <p className="text-slate-500">Organization Owner</p>
              <p className="mt-1 font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-1.5">
                <Crown className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                <span>{owner ? `${owner.name} (${owner.email})` : activeOrg.ownerUserId || 'Assigned Owner'}</span>
              </p>
            </div>
            <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800">
              <p className="text-slate-500">Your Effective Role</p>
              <p className="mt-1 font-mono font-semibold text-orange-600 dark:text-orange-400">{currentUser.role}</p>
            </div>
          </div>

          <div className="pt-2 border-t border-slate-200 dark:border-slate-800">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500">
                Recent Organization Audit Activity
              </h3>
              <button
                type="button"
                onClick={() => navigate('/app/security')}
                className="text-xs text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
              >
                Full audit log
              </button>
            </div>
            {auditLogs.length === 0 ? (
              <p className="text-xs text-slate-500">No organization audit events recorded yet.</p>
            ) : (
              <div className="space-y-2">
                {auditLogs.slice(0, 4).map((evt) => (
                  <div
                    key={evt.id}
                    className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 text-xs p-2.5 rounded-lg bg-slate-50 dark:bg-[#141E33]/70"
                  >
                    <div className="min-w-0">
                      <span className="font-mono font-semibold text-orange-600 dark:text-orange-400">{evt.action}</span>
                      <span className="text-slate-500 mx-1.5">·</span>
                      <span className="text-slate-700 dark:text-slate-300 truncate">{evt.target}</span>
                    </div>
                    <span className="font-mono text-[11px] text-slate-500 shrink-0">
                      {evt.actor} · {evt.timestamp}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </Panel>

        <Panel className="p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Your Workspaces ({organizations.length})
            </h2>
            <Building2 className="w-4 h-4 text-cyan-500" />
          </div>
          <div className="space-y-2">
            {organizations.map((org) => {
              const active = org.id === activeOrg.id;
              return (
                <button
                  key={org.id}
                  type="button"
                  onClick={() => switchOrganization(org.id)}
                  className={`w-full flex items-center gap-3 p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                    active
                      ? 'bg-orange-500/10 border-orange-500/40'
                      : 'bg-slate-50 dark:bg-[#141E33]/70 border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                  }`}
                >
                  <OrgAvatar org={org} size="sm" />
                  <div className="min-w-0 flex-1">
                    <p className="text-sm font-semibold text-slate-900 dark:text-white truncate">{org.name}</p>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                      {org.isPersonal ? 'Personal' : 'Team'} · {org.memberCount} {org.memberCount === 1 ? 'member' : 'members'}
                    </p>
                  </div>
                  {active && <Check className="w-4 h-4 text-orange-500 shrink-0" />}
                </button>
              );
            })}
          </div>

          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-2">
            <Button variant="secondary" className="w-full justify-center" onClick={() => navigate('/app/users')}>
              <Users className="w-4 h-4" />
              <span>Manage Team Members</span>
            </Button>
            <Button variant="secondary" className="w-full justify-center" onClick={() => navigate('/app/invitations')}>
              <Mail className="w-4 h-4" />
              <span>
                Invitations{myInvitations.length > 0 ? ` (${myInvitations.length} incoming)` : ''}
              </span>
            </Button>
          </div>
        </Panel>
      </div>

      <Modal
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Create Organization"
        description="All team workspaces are free with full multi-tenant isolation."
      >
        <form onSubmit={handleCreate} className="space-y-4">
          <div>
            <label htmlFor="overview-org-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Organization Name
            </label>
            <input
              id="overview-org-name"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Northstar Operations"
              className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div>
            <label htmlFor="overview-org-desc" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Description (Optional)
            </label>
            <textarea
              id="overview-org-desc"
              rows={2}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Shared tunnels for staging services and Debian edge agents"
              className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div>
            <label htmlFor="overview-org-avatar" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Logo / Avatar URL (Optional https://)
            </label>
            <input
              id="overview-org-avatar"
              type="url"
              value={avatarUrl}
              onChange={(e) => setAvatarUrl(e.target.value)}
              placeholder="https://example.com/team-logo.png"
              className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            />
          </div>
          <div>
            <label htmlFor="overview-org-region" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Target Deployment Environment
            </label>
            <select
              id="overview-org-region"
              value={region}
              onChange={(e) => setRegion(e.target.value)}
              className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            >
              <option value="Public Relay / Debian Linux">Public Relay / Debian Linux</option>
              <option value="Debian Home Server (Local)">Debian Home Server (Local)</option>
              <option value="Hybrid Debian + Windows Agents">Hybrid Debian + Windows Agents</option>
            </select>
          </div>
          {formError && <p className="text-xs text-rose-500">{formError}</p>}
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={submitting}>
              {submitting ? 'Creating...' : 'Create Organization'}
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
};

// ============================================================================
// 2. Invitations Management & Token Redemption Page (/app/invitations)
// ============================================================================
export const InvitationsPage: React.FC = () => {
  const {
    activeOrg,
    currentUser,
    invitations,
    myInvitations,
    inviteMember,
    resendInvitation,
    revokeInvitation,
    acceptInvitation,
    rejectInvitation,
    addToast,
  } = useAppState();
  const { search } = useRouter();

  const canManage = canManageOrganization(currentUser.role);
  const [inviteOpen, setInviteOpen] = useState(false);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<TeamAssignableRole>('Developer');
  const [inviteErr, setInviteErr] = useState('');
  const [manualToken, setManualToken] = useState('');
  const [revokeTargetId, setRevokeTargetId] = useState<string | null>(null);
  const [latestCreatedToken, setLatestCreatedToken] = useState<string | null>(null);

  // Pre-fill invitation token from URL query string (?token=...)
  useEffect(() => {
    const params = new URLSearchParams(search);
    const tokenParam = params.get('token');
    if (tokenParam) {
      setManualToken(tokenParam);
    }
  }, [search]);

  const handleSendInvite = async (e: React.FormEvent) => {
    e.preventDefault();
    const check = validateInvitationInput({ email: inviteEmail, role: inviteRole });
    if (!check.valid) {
      setInviteErr(Object.values(check.errors)[0]);
      return;
    }
    setInviteErr('');
    const created = await inviteMember(inviteEmail, inviteRole);
    if (created) {
      setInviteEmail('');
      setInviteRole('Developer');
      setLatestCreatedToken(created.devInviteToken || null);
      if (!created.devInviteToken) {
        setInviteOpen(false);
      }
    }
  };

  const copyToken = async (token: string) => {
    try {
      await navigator.clipboard.writeText(token);
      addToast({ title: 'Invitation token copied', variant: 'info' });
    } catch {
      addToast({ title: 'Copy manually from the token field', variant: 'info' });
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Team Invitations
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Single-use, expiring SHA-256 hashed invitations for {activeOrg.name} and your personal inbox.
          </p>
        </div>
        <Button
          disabled={!canManage}
          onClick={() => {
            setLatestCreatedToken(null);
            setInviteErr('');
            setInviteOpen(true);
          }}
        >
          <Plus className="w-4 h-4" />
          <span>Invite Member</span>
        </Button>
      </div>

      {/* Incoming Invitations for the Signed-In User */}
      <Panel className="overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Invitations For Your Account ({myInvitations.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Pending invitations addressed to <span className="font-mono">{currentUser.email}</span>
            </p>
          </div>
          <ShieldCheck className="w-4 h-4 text-cyan-500 shrink-0" />
        </div>
        <div className="p-5 space-y-4">
          {myInvitations.length === 0 ? (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              You have no pending organization invitations right now.
            </p>
          ) : (
            <div className="space-y-3">
              {myInvitations.map((inv) => (
                <div
                  key={inv.id}
                  className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 p-4 rounded-xl bg-slate-50 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800"
                >
                  <div>
                    <p className="text-sm font-semibold text-slate-900 dark:text-white">
                      {inv.organizationName || inv.organizationId}
                    </p>
                    <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                      Role: <span className="font-mono text-orange-600 dark:text-orange-400">{inv.role}</span> · Invited by{' '}
                      <span className="font-mono">{inv.invitedByEmail}</span>
                    </p>
                    <p className="text-[11px] font-mono text-slate-500 mt-0.5">
                      Expires {inv.expiresAt.slice(0, 10)}
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    {inv.devInviteToken ? (
                      <>
                        <Button
                          size="sm"
                          onClick={() => {
                            void acceptInvitation(inv.devInviteToken!);
                          }}
                        >
                          <Check className="w-3.5 h-3.5" />
                          <span>Accept</span>
                        </Button>
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => {
                            void rejectInvitation(inv.devInviteToken!);
                          }}
                        >
                          <X className="w-3.5 h-3.5" />
                          <span>Decline</span>
                        </Button>
                      </>
                    ) : (
                      <span className="text-xs text-slate-500">Enter token below to accept</span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Direct Token Redemption Form */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800">
            <label htmlFor="redeem-invite-token" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Redeem Invitation Token
            </label>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Paste a single-use invitation token to accept or decline membership. Tokens are verified server-side against your signed-in email.
            </p>
            <div className="mt-2.5 flex flex-col sm:flex-row gap-2.5">
              <input
                id="redeem-invite-token"
                type="text"
                value={manualToken}
                onChange={(e) => setManualToken(e.target.value)}
                placeholder="Paste invitation token..."
                className="flex-1 px-3 py-2 text-xs font-mono rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
              <Button
                size="sm"
                disabled={manualToken.trim().length < 8}
                onClick={async () => {
                  const ok = await acceptInvitation(manualToken);
                  if (ok) setManualToken('');
                }}
              >
                Accept Token
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={manualToken.trim().length < 8}
                onClick={async () => {
                  const ok = await rejectInvitation(manualToken);
                  if (ok) setManualToken('');
                }}
              >
                Decline Token
              </Button>
            </div>
          </div>
        </div>
      </Panel>

      {/* Outgoing Organization Invitations */}
      <Panel className="overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
            Sent Invitations for {activeOrg.name} ({invitations.length})
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Resending rotates the SHA-256 token hash immediately and invalidates the previous token.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs text-slate-500 dark:text-slate-400">
                <th className="py-3 px-5">Invited Email</th>
                <th className="py-3 px-5">Role</th>
                <th className="py-3 px-5">Status</th>
                <th className="py-3 px-5">Expires</th>
                <th className="py-3 px-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {invitations.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 px-5 text-center text-slate-500">
                    No invitations sent for {activeOrg.name}.
                  </td>
                </tr>
              ) : (
                invitations.map((inv) => (
                  <tr key={inv.id}>
                    <td className="py-3.5 px-5">
                      <p className="font-mono font-semibold text-slate-900 dark:text-slate-100">{inv.email}</p>
                      <p className="text-[11px] text-slate-500">Invited by {inv.invitedByEmail}</p>
                    </td>
                    <td className="py-3.5 px-5 font-medium text-slate-700 dark:text-slate-300">{inv.role}</td>
                    <td className="py-3.5 px-5">
                      <span
                        className={`font-mono px-2 py-0.5 rounded text-[11px] ${
                          inv.status === 'Pending'
                            ? 'bg-amber-500/15 text-amber-700 dark:text-amber-400'
                            : inv.status === 'Accepted'
                              ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-400'
                              : 'bg-slate-500/15 text-slate-600 dark:text-slate-400'
                        }`}
                      >
                        {inv.status}
                      </span>
                    </td>
                    <td className="py-3.5 px-5 font-mono text-slate-500">{inv.expiresAt.slice(0, 10)}</td>
                    <td className="py-3.5 px-5 text-right">
                      <div className="inline-flex items-center gap-2">
                        {inv.devInviteToken && inv.status === 'Pending' && (
                          <button
                            type="button"
                            onClick={() => void copyToken(inv.devInviteToken!)}
                            className="inline-flex items-center gap-1 text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
                            title="Copy development/demo invitation token"
                          >
                            <Copy className="w-3.5 h-3.5" />
                            <span>Token</span>
                          </button>
                        )}
                        {inv.status === 'Pending' && canManage && (
                          <>
                            <button
                              type="button"
                              onClick={() => void resendInvitation(inv.id)}
                              className="inline-flex items-center gap-1 text-slate-700 dark:text-slate-300 hover:text-orange-500 cursor-pointer"
                            >
                              <RefreshCw className="w-3.5 h-3.5" />
                              <span>Resend</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => setRevokeTargetId(inv.id)}
                              className="text-rose-600 dark:text-rose-400 hover:underline cursor-pointer"
                            >
                              Revoke
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Panel>

      <Modal
        open={inviteOpen}
        onClose={() => setInviteOpen(false)}
        title={`Invite Member to ${activeOrg.name}`}
        description="Generates a single-use, 7-day expiring invitation token stored as a SHA-256 hash."
      >
        {latestCreatedToken ? (
          <div className="space-y-4">
            <p className="text-sm text-slate-700 dark:text-slate-300">
              Invitation created. Copy this single-use dev/demo token now (in production, SMTP email delivery dispatches the link):
            </p>
            <div className="p-3 rounded-lg bg-slate-950 text-cyan-300 font-mono text-xs break-all">
              {latestCreatedToken}
            </div>
            <div className="flex justify-end gap-2">
              <Button variant="secondary" size="sm" onClick={() => void copyToken(latestCreatedToken)}>
                <Copy className="w-3.5 h-3.5" />
                <span>Copy Token</span>
              </Button>
              <Button size="sm" onClick={() => setInviteOpen(false)}>
                Done
              </Button>
            </div>
          </div>
        ) : (
          <form onSubmit={handleSendInvite} className="space-y-4">
            <div>
              <label htmlFor="inv-page-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Email Address
              </label>
              <input
                id="inv-page-email"
                type="email"
                required
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                placeholder="teammate@example.com"
                className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="inv-page-role" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Assigned Organization Role
              </label>
              <select
                id="inv-page-role"
                value={inviteRole}
                onChange={(e) => setInviteRole(e.target.value as TeamAssignableRole)}
                className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              >
                {TEAM_ASSIGNABLE_ROLES.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
              <p className="mt-1 text-[11px] text-slate-500">
                Platform Super Admin cannot be assigned via organization invitations.
              </p>
            </div>
            {inviteErr && <p className="text-xs text-rose-500">{inviteErr}</p>}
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
        open={Boolean(revokeTargetId)}
        onClose={() => setRevokeTargetId(null)}
        onConfirm={() => {
          if (revokeTargetId) void revokeInvitation(revokeTargetId);
        }}
        title="Revoke pending invitation?"
        description="Immediately invalidates the invitation token so it can no longer be accepted."
        confirmLabel="Revoke Invitation"
      />
    </div>
  );
};

// ============================================================================
// 3. Organization Settings Page (/app/organization/settings)
// ============================================================================
export const OrganizationSettingsPage: React.FC = () => {
  const {
    activeOrg,
    users,
    currentUser,
    updateOrganization,
    transferOwnership,
    deleteOrganization,
  } = useAppState();
  const { navigate } = useRouter();

  const [name, setName] = useState(activeOrg.name);
  const [description, setDescription] = useState(activeOrg.description || '');
  const [avatarUrl, setAvatarUrl] = useState(activeOrg.avatarUrl || '');
  const [region, setRegion] = useState(activeOrg.region);
  const [profileErr, setProfileErr] = useState('');
  const [saving, setSaving] = useState(false);

  const [transferTargetId, setTransferTargetId] = useState('');
  const [transferModalOpen, setTransferModalOpen] = useState(false);

  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [deleteConfirmText, setDeleteConfirmText] = useState('');

  useEffect(() => {
    setName(activeOrg.name);
    setDescription(activeOrg.description || '');
    setAvatarUrl(activeOrg.avatarUrl || '');
    setRegion(activeOrg.region);
    setProfileErr('');
  }, [activeOrg]);

  const actorId = currentUser.userId || currentUser.id;
  const canEdit = canManageOrganization(currentUser.role);
  const transferPerm = canTransferOwnership(activeOrg, actorId, currentUser.role);
  const deletePerm = canDeleteOrganization(activeOrg, actorId, currentUser.role);

  const eligibleTransferTargets = users.filter((u) => {
    const uid = u.userId || u.id;
    return u.status === 'Active' && uid !== activeOrg.ownerUserId;
  });

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    const check = validateOrganizationInput({ name, description, avatarUrl });
    if (!check.valid) {
      setProfileErr(Object.values(check.errors)[0]);
      return;
    }
    setProfileErr('');
    setSaving(true);
    await updateOrganization(activeOrg.id, { name, description, avatarUrl, region });
    setSaving(false);
  };

  const handleConfirmTransfer = async () => {
    if (!transferTargetId) return;
    const ok = await transferOwnership(activeOrg.id, transferTargetId);
    if (ok) {
      setTransferTargetId('');
      setTransferModalOpen(false);
    }
  };

  const handleConfirmDelete = async (e: React.FormEvent) => {
    e.preventDefault();
    const ok = await deleteOrganization(activeOrg.id, deleteConfirmText);
    if (ok) {
      setDeleteConfirmText('');
      setDeleteModalOpen(false);
      navigate('/app/organization');
    }
  };

  return (
    <div className="space-y-6 max-w-3xl">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Organization Settings
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Configure profile metadata, avatar, ownership, and lifecycle controls for {activeOrg.name}.
          </p>
        </div>
        <Button variant="secondary" size="sm" onClick={() => navigate('/app/organization')}>
          Back to Overview
        </Button>
      </div>

      {/* General Profile */}
      <Panel className="p-6">
        <form onSubmit={handleSaveProfile} className="space-y-4">
          <div className="flex items-center gap-3.5 pb-3 border-b border-slate-200 dark:border-slate-800">
            <OrgAvatar org={{ ...activeOrg, name: name || activeOrg.name, avatarUrl }} size="lg" />
            <div>
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                Workspace Profile
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Slug: <span className="font-mono">{activeOrg.slug}</span> ·{' '}
                {activeOrg.isPersonal ? 'Personal Workspace (retained automatically)' : 'Shared Team Organization'}
              </p>
            </div>
          </div>

          <div>
            <label htmlFor="org-set-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Organization Name
            </label>
            <input
              id="org-set-name"
              type="text"
              disabled={!canEdit}
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="mt-1.5 w-full px-3.5 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#131E35] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 disabled:opacity-55"
            />
          </div>

          <div>
            <label htmlFor="org-set-desc" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Description
            </label>
            <textarea
              id="org-set-desc"
              rows={3}
              disabled={!canEdit}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Describe the tunnels, environments, or teams using this workspace."
              className="mt-1.5 w-full px-3.5 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#131E35] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 disabled:opacity-55"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="org-set-avatar" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Logo / Avatar URL (https://)
              </label>
              <input
                id="org-set-avatar"
                type="url"
                disabled={!canEdit}
                value={avatarUrl}
                onChange={(e) => setAvatarUrl(e.target.value)}
                placeholder="https://example.com/logo.png"
                className="mt-1.5 w-full px-3.5 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#131E35] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 disabled:opacity-55"
              />
            </div>
            <div>
              <label htmlFor="org-set-region" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Deployment Target
              </label>
              <select
                id="org-set-region"
                disabled={!canEdit}
                value={region}
                onChange={(e) => setRegion(e.target.value)}
                className="mt-1.5 w-full px-3.5 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#131E35] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 disabled:opacity-55"
              >
                <option value="Public Relay / Debian Linux">Public Relay / Debian Linux</option>
                <option value="Debian Home Server (Local)">Debian Home Server (Local)</option>
                <option value="Public Cloud Relay (Planned)">Public Cloud Relay (Planned)</option>
                <option value="Hybrid Debian + Windows Agents">Hybrid Debian + Windows Agents</option>
              </select>
            </div>
          </div>

          {profileErr && <p className="text-xs text-rose-500">{profileErr}</p>}
          {!canEdit && (
            <p className="text-xs text-amber-600 dark:text-amber-400">
              Read-only view: Organization Admin permissions are required to modify workspace settings.
            </p>
          )}
          <div className="pt-2">
            <Button type="submit" disabled={!canEdit || saving}>
              {saving ? 'Saving...' : 'Save Organization Settings'}
            </Button>
          </div>
        </form>
      </Panel>

      {/* Ownership Transfer */}
      <Panel className="p-6 space-y-4">
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white flex items-center gap-2">
              <ArrowRightLeft className="w-4 h-4 text-cyan-500" />
              <span>Transfer Organization Ownership</span>
            </h2>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-400">
              Hand over ownership to another active member. The recipient is automatically promoted to Organization Admin.
            </p>
          </div>
        </div>
        {!transferPerm.allowed ? (
          <p className="text-xs text-slate-500">{transferPerm.reason}</p>
        ) : eligibleTransferTargets.length === 0 ? (
          <p className="text-xs text-slate-500">
            Invite and add another active team member before transferring ownership.
          </p>
        ) : (
          <div className="flex flex-col sm:flex-row gap-3">
            <select
              aria-label="Select new organization owner"
              value={transferTargetId}
              onChange={(e) => setTransferTargetId(e.target.value)}
              className="flex-1 px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#131E35] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
            >
              <option value="">Select an active team member...</option>
              {eligibleTransferTargets.map((m) => (
                <option key={m.id} value={m.userId || m.id}>
                  {m.name} ({m.email}) — {m.role}
                </option>
              ))}
            </select>
            <Button
              variant="secondary"
              disabled={!transferTargetId}
              onClick={() => setTransferModalOpen(true)}
            >
              Transfer Ownership
            </Button>
          </div>
        )}
      </Panel>

      {/* Danger Zone: Delete Organization */}
      <Panel className="p-6 border-rose-500/35 space-y-3">
        <div className="flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-rose-500 shrink-0 mt-0.5" />
          <div className="flex-1">
            <h2 className="font-display text-base font-bold text-rose-600 dark:text-rose-400">
              Delete Organization
            </h2>
            <p className="mt-1 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Permanently deletes this organization, its memberships, invitations, tunnels, connectors, and scoped credentials. This action cannot be undone.
            </p>
            {!deletePerm.allowed && (
              <p className="mt-2 text-xs font-medium text-amber-600 dark:text-amber-400">
                {deletePerm.reason}
              </p>
            )}
          </div>
        </div>
        <div className="pt-1">
          <Button
            variant="danger"
            disabled={!deletePerm.allowed}
            onClick={() => {
              setDeleteConfirmText('');
              setDeleteModalOpen(true);
            }}
          >
            <Trash2 className="w-4 h-4" />
            <span>Delete Organization</span>
          </Button>
        </div>
      </Panel>

      <ConfirmDialog
        open={transferModalOpen}
        onClose={() => setTransferModalOpen(false)}
        onConfirm={() => void handleConfirmTransfer()}
        title="Confirm Ownership Transfer?"
        description="The selected member will become the Organization Owner with full administrative and deletion privileges."
        confirmLabel="Confirm Transfer"
      />

      <Modal
        open={deleteModalOpen}
        onClose={() => setDeleteModalOpen(false)}
        title={`Permanently delete ${activeOrg.name}?`}
        description="Type the exact organization name below to confirm permanent deletion."
      >
        <form onSubmit={handleConfirmDelete} className="space-y-4">
          <p className="text-xs text-slate-600 dark:text-slate-300">
            Enter <span className="font-mono font-bold text-rose-500">{activeOrg.name}</span> to proceed:
          </p>
          <input
            type="text"
            value={deleteConfirmText}
            onChange={(e) => setDeleteConfirmText(e.target.value)}
            placeholder={activeOrg.name}
            aria-label="Confirm organization name"
            className="w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
          />
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="secondary" onClick={() => setDeleteModalOpen(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              variant="danger"
              disabled={deleteConfirmText.trim().toLowerCase() !== activeOrg.name.trim().toLowerCase()}
            >
              Permanently Delete
            </Button>
          </div>
        </form>
      </Modal>
    </div>
  );
};
