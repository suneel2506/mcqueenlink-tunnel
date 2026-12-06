import React, { useEffect, useState } from 'react';
import { useAppState } from '../../contexts/AppStateContext';
import { useRouter } from '../../contexts/RouterContext';
import { useTheme } from '../../contexts/ThemeContext';
import { canManageOrganization } from '../../utils/orgPermissions';
import { Button, Panel } from '../../components/ui/Primitives';
import { ApiTokensPanel } from '../../components/security/ApiTokensPanel';

export const ApiTokensPage: React.FC = () => {
  return (
    <div className="space-y-6">
      <div>
        <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          API Tokens
        </h1>
        <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
          Create and revoke scoped Bearer tokens for automation scripts, CI pipelines, and connector provisioning.
        </p>
      </div>
      <ApiTokensPanel />
    </div>
  );
};

type SettingsTab = 'account' | 'organization' | 'fair-use' | 'notifications';

export const SettingsPage: React.FC = () => {
  const { currentUser, activeOrg, updateOrganization, addToast } = useAppState();
  const { navigate } = useRouter();
  const { theme, setTheme } = useTheme();
  const [tab, setTab] = useState<SettingsTab>('account');
  const [displayName, setDisplayName] = useState(currentUser.name);
  const [orgDisplayName, setOrgDisplayName] = useState(activeOrg.name);
  const [orgDescription, setOrgDescription] = useState(activeOrg.description || '');
  const [alertEmail, setAlertEmail] = useState(true);
  const [alertDisconnect, setAlertDisconnect] = useState(true);
  const [alertSecurity, setAlertSecurity] = useState(true);

  useEffect(() => {
    setOrgDisplayName(activeOrg.name);
    setOrgDescription(activeOrg.description || '');
  }, [activeOrg]);

  const canEditOrg = canManageOrganization(currentUser.role);

  const saveForm = (label: string) => (e: React.FormEvent) => {
    e.preventDefault();
    addToast({
      title: `${label} saved`,
      description: 'Preferences updated for this workspace session.',
      variant: 'success',
    });
  };

  const handleSaveOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    await updateOrganization(activeOrg.id, {
      name: orgDisplayName,
      description: orgDescription,
    });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="font-display text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Settings
          </h1>
          <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
            Account profile, organization configuration, fair-use limits, and notification channels.
          </p>
        </div>
      </div>

      <div className="flex flex-wrap gap-1.5 p-1 rounded-xl bg-slate-200/70 dark:bg-[#0E1628] border border-slate-200 dark:border-slate-800 w-fit">
        {(
          [
            ['account', 'Account'],
            ['organization', 'Organization'],
            ['fair-use', 'Fair-Use & Limits'],
            ['notifications', 'Notifications'],
          ] as const
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => setTab(id)}
            className={`px-3.5 py-1.5 text-xs font-semibold rounded-lg cursor-pointer ${
              tab === id
                ? 'bg-white dark:bg-[#192642] text-slate-900 dark:text-white shadow-2xs'
                : 'text-slate-600 dark:text-slate-400'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {tab === 'account' && (
        <Panel className="p-6 max-w-2xl space-y-6">
          <form onSubmit={saveForm('Account settings')} className="space-y-4">
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Account Profile &amp; Appearance
            </h2>
            <div>
              <label htmlFor="acc-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Display Name
              </label>
              <input
                id="acc-name"
                type="text"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                className="mt-1.5 w-full px-3.5 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#131E35] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="acc-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Email Address
              </label>
              <input
                id="acc-email"
                type="email"
                readOnly
                value={currentUser.email}
                className="mt-1.5 w-full px-3.5 py-2 text-sm font-mono rounded-lg bg-slate-100 dark:bg-[#0A101D] border border-slate-200 dark:border-slate-800 text-slate-500"
              />
            </div>
            <div>
              <p className="text-xs font-medium text-slate-700 dark:text-slate-300 mb-2">Interface Theme</p>
              <div className="inline-flex rounded-lg p-1 bg-slate-100 dark:bg-[#131E35] border border-slate-200 dark:border-slate-700">
                {(['dark', 'light'] as const).map((t) => (
                  <button
                    key={t}
                    type="button"
                    onClick={() => setTheme(t)}
                    className={`px-3.5 py-1.5 text-xs font-semibold rounded-md capitalize cursor-pointer ${
                      theme === t
                        ? 'bg-orange-500 text-slate-950'
                        : 'text-slate-600 dark:text-slate-300'
                    }`}
                  >
                    {t} Mode
                  </button>
                ))}
              </div>
            </div>
            <div className="pt-2">
              <Button type="submit">Save Profile</Button>
            </div>
          </form>
        </Panel>
      )}

      {tab === 'organization' && (
        <Panel className="p-6 max-w-2xl">
          <form onSubmit={handleSaveOrg} className="space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
                Organization Configuration
              </h2>
              <button
                type="button"
                onClick={() => navigate('/app/organization/settings')}
                className="text-xs font-medium text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer text-left"
              >
                Ownership &amp; Advanced Org Settings →
              </button>
            </div>
            <div>
              <label htmlFor="org-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Organization Name
              </label>
              <input
                id="org-name"
                type="text"
                disabled={!canEditOrg}
                value={orgDisplayName}
                onChange={(e) => setOrgDisplayName(e.target.value)}
                className="mt-1.5 w-full px-3.5 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#131E35] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 disabled:opacity-55"
              />
            </div>
            <div>
              <label htmlFor="org-desc-tab" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Description
              </label>
              <textarea
                id="org-desc-tab"
                rows={2}
                disabled={!canEditOrg}
                value={orgDescription}
                onChange={(e) => setOrgDescription(e.target.value)}
                className="mt-1.5 w-full px-3.5 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#131E35] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 disabled:opacity-55"
              />
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#131E35] border border-slate-200 dark:border-slate-800">
                <p className="text-slate-500">Tenant Slug</p>
                <p className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {activeOrg.slug}
                </p>
              </div>
              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-[#131E35] border border-slate-200 dark:border-slate-800">
                <p className="text-slate-500">Deployment Target</p>
                <p className="mt-1 font-mono font-semibold text-slate-900 dark:text-slate-100">
                  {activeOrg.region}
                </p>
              </div>
            </div>
            <div className="pt-2">
              <Button type="submit" disabled={!canEditOrg}>Save Organization</Button>
            </div>
          </form>
        </Panel>
      )}

      {tab === 'fair-use' && (
        <Panel className="p-6 max-w-2xl space-y-4">
          <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
            Free Public Access &amp; Fair-Use Protection
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-300">
            Workspace Access:{' '}
            <span className="font-semibold text-orange-600 dark:text-amber-400">
              {activeOrg.plan}
            </span>
          </p>
          <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            All MCQUEENLINK TUNNEL features are completely free with no subscription paywalls or
            mandatory upgrades. Technical fair-use limits protect shared relay bandwidth and guard
            against abuse.
          </p>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono pt-2">
            <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#131E35] border border-slate-200 dark:border-slate-800">
              <p className="text-slate-500">Service Cost</p>
              <p className="mt-1 text-base font-bold text-emerald-600 dark:text-emerald-400">Free Forever</p>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#131E35] border border-slate-200 dark:border-slate-800">
              <p className="text-slate-500">Rate Limit Guard</p>
              <p className="mt-1 text-base font-bold text-slate-900 dark:text-white">Active (Fair-Use)</p>
            </div>
            <div className="p-3 rounded-lg bg-slate-50 dark:bg-[#131E35] border border-slate-200 dark:border-slate-800">
              <p className="text-slate-500">Log Window</p>
              <p className="mt-1 text-base font-bold text-slate-900 dark:text-white">7 days</p>
            </div>
          </div>
        </Panel>
      )}

      {tab === 'notifications' && (
        <Panel className="p-6 max-w-2xl">
          <form onSubmit={saveForm('Notification preferences')} className="space-y-4">
            <h2 className="font-display text-base font-bold text-slate-900 dark:text-white">
              Alert &amp; Notification Channels
            </h2>
            <label className="flex items-center justify-between gap-4 py-2 border-b border-slate-200 dark:border-slate-800 cursor-pointer">
              <div>
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  Connector Disconnect Alerts
                </p>
                <p className="text-xs text-slate-500">
                  Trigger alert when heartbeat timeout marks a Debian or Windows agent unhealthy.
                </p>
              </div>
              <input
                type="checkbox"
                checked={alertDisconnect}
                onChange={(e) => setAlertDisconnect(e.target.checked)}
                className="w-4 h-4 accent-orange-500"
              />
            </label>
            <label className="flex items-center justify-between gap-4 py-2 border-b border-slate-200 dark:border-slate-800 cursor-pointer">
              <div>
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  Security &amp; Invalid Credential Events
                </p>
                <p className="text-xs text-slate-500">
                  Notify Organization Admins on rejected QUIC handshakes or policy violations.
                </p>
              </div>
              <input
                type="checkbox"
                checked={alertSecurity}
                onChange={(e) => setAlertSecurity(e.target.checked)}
                className="w-4 h-4 accent-orange-500"
              />
            </label>
            <label className="flex items-center justify-between gap-4 py-2 cursor-pointer">
              <div>
                <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                  Weekly Operations Digest Email
                </p>
                <p className="text-xs text-slate-500">
                  Scheduled summary of tunnel traffic and certificate expiry windows.
                </p>
              </div>
              <input
                type="checkbox"
                checked={alertEmail}
                onChange={(e) => setAlertEmail(e.target.checked)}
                className="w-4 h-4 accent-orange-500"
              />
            </label>
            <div className="pt-2">
              <Button type="submit">Save Preferences</Button>
            </div>
          </form>
        </Panel>
      )}

    </div>
  );
};
