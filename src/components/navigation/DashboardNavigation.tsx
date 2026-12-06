import React, { useMemo, useState } from 'react';
import {
  Activity,
  BarChart3,
  Bell,
  Building2,
  Cable,
  ChevronDown,
  Cpu,
  FileText,
  Globe,
  HeartPulse,
  HelpCircle,
  KeyRound,
  Laptop,
  LayoutDashboard,
  LogOut,
  Mail,
  Menu,
  Moon,
  Network,
  Plus,
  Search,
  Settings,
  Shield,
  Sun,
  Users,
  X,
} from 'lucide-react';
import { useRouter } from '../../contexts/RouterContext';
import { useTheme } from '../../contexts/ThemeContext';
import { useAppState } from '../../contexts/AppStateContext';
import { validateOrganizationInput } from '../../utils/orgPermissions';
import { OrgAvatar } from '../../pages/organization/OrganizationPages';
import { Modal } from '../ui/Modal';
import { Button } from '../ui/Primitives';

export const SIDEBAR_ITEMS = [
  { label: 'Overview', path: '/app/overview', icon: LayoutDashboard },
  { label: 'Tunnels', path: '/app/tunnels', icon: Cable },
  { label: 'Connectors', path: '/app/connectors', icon: Cpu },
  { label: 'Domains', path: '/app/domains', icon: Globe },
  { label: 'DNS', path: '/app/dns', icon: Network },
  { label: 'Traffic', path: '/app/traffic', icon: Activity },
  { label: 'Security', path: '/app/security', icon: Shield },
  { label: 'Sessions', path: '/app/sessions', icon: Laptop },
  { label: 'Analytics', path: '/app/analytics', icon: BarChart3 },
  { label: 'Logs', path: '/app/logs', icon: FileText },
  { label: 'System Health', path: '/app/health', icon: HeartPulse },
  { label: 'Organization', path: '/app/organization', icon: Building2 },
  { label: 'Team', path: '/app/users', icon: Users },
  { label: 'Invitations', path: '/app/invitations', icon: Mail },
  { label: 'API', path: '/app/api-tokens', icon: KeyRound },
  { label: 'Settings', path: '/app/settings', icon: Settings },
];

export const DashboardSidebar: React.FC<{
  mobileOpen: boolean;
  onCloseMobile: () => void;
}> = ({ mobileOpen, onCloseMobile }) => {
  const { pathname, navigate } = useRouter();
  const { activeOrg, myInvitations, currentUser } = useAppState();

  const handleNav = (path: string) => {
    navigate(path);
    onCloseMobile();
  };

  const navContent = (
    <div className="flex flex-col h-full bg-white dark:bg-[#0D1424] border-r border-slate-200 dark:border-slate-800/90">
      <div className="h-16 px-5 flex items-center justify-between border-b border-slate-200 dark:border-slate-800/90 shrink-0">
        <button
          type="button"
          onClick={() => handleNav('/')}
          className="font-display text-sm font-extrabold tracking-tight text-slate-900 dark:text-white whitespace-nowrap cursor-pointer text-left"
        >
          MCQUEENLINK <span className="text-orange-500">TUNNEL</span>
        </button>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close sidebar"
          className="lg:hidden p-1.5 rounded-lg text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-white cursor-pointer"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <nav aria-label="Console navigation" className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
        {SIDEBAR_ITEMS.map((item) => {
          const Icon = item.icon;
          const isActive =
            pathname === item.path ||
            (item.path === '/app/tunnels' && pathname.startsWith('/app/tunnels/')) ||
            (item.path === '/app/organization' && pathname.startsWith('/app/organization/')) ||
            (item.path === '/app/users' && pathname === '/app/members');
          return (
            <button
              key={item.path}
              type="button"
              onClick={() => handleNav(item.path)}
              aria-current={isActive ? 'page' : undefined}
              className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors cursor-pointer ${
                isActive
                  ? 'bg-orange-500/12 text-orange-600 dark:text-orange-400'
                  : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70 hover:text-slate-900 dark:hover:text-white'
              }`}
            >
              <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span className="truncate flex-1 text-left">{item.label}</span>
              {item.path === '/app/invitations' && myInvitations.length > 0 && (
                <span className="min-w-[18px] h-[18px] px-1 rounded-full bg-orange-500 text-[10px] font-bold text-slate-950 flex items-center justify-center tabular-nums">
                  {myInvitations.length}
                </span>
              )}
            </button>
          );
        })}
      </nav>

      <div className="p-4 border-t border-slate-200 dark:border-slate-800/90 text-xs text-slate-500 dark:text-slate-400">
        <button
          type="button"
          onClick={() => handleNav('/app/organization')}
          className="w-full flex items-center gap-2.5 text-left group cursor-pointer"
        >
          <OrgAvatar org={activeOrg} size="sm" />
          <div className="min-w-0 flex-1">
            <p className="font-semibold text-slate-800 dark:text-slate-200 group-hover:text-orange-500 truncate">
              {activeOrg.name}
            </p>
            <p className="text-[11px] truncate">
              {activeOrg.isPersonal ? 'Personal' : 'Team'} · {currentUser.role}
            </p>
          </div>
        </button>
        <button
          type="button"
          onClick={() => handleNav('/docs')}
          className="mt-2.5 text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
        >
          Platform Architecture &amp; Docs
        </button>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block w-60 shrink-0 h-screen sticky top-0">{navContent}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="w-64 max-w-[82vw] h-full shadow-2xl">{navContent}</div>
          <button
            type="button"
            aria-label="Dismiss navigation overlay"
            onClick={onCloseMobile}
            className="flex-1 bg-slate-950/60"
          />
        </div>
      )}
    </>
  );
};

export const DashboardTopbar: React.FC<{ onOpenMobileSidebar: () => void }> = ({
  onOpenMobileSidebar,
}) => {
  const { navigate } = useRouter();
  const { theme, toggleTheme } = useTheme();
  const {
    activeOrg,
    organizations,
    switchOrganization,
    createOrganization,
    currentUser,
    tunnels,
    connectors,
    domains,
    notifications,
    markAllNotificationsRead,
    logout,
  } = useAppState();

  const [orgMenuOpen, setOrgMenuOpen] = useState(false);
  const [newOrgOpen, setNewOrgOpen] = useState(false);
  const [newOrgName, setNewOrgName] = useState('');
  const [newOrgDescription, setNewOrgDescription] = useState('');
  const [newOrgAvatarUrl, setNewOrgAvatarUrl] = useState('');
  const [newOrgRegion, setNewOrgRegion] = useState('Public Relay / Debian Linux');
  const [orgError, setOrgError] = useState('');
  const [creatingOrg, setCreatingOrg] = useState(false);

  const [searchQuery, setSearchQuery] = useState('');
  const [searchFocused, setSearchFocused] = useState(false);

  const [notifOpen, setNotifOpen] = useState(false);
  const [helpOpen, setHelpOpen] = useState(false);
  const [profileOpen, setProfileOpen] = useState(false);

  const unreadCount = notifications.filter((n) => !n.read).length;

  const searchResults = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return [];
    const results: Array<{ label: string; sub: string; path: string }> = [];
    for (const t of tunnels) {
      if (t.name.toLowerCase().includes(q) || t.hostname.toLowerCase().includes(q) || t.id.toLowerCase().includes(q)) {
        results.push({ label: t.name, sub: `Tunnel · ${t.hostname}`, path: `/app/tunnels/${t.id}` });
      }
    }
    for (const c of connectors) {
      if (c.name.toLowerCase().includes(q) || c.platform.toLowerCase().includes(q)) {
        results.push({ label: c.name, sub: `Connector · ${c.platform}`, path: '/app/connectors' });
      }
    }
    for (const d of domains) {
      if (d.domainName.toLowerCase().includes(q)) {
        results.push({ label: d.domainName, sub: 'Domain', path: '/app/domains' });
      }
    }
    for (const nav of SIDEBAR_ITEMS) {
      if (nav.label.toLowerCase().includes(q)) {
        results.push({ label: nav.label, sub: 'Console section', path: nav.path });
      }
    }
    return results.slice(0, 6);
  }, [searchQuery, tunnels, connectors, domains]);

  const closeMenus = () => {
    setOrgMenuOpen(false);
    setNotifOpen(false);
    setHelpOpen(false);
    setProfileOpen(false);
  };

  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    const check = validateOrganizationInput({
      name: newOrgName,
      description: newOrgDescription,
      avatarUrl: newOrgAvatarUrl,
    });
    if (!check.valid) {
      setOrgError(Object.values(check.errors)[0]);
      return;
    }
    setCreatingOrg(true);
    setOrgError('');
    const created = await createOrganization({
      name: newOrgName,
      description: newOrgDescription,
      avatarUrl: newOrgAvatarUrl,
      region: newOrgRegion,
    });
    setCreatingOrg(false);
    if (created) {
      setNewOrgName('');
      setNewOrgDescription('');
      setNewOrgAvatarUrl('');
      setNewOrgOpen(false);
    }
  };

  return (
    <>
      <header className="sticky top-0 z-30 h-16 px-4 sm:px-6 border-b border-slate-200 dark:border-slate-800/90 bg-white/90 dark:bg-[#0B111E]/90 surface-glass flex items-center justify-between gap-3">
        {/* Left: Mobile drawer trigger + Org Switcher */}
        <div className="flex items-center gap-2.5 min-w-0">
          <button
            type="button"
            onClick={onOpenMobileSidebar}
            aria-label="Open navigation sidebar"
            className="lg:hidden p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            <Menu className="w-5 h-5" />
          </button>

          <div className="relative min-w-0">
            <button
              type="button"
              onClick={() => {
                const next = !orgMenuOpen;
                closeMenus();
                setOrgMenuOpen(next);
              }}
              aria-expanded={orgMenuOpen}
              aria-label="Switch organization"
              className="flex items-center gap-2 px-2.5 sm:px-3 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700/80 bg-slate-50 dark:bg-[#141E33] text-xs sm:text-sm font-medium text-slate-800 dark:text-slate-100 hover:border-slate-300 dark:hover:border-slate-600 cursor-pointer max-w-[164px] sm:max-w-[260px]"
            >
              <OrgAvatar org={activeOrg} size="sm" />
              <span className="truncate">{activeOrg.name}</span>
              <ChevronDown className="w-3.5 h-3.5 text-slate-400 shrink-0" aria-hidden="true" />
            </button>

            {orgMenuOpen && (
              <div className="absolute left-0 mt-2 w-72 rounded-xl bg-white dark:bg-[#101829] border border-slate-200 dark:border-slate-700/80 shadow-xl p-2 z-50">
                <p className="px-2.5 py-1.5 text-xs font-medium text-slate-500 dark:text-slate-400">
                  Switch Workspace ({organizations.length})
                </p>
                <div className="max-h-60 overflow-y-auto space-y-0.5">
                  {organizations.map((org) => (
                    <button
                      key={org.id}
                      type="button"
                      onClick={() => {
                        switchOrganization(org.id);
                        setOrgMenuOpen(false);
                      }}
                      className={`w-full flex items-center gap-2.5 text-left px-2.5 py-2 rounded-lg text-sm transition-colors cursor-pointer ${
                        org.id === activeOrg.id
                          ? 'bg-orange-500/12 text-orange-600 dark:text-orange-400 font-semibold'
                          : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      <OrgAvatar org={org} size="sm" />
                      <div className="min-w-0 flex-1">
                        <p className="truncate">{org.name}</p>
                        <p className="text-[11px] font-normal text-slate-500 dark:text-slate-400 truncate">
                          {org.isPersonal ? 'Personal Workspace' : 'Team Org'} · {org.role || 'Member'}
                        </p>
                      </div>
                    </button>
                  ))}
                </div>
                <div className="mt-1.5 pt-1.5 border-t border-slate-200 dark:border-slate-800 space-y-0.5">
                  <button
                    type="button"
                    onClick={() => {
                      setOrgMenuOpen(false);
                      navigate('/app/organization');
                    }}
                    className="w-full text-left px-2.5 py-2 rounded-lg text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    Organization Overview &amp; Settings
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setOrgMenuOpen(false);
                      setNewOrgOpen(true);
                    }}
                    className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg text-xs font-medium text-cyan-700 dark:text-cyan-400 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    <span>Create organization</span>
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Center: Global Search */}
        <div className="hidden md:block relative flex-1 max-w-md">
          <Search
            className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="search"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onFocus={() => setSearchFocused(true)}
            onBlur={() => setTimeout(() => setSearchFocused(false), 180)}
            placeholder="Search tunnels, connectors, domains..."
            aria-label="Global console search"
            className="w-full pl-9 pr-3 py-2 text-sm rounded-lg bg-slate-100/80 dark:bg-[#141E33] border border-slate-200 dark:border-slate-700/80 text-slate-900 dark:text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-orange-500"
          />
          {searchFocused && searchQuery.trim().length > 0 && (
            <div className="absolute left-0 right-0 mt-1.5 rounded-xl bg-white dark:bg-[#101829] border border-slate-200 dark:border-slate-700/80 shadow-xl p-1.5 z-50">
              {searchResults.length === 0 ? (
                <p className="px-3 py-2.5 text-xs text-slate-500 dark:text-slate-400">
                  No matches for &ldquo;{searchQuery}&rdquo;
                </p>
              ) : (
                searchResults.map((res) => (
                  <button
                    key={`${res.path}-${res.label}`}
                    type="button"
                    onMouseDown={() => {
                      navigate(res.path);
                      setSearchQuery('');
                    }}
                    className="w-full text-left px-3 py-2 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                  >
                    <p className="text-sm font-medium text-slate-900 dark:text-slate-100">{res.label}</p>
                    <p className="text-xs text-slate-500 dark:text-slate-400">{res.sub}</p>
                  </button>
                ))
              )}
            </div>
          )}
        </div>

        {/* Right: Notifications, Help, Theme, Profile */}
        <div className="flex items-center gap-1.5 sm:gap-2 shrink-0">
          <button
            type="button"
            onClick={toggleTheme}
            aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}
            className="p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>

          {/* Notifications */}
          <div className="relative">
            <button
              type="button"
              onClick={() => {
                const next = !notifOpen;
                closeMenus();
                setNotifOpen(next);
              }}
              aria-label={`Notifications (${unreadCount} unread)`}
              className="relative p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <Bell className="w-4 h-4" />
              {unreadCount > 0 && (
                <span className="absolute -top-0.5 -right-0.5 min-w-[16px] h-4 px-1 rounded-full bg-orange-500 text-[10px] font-bold text-slate-950 flex items-center justify-center tabular-nums">
                  {unreadCount}
                </span>
              )}
            </button>
            {notifOpen && (
              <div className="absolute right-0 mt-2 w-80 rounded-xl bg-white dark:bg-[#101829] border border-slate-200 dark:border-slate-700/80 shadow-xl p-3 z-50">
                <div className="flex items-center justify-between pb-2 border-b border-slate-200 dark:border-slate-800">
                  <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    Notifications
                  </span>
                  <button
                    type="button"
                    onClick={markAllNotificationsRead}
                    className="text-xs text-cyan-600 dark:text-cyan-400 hover:underline cursor-pointer"
                  >
                    Mark all read
                  </button>
                </div>
                <div className="mt-2 space-y-2 max-h-64 overflow-y-auto">
                  {notifications.map((n) => (
                    <div
                      key={n.id}
                      className={`p-2.5 rounded-lg text-xs ${
                        n.read
                          ? 'bg-slate-50 dark:bg-slate-900/40 text-slate-600 dark:text-slate-400'
                          : 'bg-orange-500/[0.07] text-slate-800 dark:text-slate-200'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold">{n.title}</span>
                        <span className="text-[11px] text-slate-500 shrink-0">{n.timestamp}</span>
                      </div>
                      <p className="mt-1 leading-relaxed">{n.message}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>

          {/* Help */}
          <div className="relative hidden sm:block">
            <button
              type="button"
              onClick={() => {
                const next = !helpOpen;
                closeMenus();
                setHelpOpen(next);
              }}
              aria-label="Help and documentation"
              className="p-2 rounded-lg text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <HelpCircle className="w-4 h-4" />
            </button>
            {helpOpen && (
              <div className="absolute right-0 mt-2 w-64 rounded-xl bg-white dark:bg-[#101829] border border-slate-200 dark:border-slate-700/80 shadow-xl p-2 z-50 text-sm">
                <button
                  type="button"
                  onClick={() => {
                    setHelpOpen(false);
                    navigate('/docs');
                  }}
                  className="w-full text-left px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Architecture &amp; Phase Docs
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setHelpOpen(false);
                    navigate('/status');
                  }}
                  className="w-full text-left px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Simulated Status &amp; CGNAT Guide
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setHelpOpen(false);
                    navigate('/contact');
                  }}
                  className="w-full text-left px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Contact Engineering
                </button>
              </div>
            )}
          </div>

          {/* Profile */}
          <div className="relative">
            <button
              type="button"
              onClick={() => {
                const next = !profileOpen;
                closeMenus();
                setProfileOpen(next);
              }}
              aria-label="User profile menu"
              className="flex items-center gap-2 pl-2 pr-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700/80 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              <span className="w-6 h-6 rounded-md bg-orange-500/20 text-orange-600 dark:text-orange-400 font-display text-xs font-bold flex items-center justify-center">
                {currentUser.name.slice(0, 1).toUpperCase()}
              </span>
              <span className="hidden sm:inline text-xs font-medium text-slate-800 dark:text-slate-200 max-w-[100px] truncate">
                {currentUser.name}
              </span>
              <ChevronDown className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
            </button>
            {profileOpen && (
              <div className="absolute right-0 mt-2 w-60 rounded-xl bg-white dark:bg-[#101829] border border-slate-200 dark:border-slate-700/80 shadow-xl p-2 z-50 text-sm">
                <div className="px-3 py-2 border-b border-slate-200 dark:border-slate-800">
                  <p className="font-semibold text-slate-900 dark:text-slate-100 truncate">
                    {currentUser.name}
                  </p>
                  <p className="text-xs text-slate-500 dark:text-slate-400 truncate">
                    {currentUser.email}
                  </p>
                  <p className="text-xs font-mono text-orange-600 dark:text-orange-400 mt-1">
                    {currentUser.role}
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    setProfileOpen(false);
                    navigate('/app/sessions');
                  }}
                  className="mt-1 w-full text-left px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Active Sessions
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setProfileOpen(false);
                    navigate('/app/settings');
                  }}
                  className="w-full text-left px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Account &amp; Org Settings
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setProfileOpen(false);
                    navigate('/');
                  }}
                  className="w-full text-left px-3 py-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
                >
                  Public Website
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setProfileOpen(false);
                    logout();
                    navigate('/login');
                  }}
                  className="w-full flex items-center gap-2 text-left px-3 py-2 rounded-lg text-rose-600 dark:text-rose-400 hover:bg-rose-500/10 cursor-pointer"
                >
                  <LogOut className="w-4 h-4" />
                  <span>Sign Out</span>
                </button>
              </div>
            )}
          </div>
        </div>
      </header>

      <Modal
        open={newOrgOpen}
        onClose={() => setNewOrgOpen(false)}
        title="Create Organization"
        description="Create a free tenant-isolated team workspace."
      >
        <form onSubmit={handleCreateOrg} className="space-y-4">
          <div>
            <label htmlFor="new-org-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Organization Name
            </label>
            <input
              id="new-org-name"
              type="text"
              value={newOrgName}
              onChange={(e) => {
                setNewOrgName(e.target.value);
                setOrgError('');
              }}
              placeholder="e.g. Production Edge Ops"
              className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
            />
          </div>
          <div>
            <label htmlFor="new-org-desc" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Description (Optional)
            </label>
            <textarea
              id="new-org-desc"
              rows={2}
              value={newOrgDescription}
              onChange={(e) => setNewOrgDescription(e.target.value)}
              placeholder="Team tunnels and connectors for staging and production apps"
              className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
            />
          </div>
          <div>
            <label htmlFor="new-org-avatar" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Logo / Avatar URL (Optional https://)
            </label>
            <input
              id="new-org-avatar"
              type="url"
              value={newOrgAvatarUrl}
              onChange={(e) => setNewOrgAvatarUrl(e.target.value)}
              placeholder="https://example.com/org-logo.png"
              className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
            />
          </div>
          <div>
            <label htmlFor="new-org-region" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
              Target Deployment Environment
            </label>
            <select
              id="new-org-region"
              value={newOrgRegion}
              onChange={(e) => setNewOrgRegion(e.target.value)}
              className="mt-1.5 w-full px-3 py-2 text-sm rounded-lg bg-slate-50 dark:bg-[#141E33] border border-slate-300 dark:border-slate-700 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-orange-500"
            >
              <option value="Public Relay / Debian Linux">Public Relay / Debian Linux</option>
              <option value="Debian Home Server (Local)">Debian Home Server (Local)</option>
              <option value="Hybrid Debian + Windows Agents">Hybrid Debian + Windows Agents</option>
            </select>
          </div>
          {orgError && <p className="text-xs text-rose-500">{orgError}</p>}
          <div className="flex justify-end gap-2.5 pt-2">
            <Button variant="secondary" onClick={() => setNewOrgOpen(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={creatingOrg}>
              {creatingOrg ? 'Creating...' : 'Create Organization'}
            </Button>
          </div>
        </form>
      </Modal>
    </>
  );
};
