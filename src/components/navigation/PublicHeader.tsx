import React, { useState } from 'react';
import { Menu, Moon, Sun, X } from 'lucide-react';
import { useRouter } from '../../contexts/RouterContext';
import { useTheme } from '../../contexts/ThemeContext';
import { Button } from '../ui/Primitives';

const PUBLIC_NAV_LINKS = [
  { label: 'Features', path: '/features' },
  { label: 'How It Works', path: '/how-it-works' },
  { label: 'Downloads', path: '/downloads' },
  { label: 'Docs', path: '/docs' },
  { label: 'Security', path: '/security' },
];

export const PublicHeader: React.FC = () => {
  const { pathname, navigate } = useRouter();
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleLink = (e: React.MouseEvent, path: string) => {
    e.preventDefault();
    setMobileOpen(false);
    navigate(path);
  };

  return (
    <header className="sticky top-0 z-40 border-b border-slate-200/80 dark:border-slate-800/80 bg-white/90 dark:bg-[#070B14]/88 surface-glass">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 h-16 flex items-center justify-between gap-8">
        {/* Zone 1: Single-line brand wordmark */}
        <a
          href="/"
          onClick={(e) => handleLink(e, '/')}
          className="font-display text-base sm:text-lg font-extrabold tracking-tight text-slate-900 dark:text-white whitespace-nowrap shrink-0"
        >
          MCQUEENLINK <span className="text-orange-500">TUNNEL</span>
        </a>

        {/* Zone 2: 5 concise single-line nav links */}
        <nav aria-label="Primary navigation" className="hidden md:flex items-center gap-7">
          {PUBLIC_NAV_LINKS.map((item) => {
            const active = pathname === item.path;
            return (
              <a
                key={item.path}
                href={item.path}
                onClick={(e) => handleLink(e, item.path)}
                className={`text-sm font-medium transition-colors whitespace-nowrap shrink-0 pb-0.5 border-b-2 ${
                  active
                    ? 'text-slate-900 dark:text-white border-orange-500'
                    : 'text-slate-600 dark:text-slate-300 border-transparent hover:text-slate-900 dark:hover:text-white hover:border-slate-300 dark:hover:border-slate-600'
                }`}
              >
                {item.label}
              </a>
            );
          })}
        </nav>

        {/* Zone 3: Single primary action + mobile menu button */}
        <div className="flex items-center gap-3 shrink-0">
          <div className="hidden md:block">
            <Button size="sm" onClick={() => navigate('/register')}>
              Get Started Free
            </Button>
          </div>
          <button
            type="button"
            onClick={() => setMobileOpen((prev) => !prev)}
            aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
            aria-expanded={mobileOpen}
            className="md:hidden p-2 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
          >
            {mobileOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>
      </div>

      {/* Mobile Navigation Drawer */}
      {mobileOpen && (
        <div className="md:hidden border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0E1628] px-4 py-4 space-y-1.5">
          {PUBLIC_NAV_LINKS.map((item) => (
            <a
              key={item.path}
              href={item.path}
              onClick={(e) => handleLink(e, item.path)}
              className={`block px-3 py-2.5 rounded-lg text-sm font-medium ${
                pathname === item.path
                  ? 'bg-orange-500/10 text-orange-600 dark:text-amber-400'
                  : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
              }`}
            >
              {item.label}
            </a>
          ))}
          <a
            href="/community"
            onClick={(e) => handleLink(e, '/community')}
            className={`block px-3 py-2.5 rounded-lg text-sm font-medium ${
              pathname === '/community'
                ? 'bg-orange-500/10 text-orange-600 dark:text-amber-400'
                : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800'
            }`}
          >
            Community
          </a>
          <div className="pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-col gap-2">
            <Button
              className="w-full"
              onClick={() => {
                setMobileOpen(false);
                navigate('/register');
              }}
            >
              Get Started Free
            </Button>
            <div className="grid grid-cols-2 gap-2">
              <Button
                variant="secondary"
                className="w-full"
                onClick={() => {
                  setMobileOpen(false);
                  navigate('/login');
                }}
              >
                Sign In
              </Button>
              <Button
                variant="secondary"
                className="w-full"
                onClick={() => {
                  setMobileOpen(false);
                  navigate('/app/overview');
                }}
              >
                Dashboard
              </Button>
            </div>
          </div>
        </div>
      )}
    </header>
  );
};

export const PublicFooter: React.FC = () => {
  const { navigate } = useRouter();
  const { theme, toggleTheme } = useTheme();
  const go = (e: React.MouseEvent, path: string) => {
    e.preventDefault();
    navigate(path);
  };

  return (
    <footer className="border-t border-slate-200 dark:border-slate-800/90 bg-slate-50 dark:bg-[#070B14]">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-12">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-8">
          <div className="md:col-span-5">
            <p className="font-display text-base font-extrabold tracking-tight text-slate-900 dark:text-white">
              MCQUEENLINK <span className="text-orange-500">TUNNEL</span>
            </p>
            <p className="mt-2.5 text-sm text-slate-600 dark:text-slate-400 max-w-md leading-relaxed">
              Your Network. Your Tunnels. Your Control. A free public cloud tunneling platform for
              developers, students, teams, and organizations—built independently with Windows and
              Linux connectors and zero paid feature walls.
            </p>
            <button
              type="button"
              onClick={toggleTheme}
              className="mt-4 inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700/80 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 cursor-pointer"
            >
              {theme === 'dark' ? <Sun className="w-3.5 h-3.5" /> : <Moon className="w-3.5 h-3.5" />}
              <span>{theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}</span>
            </button>
          </div>

          <div className="md:col-span-2">
            <p className="text-xs font-semibold text-slate-900 dark:text-slate-200">Platform</p>
            <ul className="mt-3 space-y-2 text-sm text-slate-600 dark:text-slate-400">
              <li>
                <a href="/features" onClick={(e) => go(e, '/features')} className="hover:text-orange-500">
                  Features
                </a>
              </li>
              <li>
                <a href="/how-it-works" onClick={(e) => go(e, '/how-it-works')} className="hover:text-orange-500">
                  How It Works
                </a>
              </li>
              <li>
                <a href="/downloads" onClick={(e) => go(e, '/downloads')} className="hover:text-orange-500">
                  Downloads
                </a>
              </li>
              <li>
                <a href="/docs" onClick={(e) => go(e, '/docs')} className="hover:text-orange-500">
                  Documentation
                </a>
              </li>
            </ul>
          </div>

          <div className="md:col-span-3">
            <p className="text-xs font-semibold text-slate-900 dark:text-slate-200">Trust &amp; Community</p>
            <ul className="mt-3 space-y-2 text-sm text-slate-600 dark:text-slate-400">
              <li>
                <a href="/security" onClick={(e) => go(e, '/security')} className="hover:text-orange-500">
                  Security Architecture
                </a>
              </li>
              <li>
                <a href="/fair-use" onClick={(e) => go(e, '/fair-use')} className="hover:text-orange-500">
                  Free &amp; Fair-Use Policy
                </a>
              </li>
              <li>
                <a href="/community" onClick={(e) => go(e, '/community')} className="hover:text-orange-500">
                  Community
                </a>
              </li>
              <li>
                <a href="/status" onClick={(e) => go(e, '/status')} className="hover:text-orange-500">
                  System Status
                </a>
              </li>
            </ul>
          </div>

          <div className="md:col-span-2">
            <p className="text-xs font-semibold text-slate-900 dark:text-slate-200">Access</p>
            <ul className="mt-3 space-y-2 text-sm text-slate-600 dark:text-slate-400">
              <li>
                <a href="/register" onClick={(e) => go(e, '/register')} className="hover:text-orange-500">
                  Get Started Free
                </a>
              </li>
              <li>
                <a href="/login" onClick={(e) => go(e, '/login')} className="hover:text-orange-500">
                  Sign In
                </a>
              </li>
              <li>
                <a href="/app/overview" onClick={(e) => go(e, '/app/overview')} className="hover:text-orange-500">
                  Dashboard
                </a>
              </li>
              <li>
                <a href="/contact" onClick={(e) => go(e, '/contact')} className="hover:text-orange-500">
                  Contact
                </a>
              </li>
            </ul>
          </div>
        </div>

        <div className="mt-10 pt-6 border-t border-slate-200 dark:border-slate-800/80 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
          <p>© {new Date().getFullYear()} MCQUEENLINK TUNNEL. Free public cloud tunnel platform.</p>
          <p>Independently developed · Not affiliated with Cloudflare</p>
        </div>
      </div>
    </footer>
  );
};
