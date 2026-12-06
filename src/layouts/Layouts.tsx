import React, { useState } from 'react';
import { AlertTriangle, CheckCircle2, Loader2, RefreshCw } from 'lucide-react';
import { PublicFooter, PublicHeader } from '../components/navigation/PublicHeader';
import { DashboardSidebar, DashboardTopbar } from '../components/navigation/DashboardNavigation';
import { Button } from '../components/ui/Primitives';
import { useRouter } from '../contexts/RouterContext';
import { useAppState } from '../contexts/AppStateContext';

export const PublicLayout: React.FC<{ children: React.ReactNode }> = ({ children }) => (
  <div className="min-h-screen flex flex-col bg-slate-50 dark:bg-[#070B14] text-slate-900 dark:text-slate-100">
    <PublicHeader />
    <main className="flex-1">{children}</main>
    <PublicFooter />
  </div>
);

export const DashboardLayout: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [mobileSidebarOpen, setMobileSidebarOpen] = useState(false);
  const { navigate } = useRouter();
  const { apiStatus, wsStatus, apiError, isLoadingData, refreshBackendData } = useAppState();

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#070B14] text-slate-900 dark:text-slate-100">
      <DashboardSidebar
        mobileOpen={mobileSidebarOpen}
        onCloseMobile={() => setMobileSidebarOpen(false)}
      />
      <div className="flex-1 min-w-0 flex flex-col">
        <DashboardTopbar onOpenMobileSidebar={() => setMobileSidebarOpen(true)} />
        <main className="flex-1 px-4 sm:px-6 lg:px-8 py-6 max-w-[1440px] w-full mx-auto space-y-6">
          {apiStatus === 'connected' ? (
            <div
              role="status"
              className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 rounded-xl bg-emerald-50/90 dark:bg-emerald-500/[0.08] border border-emerald-300/70 dark:border-emerald-500/25 text-sm"
            >
              <div className="flex items-start gap-2.5">
                <CheckCircle2
                  className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5"
                  aria-hidden="true"
                />
                <div>
                  <span className="font-semibold text-emerald-950 dark:text-emerald-200">
                    Connected
                  </span>
                  <span className="mx-2 text-emerald-700/60 dark:text-emerald-300/50" aria-hidden="true">
                    ·
                  </span>
                  <span className="text-emerald-900/90 dark:text-emerald-200/85">
                    Your workspace is synced with MCQUEENLINK
                    {wsStatus === 'connected' ? ' with live status updates active' : ''}.
                  </span>
                </div>
              </div>
              <div className="shrink-0">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={isLoadingData}
                  onClick={() => void refreshBackendData()}
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${isLoadingData ? 'animate-spin' : ''}`} />
                  <span>Sync</span>
                </Button>
              </div>
            </div>
          ) : apiStatus === 'checking' ? (
            <div
              role="status"
              className="flex items-center gap-2.5 px-4 py-3 rounded-xl bg-slate-100 dark:bg-[#141E33] border border-slate-200 dark:border-slate-800 text-sm text-slate-700 dark:text-slate-300"
            >
              <Loader2 className="w-4 h-4 animate-spin text-cyan-500 shrink-0" aria-hidden="true" />
              <span>Connecting to your MCQUEENLINK workspace...</span>
            </div>
          ) : (
            <div
              role="alert"
              className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 rounded-xl bg-rose-50/90 dark:bg-rose-500/[0.08] border border-rose-300/80 dark:border-rose-500/30 text-sm"
            >
              <div className="flex items-start gap-2.5">
                <AlertTriangle
                  className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5"
                  aria-hidden="true"
                />
                <div>
                  <span className="font-semibold text-rose-950 dark:text-rose-200">
                    Service Connection Unavailable
                  </span>
                  <span className="mx-2 text-rose-700/60 dark:text-rose-300/50" aria-hidden="true">
                    ·
                  </span>
                  <span className="text-rose-900/90 dark:text-rose-200/90">
                    {apiError || 'Unable to connect to the MCQUEENLINK service right now. Please try again shortly.'}
                  </span>
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <Button variant="secondary" size="sm" disabled={isLoadingData} onClick={() => void refreshBackendData()}>
                  <RefreshCw className={`w-3.5 h-3.5 ${isLoadingData ? 'animate-spin' : ''}`} />
                  <span>Retry</span>
                </Button>
                <Button variant="secondary" size="sm" onClick={() => navigate('/login')}>
                  Sign In
                </Button>
              </div>
            </div>
          )}
          {children}
        </main>
      </div>
    </div>
  );
};
