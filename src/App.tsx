import React, { useEffect } from 'react';
import { Loader2 } from 'lucide-react';
import { RouterProvider, useRouter } from './contexts/RouterContext';
import { ThemeProvider } from './contexts/ThemeContext';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { AppStateProvider, useAppState } from './contexts/AppStateContext';
import { DashboardLayout, PublicLayout } from './layouts/Layouts';
import { ToastViewport } from './components/ui/Primitives';
import { evaluateConsoleAccess } from './utils/authGuard';

// Public Pages
import { HomePage } from './pages/public/HomePage';
import { FeaturesPage } from './pages/public/FeaturesPage';
import { DocsPage } from './pages/public/DocsPage';
import {
  CommunityPage,
  DownloadsPage,
  HowItWorksPage,
  SecurityPublicPage,
} from './pages/public/PlatformInfoPages';
import { ContactPage, FairUsePolicyPage, StatusPage } from './pages/public/PricingStatusContactPages';
import {
  ForgotPasswordPage,
  LoginPage,
  RegisterPage,
  ResetPasswordPage,
  VerifyEmailPage,
} from './pages/public/AuthPages';

// Authenticated Console Pages
import { OverviewPage } from './pages/dashboard/OverviewPage';
import { TunnelsPage } from './pages/tunnels/TunnelsPage';
import { TunnelDetailsPage } from './pages/tunnels/TunnelDetailsPage';
import { ConnectorsPage } from './pages/connectors/ConnectorsPage';
import { ConnectorDetailsPage } from './pages/connectors/ConnectorDetailsPage';
import { DomainsPage } from './pages/domains/DomainsPage';
import { DomainDetailsPage } from './pages/domains/DomainDetailsPage';
import { DnsRecordsPage } from './pages/dns/DnsRecordsPage';
import { SecurityPage } from './pages/security/SecurityPage';
import { AnalyticsPage, LogsPage, TrafficPage } from './pages/analytics/AnalyticsAndLogsPages';
import { SystemHealthPage } from './pages/health/SystemHealthPage';
import { UsersPage } from './pages/users/UsersPage';
import {
  InvitationsPage,
  OrganizationOverviewPage,
  OrganizationSettingsPage,
} from './pages/organization/OrganizationPages';
import { ApiTokensPage, SettingsPage } from './pages/settings/ApiAndSettingsPages';

const ProtectedConsoleRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { pathname, navigate } = useRouter();
  const { backendConfigured, isRestoringSession, authMode, isAuthenticated } = useAuth();

  const decision = evaluateConsoleAccess({
    pathname,
    backendConfigured,
    isRestoringSession,
    authMode,
    isAuthenticated,
  });

  useEffect(() => {
    if (decision.action === 'redirect') {
      navigate(decision.to);
    }
  }, [decision, navigate]);

  if (decision.action === 'loading') {
    return (
      <PublicLayout>
        <div className="max-w-md mx-auto px-4 py-24 text-center space-y-3">
          <Loader2 className="w-6 h-6 animate-spin text-orange-500 mx-auto" aria-hidden="true" />
          <p className="text-sm font-medium text-slate-700 dark:text-slate-300">
            Restoring authenticated session...
          </p>
        </div>
      </PublicLayout>
    );
  }

  if (decision.action === 'redirect') {
    return null;
  }

  return <DashboardLayout>{children}</DashboardLayout>;
};

const AppRoutes: React.FC = () => {
  const { pathname, navigate } = useRouter();
  const { toasts, dismissToast } = useAppState();

  const renderContent = () => {
    // Authenticated console routes (protected via ProtectedConsoleRoute)
    if (pathname.startsWith('/app') || pathname === '/invitations/accept') {
      const tunnelDetailMatch = pathname.match(/^\/app\/tunnels\/([^/]+)$/);
      const connectorDetailMatch = pathname.match(/^\/app\/connectors\/([^/]+)$/);
      const domainDetailMatch = pathname.match(/^\/app\/domains\/([^/]+)$/);
      let inner: React.ReactNode;

      if (tunnelDetailMatch) {
        inner = <TunnelDetailsPage tunnelId={decodeURIComponent(tunnelDetailMatch[1])} />;
      } else if (connectorDetailMatch) {
        inner = (
          <ConnectorDetailsPage
            connectorId={decodeURIComponent(connectorDetailMatch[1])}
            onNavigate={navigate}
          />
        );
      } else if (domainDetailMatch) {
        inner = <DomainDetailsPage domainId={decodeURIComponent(domainDetailMatch[1])} />;
      } else {
        switch (pathname) {
          case '/app':
          case '/app/overview':
            inner = <OverviewPage />;
            break;
          case '/app/tunnels':
            inner = <TunnelsPage />;
            break;
          case '/app/connectors':
            inner = <ConnectorsPage onNavigate={navigate} />;
            break;
          case '/app/domains':
            inner = <DomainsPage />;
            break;
          case '/app/dns':
            inner = <DnsRecordsPage />;
            break;
          case '/app/traffic':
            inner = <TrafficPage />;
            break;
          case '/app/security':
            inner = <SecurityPage key="security-route" initialTab="overview" />;
            break;
          case '/app/sessions':
            inner = <SecurityPage key="sessions-route" initialTab="sessions" />;
            break;
          case '/app/analytics':
            inner = <AnalyticsPage />;
            break;
          case '/app/logs':
            inner = <LogsPage />;
            break;
          case '/app/health':
            inner = <SystemHealthPage />;
            break;
          case '/app/organization':
            inner = <OrganizationOverviewPage />;
            break;
          case '/app/organization/settings':
            inner = <OrganizationSettingsPage />;
            break;
          case '/app/users':
          case '/app/members':
            inner = <UsersPage />;
            break;
          case '/app/invitations':
          case '/invitations/accept':
            inner = <InvitationsPage />;
            break;
          case '/app/api-tokens':
            inner = <ApiTokensPage />;
            break;
          case '/app/settings':
            inner = <SettingsPage />;
            break;
          default:
            inner = <OverviewPage />;
        }
      }

      return <ProtectedConsoleRoute>{inner}</ProtectedConsoleRoute>;
    }

    // Public website & authentication routes
    let publicInner: React.ReactNode;
    switch (pathname) {
      case '/':
        publicInner = <HomePage />;
        break;
      case '/features':
        publicInner = <FeaturesPage />;
        break;
      case '/how-it-works':
        publicInner = <HowItWorksPage />;
        break;
      case '/downloads':
        publicInner = <DownloadsPage />;
        break;
      case '/security':
        publicInner = <SecurityPublicPage />;
        break;
      case '/community':
        publicInner = <CommunityPage />;
        break;
      case '/docs':
        publicInner = <DocsPage />;
        break;
      case '/fair-use':
      case '/pricing':
        publicInner = <FairUsePolicyPage />;
        break;
      case '/status':
        publicInner = <StatusPage />;
        break;
      case '/contact':
        publicInner = <ContactPage />;
        break;
      case '/login':
        publicInner = <LoginPage />;
        break;
      case '/register':
        publicInner = <RegisterPage />;
        break;
      case '/forgot-password':
        publicInner = <ForgotPasswordPage />;
        break;
      case '/reset-password':
        publicInner = <ResetPasswordPage />;
        break;
      case '/verify-email':
        publicInner = <VerifyEmailPage />;
        break;
      default:
        publicInner = <HomePage />;
    }

    return <PublicLayout>{publicInner}</PublicLayout>;
  };

  return (
    <>
      {renderContent()}
      <ToastViewport toasts={toasts} onDismiss={dismissToast} />
    </>
  );
};

export default function App() {
  return (
    <ThemeProvider>
      <RouterProvider>
        <AuthProvider>
          <AppStateProvider>
            <AppRoutes />
          </AppStateProvider>
        </AuthProvider>
      </RouterProvider>
    </ThemeProvider>
  );
}
