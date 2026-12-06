import type { AuthMode } from '../types';

export interface RouteAccessContext {
  pathname: string;
  backendConfigured: boolean;
  isRestoringSession: boolean;
  authMode: AuthMode;
  isAuthenticated: boolean;
}

export type RouteAccessDecision =
  | { action: 'allow' }
  | { action: 'loading' }
  | { action: 'redirect'; to: string };

/**
 * Pure protected-route evaluator for `/app/*` routes.
 *
 * Rules:
 * - While restoring a live backend refresh-cookie session, show a clean loading view.
 * - Authenticated live sessions always gain access.
 * - Explicit demo mode (`authMode === 'demo'`) grants console access ONLY as clearly labeled offline preview.
 * - When the live Go backend is configured (`backendConfigured === true`) and the caller is anonymous,
 *   redirect to `/login?next=<pathname>` so unauthenticated visitors never bypass authentication.
 * - When no backend URL is configured (`backendConfigured === false`) and the user has not explicitly
 *   signed out (`authMode !== 'anonymous'`), demo preview is allowed.
 */
export function evaluateConsoleAccess(ctx: RouteAccessContext): RouteAccessDecision {
  if (!ctx.pathname.startsWith('/app')) {
    return { action: 'allow' };
  }

  if (ctx.isRestoringSession) {
    return { action: 'loading' };
  }

  if (ctx.isAuthenticated && ctx.authMode === 'live') {
    return { action: 'allow' };
  }

  if (ctx.authMode === 'demo') {
    return { action: 'allow' };
  }

  const nextPath = ctx.pathname === '/app' ? '/app/overview' : ctx.pathname;
  return {
    action: 'redirect',
    to: `/login?next=${encodeURIComponent(nextPath)}`,
  };
}

/**
 * Extracts a safe internal redirect path from a query string (`?next=/app/...`).
 * Rejects protocol-relative URLs, external origins, or non-app paths to prevent open redirects.
 */
export function parseSafeNextPath(search: string, fallback = '/app/overview'): string {
  try {
    const params = new URLSearchParams(search);
    const raw = (params.get('next') || '').trim();
    if (!raw) return fallback;
    if (!raw.startsWith('/app') || raw.startsWith('//') || raw.includes('://')) {
      return fallback;
    }
    return raw;
  } catch {
    return fallback;
  }
}
