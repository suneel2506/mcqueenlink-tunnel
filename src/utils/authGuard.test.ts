import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluateConsoleAccess, parseSafeNextPath } from './authGuard';

test('evaluateConsoleAccess allows public routes unconditionally', () => {
  const res = evaluateConsoleAccess({
    pathname: '/features',
    backendConfigured: true,
    isRestoringSession: false,
    authMode: 'anonymous',
    isAuthenticated: false,
  });
  assert.deepEqual(res, { action: 'allow' });
});

test('evaluateConsoleAccess shows loading while restoring refresh cookie session', () => {
  const res = evaluateConsoleAccess({
    pathname: '/app/tunnels',
    backendConfigured: true,
    isRestoringSession: true,
    authMode: 'anonymous',
    isAuthenticated: false,
  });
  assert.deepEqual(res, { action: 'loading' });
});

test('evaluateConsoleAccess grants access to authenticated live session and explicit demo mode', () => {
  assert.deepEqual(
    evaluateConsoleAccess({
      pathname: '/app/overview',
      backendConfigured: true,
      isRestoringSession: false,
      authMode: 'live',
      isAuthenticated: true,
    }),
    { action: 'allow' },
  );

  assert.deepEqual(
    evaluateConsoleAccess({
      pathname: '/app/connectors',
      backendConfigured: false,
      isRestoringSession: false,
      authMode: 'demo',
      isAuthenticated: false,
    }),
    { action: 'allow' },
  );
});

test('evaluateConsoleAccess redirects anonymous visitors on /app/* to /login with encoded next path', () => {
  assert.deepEqual(
    evaluateConsoleAccess({
      pathname: '/app/tunnels',
      backendConfigured: true,
      isRestoringSession: false,
      authMode: 'anonymous',
      isAuthenticated: false,
    }),
    { action: 'redirect', to: '/login?next=%2Fapp%2Ftunnels' },
  );

  assert.deepEqual(
    evaluateConsoleAccess({
      pathname: '/app',
      backendConfigured: false,
      isRestoringSession: false,
      authMode: 'anonymous',
      isAuthenticated: false,
    }),
    { action: 'redirect', to: '/login?next=%2Fapp%2Foverview' },
  );
});

test('parseSafeNextPath permits internal /app/* paths and blocks open redirects', () => {
  assert.equal(parseSafeNextPath('?next=%2Fapp%2Ftunnels'), '/app/tunnels');
  assert.equal(parseSafeNextPath('?next=/app/security'), '/app/security');
  assert.equal(parseSafeNextPath('?next=https://evil.example/phish'), '/app/overview');
  assert.equal(parseSafeNextPath('?next=//evil.example/app'), '/app/overview');
  assert.equal(parseSafeNextPath('?next=/login'), '/app/overview');
  assert.equal(parseSafeNextPath(''), '/app/overview');
});
