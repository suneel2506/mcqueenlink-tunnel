import test from 'node:test';
import assert from 'node:assert/strict';
import {
  TEAM_ASSIGNABLE_ROLES,
  canChangeMemberRole,
  canDeleteOrganization,
  canManageOrganization,
  canRemoveMember,
  canTransferOwnership,
  getOrgInitials,
  isOrgAdmin,
  isSafeAvatarUrl,
  validateInvitationInput,
  validateOrganizationInput,
} from './orgPermissions.ts';
import type { Organization, User } from '../types';

const personalOrg: Organization = {
  id: 'org_personal_1',
  name: "Alex's Workspace",
  slug: 'alex-workspace',
  description: 'Personal workspace',
  avatarUrl: '',
  isPersonal: true,
  ownerUserId: 'usr_owner',
  plan: 'Free Public Platform',
  region: 'debian-primary',
  status: 'Active',
  createdAt: '2026-06-01',
  memberCount: 1,
};

const teamOrg: Organization = {
  id: 'org_team_1',
  name: 'Platform Engineering',
  slug: 'platform-engineering',
  description: 'Shared team workspace',
  avatarUrl: 'https://cdn.example.org/logo.png',
  isPersonal: false,
  ownerUserId: 'usr_owner',
  plan: 'Free Public Platform',
  region: 'debian-primary',
  status: 'Active',
  createdAt: '2026-06-01',
  memberCount: 3,
};

const ownerUser: User = {
  id: 'usr_owner',
  userId: 'usr_owner',
  name: 'Alex Owner',
  email: 'alex@example.org',
  role: 'Organization Admin',
  status: 'Active',
  mfaEnabled: true,
  isOwner: true,
  organizationId: 'org_team_1',
  joinedAt: '2026-06-01',
  lastActive: 'Just now',
};

const secondAdmin: User = {
  id: 'usr_admin_2',
  userId: 'usr_admin_2',
  name: 'Maya Admin',
  email: 'maya@example.org',
  role: 'Organization Admin',
  status: 'Active',
  mfaEnabled: false,
  isOwner: false,
  organizationId: 'org_team_1',
  joinedAt: '2026-06-02',
  lastActive: '5m ago',
};

const developerUser: User = {
  id: 'usr_dev_1',
  userId: 'usr_dev_1',
  name: 'Devon Dev',
  email: 'devon@example.org',
  role: 'Developer',
  status: 'Active',
  mfaEnabled: false,
  isOwner: false,
  organizationId: 'org_team_1',
  joinedAt: '2026-06-03',
  lastActive: '12m ago',
};

const superAdminMember: User = {
  id: 'usr_super',
  userId: 'usr_super',
  name: 'Platform Super',
  email: 'root@example.org',
  role: 'Super Admin',
  status: 'Active',
  mfaEnabled: true,
  isOwner: false,
  organizationId: 'org_team_1',
  joinedAt: '2026-06-01',
  lastActive: '1h ago',
};

test('TEAM_ASSIGNABLE_ROLES exposes only org-scoped roles and never Super Admin', () => {
  assert.deepEqual(TEAM_ASSIGNABLE_ROLES, ['Organization Admin', 'Developer', 'Viewer']);
  assert.equal(isOrgAdmin('Organization Admin'), true);
  assert.equal(isOrgAdmin('Super Admin'), true);
  assert.equal(isOrgAdmin('Developer'), false);
  assert.equal(canManageOrganization('Viewer'), false);
});

test('isSafeAvatarUrl accepts empty/http/https URLs and rejects javascript:, data:, malformed, and overly long URLs', () => {
  assert.equal(isSafeAvatarUrl(''), true);
  assert.equal(isSafeAvatarUrl('   '), true);
  assert.equal(isSafeAvatarUrl('https://assets.example.org/org-logo.png'), true);
  assert.equal(isSafeAvatarUrl('http://127.0.0.1:9000/logo.svg'), true);

  assert.equal(isSafeAvatarUrl('javascript:alert(1)'), false);
  assert.equal(isSafeAvatarUrl('JAVASCRIPT:void(0)'), false);
  assert.equal(isSafeAvatarUrl('data:image/svg+xml;base64,PHN2Zz4='), false);
  assert.equal(isSafeAvatarUrl('file:///etc/passwd'), false);
  assert.equal(isSafeAvatarUrl('not-a-url'), false);
  assert.equal(isSafeAvatarUrl(`https://example.org/${'a'.repeat(512)}`), false);
});

test('validateOrganizationInput enforces name length, description cap, and safe avatarUrl', () => {
  assert.equal(
    validateOrganizationInput({
      name: 'Edge Labs',
      description: 'Shared staging tunnels',
      avatarUrl: 'https://example.org/avatar.png',
    }).valid,
    true,
  );

  const invalid = validateOrganizationInput({
    name: 'A',
    description: 'x'.repeat(281),
    avatarUrl: 'javascript:alert(1)',
  });
  assert.equal(invalid.valid, false);
  assert.ok(invalid.errors.name);
  assert.ok(invalid.errors.description);
  assert.ok(invalid.errors.avatarUrl);
});

test('validateInvitationInput accepts org roles and blocks Super Admin or invalid email', () => {
  assert.equal(validateInvitationInput({ email: 'teammate@example.org', role: 'Developer' }).valid, true);
  assert.equal(validateInvitationInput({ email: 'admin@example.org', role: 'Organization Admin' }).valid, true);
  assert.equal(validateInvitationInput({ email: 'reader@example.org', role: 'Viewer' }).valid, true);

  const superAdminAttempt = validateInvitationInput({ email: 'bad@example.org', role: 'Super Admin' });
  assert.equal(superAdminAttempt.valid, false);
  assert.match(superAdminAttempt.errors.role, /Super Admin/);

  const badEmail = validateInvitationInput({ email: 'not-an-email', role: 'Viewer' });
  assert.equal(badEmail.valid, false);
  assert.ok(badEmail.errors.email);
});

test('canDeleteOrganization protects personal workspaces and restricts team deletion to owner or Super Admin', () => {
  const personalAttempt = canDeleteOrganization(personalOrg, 'usr_owner', 'Organization Admin');
  assert.equal(personalAttempt.allowed, false);
  assert.match(personalAttempt.reason || '', /Personal workspaces/);

  const nonOwnerAdmin = canDeleteOrganization(teamOrg, 'usr_admin_2', 'Organization Admin');
  assert.equal(nonOwnerAdmin.allowed, false);

  const ownerAllowed = canDeleteOrganization(teamOrg, 'usr_owner', 'Organization Admin');
  assert.equal(ownerAllowed.allowed, true);

  const superAdminAllowed = canDeleteOrganization(teamOrg, 'usr_super', 'Super Admin');
  assert.equal(superAdminAllowed.allowed, true);
});

test('canTransferOwnership allows only organization owner or Platform Super Admin', () => {
  assert.equal(canTransferOwnership(teamOrg, 'usr_owner', 'Organization Admin').allowed, true);
  assert.equal(canTransferOwnership(teamOrg, 'usr_super', 'Super Admin').allowed, true);
  assert.equal(canTransferOwnership(teamOrg, 'usr_admin_2', 'Organization Admin').allowed, false);
  assert.equal(canTransferOwnership(teamOrg, 'usr_dev_1', 'Developer').allowed, false);
});

test('canChangeMemberRole enforces RBAC, self-change block, Super Admin block, owner lock, and last-admin guard', () => {
  // Non-admin actor blocked
  assert.equal(
    canChangeMemberRole({
      actorId: 'usr_dev_1',
      actorRole: 'Developer',
      target: secondAdmin,
      org: teamOrg,
      activeAdminCount: 2,
      nextRole: 'Viewer',
    }).allowed,
    false,
  );

  // Self role change blocked
  const selfRes = canChangeMemberRole({
    actorId: 'usr_admin_2',
    actorRole: 'Organization Admin',
    target: secondAdmin,
    org: teamOrg,
    activeAdminCount: 2,
    nextRole: 'Developer',
  });
  assert.equal(selfRes.allowed, false);
  assert.match(selfRes.reason || '', /your own/);

  // Super Admin assignment blocked
  const escalate = canChangeMemberRole({
    actorId: 'usr_owner',
    actorRole: 'Organization Admin',
    target: developerUser,
    org: teamOrg,
    activeAdminCount: 2,
    nextRole: 'Super Admin',
  });
  assert.equal(escalate.allowed, false);

  // Org admin cannot modify Platform Super Admin member
  assert.equal(
    canChangeMemberRole({
      actorId: 'usr_owner',
      actorRole: 'Organization Admin',
      target: superAdminMember,
      org: teamOrg,
      activeAdminCount: 2,
      nextRole: 'Viewer',
    }).allowed,
    false,
  );

  // Cannot demote owner before transfer
  assert.equal(
    canChangeMemberRole({
      actorId: 'usr_admin_2',
      actorRole: 'Organization Admin',
      target: ownerUser,
      org: teamOrg,
      activeAdminCount: 2,
      nextRole: 'Developer',
    }).allowed,
    false,
  );

  // Cannot demote last active admin
  assert.equal(
    canChangeMemberRole({
      actorId: 'usr_super',
      actorRole: 'Super Admin',
      target: secondAdmin,
      org: teamOrg,
      activeAdminCount: 1,
      nextRole: 'Viewer',
    }).allowed,
    false,
  );

  // Valid admin change of another non-owner member succeeds
  assert.equal(
    canChangeMemberRole({
      actorId: 'usr_owner',
      actorRole: 'Organization Admin',
      target: developerUser,
      org: teamOrg,
      activeAdminCount: 2,
      nextRole: 'Organization Admin',
    }).allowed,
    true,
  );
});

test('canRemoveMember blocks owner & last-admin removal while allowing regular member removal and voluntary self-leave', () => {
  // Cannot remove owner
  assert.equal(
    canRemoveMember({
      actorId: 'usr_admin_2',
      actorRole: 'Organization Admin',
      target: ownerUser,
      org: teamOrg,
      activeAdminCount: 2,
    }).allowed,
    false,
  );

  // Cannot remove last active admin
  assert.equal(
    canRemoveMember({
      actorId: 'usr_super',
      actorRole: 'Super Admin',
      target: secondAdmin,
      org: teamOrg,
      activeAdminCount: 1,
    }).allowed,
    false,
  );

  // Developer cannot remove someone else
  assert.equal(
    canRemoveMember({
      actorId: 'usr_dev_1',
      actorRole: 'Developer',
      target: secondAdmin,
      org: teamOrg,
      activeAdminCount: 2,
    }).allowed,
    false,
  );

  // Developer can voluntarily leave
  assert.equal(
    canRemoveMember({
      actorId: 'usr_dev_1',
      actorRole: 'Developer',
      target: developerUser,
      org: teamOrg,
      activeAdminCount: 2,
    }).allowed,
    true,
  );

  // Admin can remove regular member
  assert.equal(
    canRemoveMember({
      actorId: 'usr_owner',
      actorRole: 'Organization Admin',
      target: developerUser,
      org: teamOrg,
      activeAdminCount: 2,
    }).allowed,
    true,
  );
});

test('getOrgInitials derives crisp 2-letter uppercase initials', () => {
  assert.equal(getOrgInitials('McQueenLink Homelab'), 'MH');
  assert.equal(getOrgInitials('Edge'), 'ED');
  assert.equal(getOrgInitials('   '), 'MQ');
});
