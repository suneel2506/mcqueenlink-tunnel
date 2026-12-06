import type { Organization, Role, TeamAssignableRole, User } from '../types';
import { isValidEmail } from './validators';

export const TEAM_ASSIGNABLE_ROLES: TeamAssignableRole[] = [
  'Organization Admin',
  'Developer',
  'Viewer',
];

export function isOrgAdmin(role: Role): boolean {
  return role === 'Organization Admin' || role === 'Super Admin';
}

export function canManageOrganization(role: Role): boolean {
  return isOrgAdmin(role);
}

export function isSafeAvatarUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return true;
  if (trimmed.length > 512) return false;
  try {
    const parsed = new URL(trimmed);
    return (parsed.protocol === 'https:' || parsed.protocol === 'http:') && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

export function validateOrganizationInput(input: {
  name: string;
  description?: string;
  avatarUrl?: string;
}): { valid: boolean; errors: Record<string, string> } {
  const errors: Record<string, string> = {};
  const name = input.name.trim();
  if (name.length < 2 || name.length > 80) {
    errors.name = 'Organization name must be between 2 and 80 characters.';
  }
  const desc = (input.description || '').trim();
  if (desc.length > 280) {
    errors.description = 'Description cannot exceed 280 characters.';
  }
  if (!isSafeAvatarUrl(input.avatarUrl || '')) {
    errors.avatarUrl = 'Logo URL must be a valid https:// or http:// image URL.';
  }
  return { valid: Object.keys(errors).length === 0, errors };
}

export function validateInvitationInput(input: {
  email: string;
  role: string;
}): { valid: boolean; errors: Record<string, string> } {
  const errors: Record<string, string> = {};
  if (!isValidEmail(input.email)) {
    errors.email = 'Enter a valid email address.';
  }
  if (input.role === 'Super Admin') {
    errors.role = 'Platform Super Admin cannot be assigned via organization invitations.';
  } else if (!TEAM_ASSIGNABLE_ROLES.includes(input.role as TeamAssignableRole)) {
    errors.role = 'Role must be Organization Admin, Developer, or Viewer.';
  }
  return { valid: Object.keys(errors).length === 0, errors };
}

export function canDeleteOrganization(
  org: Organization,
  currentUserId: string,
  role: Role,
): { allowed: boolean; reason?: string } {
  if (org.isPersonal) {
    return {
      allowed: false,
      reason: 'Personal workspaces are retained automatically and cannot be deleted.',
    };
  }
  const isOwner = Boolean(org.ownerUserId && org.ownerUserId === currentUserId);
  if (!isOwner && role !== 'Super Admin') {
    return {
      allowed: false,
      reason: 'Only the organization owner can permanently delete this organization.',
    };
  }
  return { allowed: true };
}

export function canTransferOwnership(
  org: Organization,
  currentUserId: string,
  role: Role,
): { allowed: boolean; reason?: string } {
  const isOwner = Boolean(org.ownerUserId && org.ownerUserId === currentUserId);
  if (!isOwner && role !== 'Super Admin') {
    return {
      allowed: false,
      reason: 'Only the current organization owner can transfer ownership.',
    };
  }
  return { allowed: true };
}

export function canChangeMemberRole(params: {
  actorId: string;
  actorRole: Role;
  target: User;
  org: Organization;
  activeAdminCount: number;
  nextRole?: Role;
}): { allowed: boolean; reason?: string } {
  const { actorId, actorRole, target, org, activeAdminCount, nextRole } = params;
  if (!isOrgAdmin(actorRole)) {
    return { allowed: false, reason: 'Only Organization Admins can modify member roles.' };
  }
  const targetUserId = target.userId || target.id;
  if (targetUserId === actorId) {
    return { allowed: false, reason: 'You cannot change your own organization role.' };
  }
  if (target.role === 'Super Admin' && actorRole !== 'Super Admin') {
    return { allowed: false, reason: 'Platform Super Admin memberships cannot be modified here.' };
  }
  if (nextRole === 'Super Admin') {
    return { allowed: false, reason: 'Super Admin cannot be assigned at the organization level.' };
  }
  const targetIsOwner = Boolean(target.isOwner || (org.ownerUserId && org.ownerUserId === targetUserId));
  if (targetIsOwner && nextRole && nextRole !== 'Organization Admin') {
    return { allowed: false, reason: 'Transfer organization ownership before changing the owner role.' };
  }
  if (isOrgAdmin(target.role) && nextRole && !isOrgAdmin(nextRole) && activeAdminCount <= 1) {
    return { allowed: false, reason: 'At least one active Organization Admin must remain.' };
  }
  return { allowed: true };
}

export function canRemoveMember(params: {
  actorId: string;
  actorRole: Role;
  target: User;
  org: Organization;
  activeAdminCount: number;
}): { allowed: boolean; reason?: string } {
  const { actorId, actorRole, target, org, activeAdminCount } = params;
  const targetUserId = target.userId || target.id;
  const isSelf = targetUserId === actorId;
  if (!isSelf && !isOrgAdmin(actorRole)) {
    return { allowed: false, reason: 'Only Organization Admins can remove other team members.' };
  }
  const targetIsOwner = Boolean(target.isOwner || (org.ownerUserId && org.ownerUserId === targetUserId));
  if (targetIsOwner) {
    return { allowed: false, reason: 'Transfer organization ownership before removing the owner.' };
  }
  if (target.role === 'Super Admin' && actorRole !== 'Super Admin') {
    return { allowed: false, reason: 'Platform Super Admin memberships cannot be removed here.' };
  }
  if (isOrgAdmin(target.role) && activeAdminCount <= 1) {
    return { allowed: false, reason: 'Cannot remove the last active Organization Admin.' };
  }
  return { allowed: true };
}

export function getOrgInitials(name: string): string {
  const parts = name
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (parts.length === 0) return 'MQ';
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return (parts[0][0] + parts[1][0]).toUpperCase();
}
