package services

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/auth"
	"github.com/mcqueenlink/tunnel/backend/internal/config"
	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
)

const defaultInvitationTTL = 7 * 24 * time.Hour

// OrganizationService enforces multi-tenant organization, team membership,
// ownership transfer, RBAC, and hashed single-use invitation business logic.
type OrganizationService struct {
	store   repositories.Store
	cfg     config.Config
	logger  *slog.Logger
	nowFunc func() time.Time
}

// NewOrganizationService constructs an OrganizationService bound to Store and Config.
func NewOrganizationService(store repositories.Store, cfg config.Config, logger *slog.Logger) *OrganizationService {
	if logger == nil {
		logger = slog.Default()
	}
	return &OrganizationService{
		store:   store,
		cfg:     cfg,
		logger:  logger,
		nowFunc: func() time.Time { return time.Now().UTC() },
	}
}

// SetClock overrides the time source for deterministic expiry tests.
func (s *OrganizationService) SetClock(fn func() time.Time) {
	if fn != nil {
		s.nowFunc = fn
	}
}

func (s *OrganizationService) now() time.Time {
	return s.nowFunc().UTC()
}

func (s *OrganizationService) isDevOrTest() bool {
	return s.cfg.AppEnv == "development" || s.cfg.AppEnv == "test"
}

// authorizeOrgAccess verifies server-side membership and returns the caller's effective role in orgID.
// Never trusts client-supplied roles or organization headers without verifying database membership.
func (s *OrganizationService) authorizeOrgAccess(ctx context.Context, principal models.Principal, orgID string) (string, *apperrors.AppError) {
	orgID = strings.TrimSpace(orgID)
	if orgID == "" {
		return "", apperrors.BadRequest("INVALID_ORGANIZATION_ID", "Organization ID is required.", "id")
	}

	// API tokens pinned to a single organization cannot cross into other organizations.
	if principal.AuthMethod == "api-token" && len(principal.AllowedOrgIDs) > 0 {
		pinned := false
		for _, allowed := range principal.AllowedOrgIDs {
			if allowed == orgID {
				pinned = true
				break
			}
		}
		if !pinned {
			return "", apperrors.Forbidden("API token is not authorized for the requested organization.")
		}
	}

	belongs, role, err := s.store.UserBelongsToOrganization(ctx, principal.UserID, orgID)
	if err != nil {
		return "", apperrors.Internal("Failed to verify organization membership.", err)
	}
	if !belongs {
		return "", apperrors.Forbidden("You do not have access to this organization.")
	}
	return role, nil
}

func isOrgAdminRole(role string) bool {
	return role == "Organization Admin" || role == "Super Admin"
}

// CreateOrganization creates a new free team organization owned by the authenticated user.
func (s *OrganizationService) CreateOrganization(ctx context.Context, principal models.Principal, req models.CreateOrganizationRequest, reqID, sourceIP string) (*models.Organization, *apperrors.AppError) {
	if principal.AuthMethod == "api-token" {
		return nil, apperrors.Forbidden("Organization creation requires an interactive user session.")
	}

	name, err := models.ValidateOrganizationName(req.Name)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "name")
	}
	description, err := models.ValidateOrganizationDescription(req.Description)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "description")
	}
	avatarURL, err := models.ValidateAvatarURL(req.AvatarURL)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "avatarUrl")
	}
	region := models.ValidateOrgRegion(req.Region)

	now := s.now()
	orgID := newAuthID("org")
	slug := models.SlugifyWorkspace(name) + "-" + randomHex(3)

	org := models.Organization{
		ID:          orgID,
		Name:        name,
		Slug:        slug,
		Description: description,
		AvatarURL:   avatarURL,
		Plan:        "Free Public Platform",
		Region:      region,
		Status:      "Active",
		IsPersonal:  false,
		OwnerUserID: principal.UserID,
		CallerRole:  "Organization Admin",
		CreatedAt:   now.Format(time.RFC3339),
		MemberCount: 1,
	}

	created, err := s.store.CreateOrganization(ctx, org, principal.UserID, "Organization Admin")
	if err != nil {
		if errors.Is(err, repositories.ErrConflict) {
			return nil, apperrors.Conflict("An organization with this slug already exists. Please retry.", "name")
		}
		return nil, apperrors.Internal("Failed to create organization.", err)
	}

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             newAuthID("aud"),
		OrganizationID: created.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      "Organization Admin",
		Action:         "organization.created",
		Target:         created.ID,
		CorrelationID:  reqID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"name":   created.Name,
			"slug":   created.Slug,
			"region": created.Region,
		},
		CreatedAt: now,
	})
	_ = s.store.CreateLogEntry(ctx, models.SanitizeLogEntry(models.LogEntry{
		ID:             newAuthID("log"),
		OrganizationID: created.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		SourceIP:       sourceIP,
		Category:       models.LogCategoryOrganization,
		Action:         "organization.created",
		Timestamp:      now.Format(time.RFC3339),
		Level:          "INFO",
		Component:      "org-service",
		CorrelationID:  reqID,
		Message:        fmt.Sprintf("Organization %s (%s) created by %s.", created.Name, created.Slug, principal.Email),
	}))

	s.logger.Info("organization_created",
		slog.String("request_id", reqID),
		slog.String("organization_id", created.ID),
		slog.String("actor_id", principal.UserID),
	)

	return created, nil
}

// GetOrganizationDetail returns organization metadata, live counts, owner details, and recent audit events.
func (s *OrganizationService) GetOrganizationDetail(ctx context.Context, principal models.Principal, orgID string) (*models.OrganizationDetail, *apperrors.AppError) {
	role, appErr := s.authorizeOrgAccess(ctx, principal, orgID)
	if appErr != nil {
		return nil, appErr
	}

	org, err := s.store.GetOrganization(ctx, orgID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Organization not found.")
		}
		return nil, apperrors.Internal("Failed to load organization.", err)
	}
	org.CallerRole = role

	tunnels, connectors, domains, pendingInvites, err := s.store.GetOrganizationDetailCounts(ctx, orgID)
	if err != nil {
		return nil, apperrors.Internal("Failed to load organization summary counts.", err)
	}

	detail := &models.OrganizationDetail{
		Organization:   *org,
		TunnelCount:    tunnels,
		ConnectorCount: connectors,
		DomainCount:    domains,
		PendingInvites: pendingInvites,
	}

	if org.OwnerUserID != "" {
		if owner, uErr := s.store.FindUserByID(ctx, org.OwnerUserID); uErr == nil && owner != nil {
			detail.OwnerName = owner.Name
			detail.OwnerEmail = owner.Email
		}
	}

	if events, aErr := s.store.ListRecentAuditEvents(ctx, orgID, 8); aErr == nil {
		detail.RecentAuditEvents = events
	}

	return detail, nil
}

// UpdateOrganization modifies organization profile fields. Requires Organization Admin or Super Admin.
func (s *OrganizationService) UpdateOrganization(ctx context.Context, principal models.Principal, orgID string, req models.UpdateOrganizationRequest, reqID, sourceIP string) (*models.Organization, *apperrors.AppError) {
	role, appErr := s.authorizeOrgAccess(ctx, principal, orgID)
	if appErr != nil {
		return nil, appErr
	}
	if !isOrgAdminRole(role) {
		return nil, apperrors.Forbidden("Only Organization Admins can update organization settings.")
	}

	cleaned := models.UpdateOrganizationRequest{}
	changedFields := make([]string, 0, 4)

	if req.Name != nil {
		v, err := models.ValidateOrganizationName(*req.Name)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "name")
		}
		cleaned.Name = &v
		changedFields = append(changedFields, "name")
	}
	if req.Description != nil {
		v, err := models.ValidateOrganizationDescription(*req.Description)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "description")
		}
		cleaned.Description = &v
		changedFields = append(changedFields, "description")
	}
	if req.AvatarURL != nil {
		v, err := models.ValidateAvatarURL(*req.AvatarURL)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "avatarUrl")
		}
		cleaned.AvatarURL = &v
		changedFields = append(changedFields, "avatarUrl")
	}
	if req.Region != nil {
		v := models.ValidateOrgRegion(*req.Region)
		cleaned.Region = &v
		changedFields = append(changedFields, "region")
	}

	if len(changedFields) == 0 {
		return nil, apperrors.BadRequest("EMPTY_UPDATE", "Provide at least one field to update.", "")
	}

	updated, err := s.store.UpdateOrganization(ctx, orgID, cleaned)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Organization not found.")
		}
		return nil, apperrors.Internal("Failed to update organization.", err)
	}
	updated.CallerRole = role

	orgNow := s.now()
	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             newAuthID("aud"),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      role,
		Action:         "organization.updated",
		Target:         orgID,
		CorrelationID:  reqID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"changedFields": changedFields,
		},
		CreatedAt: orgNow,
	})
	_ = s.store.CreateLogEntry(ctx, models.SanitizeLogEntry(models.LogEntry{
		ID:             newAuthID("log"),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		SourceIP:       sourceIP,
		Category:       models.LogCategoryOrganization,
		Action:         "organization.updated",
		Timestamp:      orgNow.Format(time.RFC3339),
		Level:          "INFO",
		Component:      "org-service",
		CorrelationID:  reqID,
		Message:        fmt.Sprintf("Organization settings updated (%s) by %s.", strings.Join(changedFields, ", "), principal.Email),
	}))

	return updated, nil
}

// DeleteOrganization permanently deletes a non-personal organization.
// Restricted to the Organization Owner or Platform Super Admin, and blocks deleting personal workspaces.
func (s *OrganizationService) DeleteOrganization(ctx context.Context, principal models.Principal, orgID string, req models.DeleteOrganizationRequest, reqID, sourceIP string) *apperrors.AppError {
	role, appErr := s.authorizeOrgAccess(ctx, principal, orgID)
	if appErr != nil {
		return appErr
	}

	org, err := s.store.GetOrganization(ctx, orgID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Organization not found.")
		}
		return apperrors.Internal("Failed to load organization.", err)
	}

	if org.IsPersonal {
		return apperrors.BadRequest("PERSONAL_WORKSPACE_PROTECTED", "Your personal workspace cannot be deleted.", "id")
	}

	isOwner := org.OwnerUserID != "" && org.OwnerUserID == principal.UserID
	if !isOwner && role != "Super Admin" {
		return apperrors.Forbidden("Only the organization owner can delete this organization.")
	}

	if strings.TrimSpace(req.ConfirmName) != "" && !strings.EqualFold(strings.TrimSpace(req.ConfirmName), org.Name) {
		return apperrors.Validation("Confirmation name does not match the organization name.", "confirmName")
	}
	if strings.TrimSpace(req.ConfirmSlug) != "" && !strings.EqualFold(strings.TrimSpace(req.ConfirmSlug), org.Slug) {
		return apperrors.Validation("Confirmation slug does not match the organization slug.", "confirmSlug")
	}

	// Write audit log prior to deletion (in PostgreSQL, org-scoped audit rows cascade with org deletion;
	// structured logs also retain the deletion record safely).
	s.logger.Info("organization_deleted",
		slog.String("request_id", reqID),
		slog.String("organization_id", orgID),
		slog.String("organization_slug", org.Slug),
		slog.String("actor_id", principal.UserID),
	)

	if err := s.store.DeleteOrganization(ctx, orgID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Organization not found.")
		}
		return apperrors.Internal("Failed to delete organization.", err)
	}
	return nil
}

// TransferOwnership transfers organization ownership to another active member and promotes them to Organization Admin.
func (s *OrganizationService) TransferOwnership(ctx context.Context, principal models.Principal, orgID string, req models.TransferOwnershipRequest, reqID, sourceIP string) (*models.Organization, *apperrors.AppError) {
	role, appErr := s.authorizeOrgAccess(ctx, principal, orgID)
	if appErr != nil {
		return nil, appErr
	}

	org, err := s.store.GetOrganization(ctx, orgID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Organization not found.")
		}
		return nil, apperrors.Internal("Failed to load organization.", err)
	}

	isOwner := org.OwnerUserID != "" && org.OwnerUserID == principal.UserID
	if !isOwner && role != "Super Admin" {
		return nil, apperrors.Forbidden("Only the current organization owner can transfer ownership.")
	}

	targetUserID := strings.TrimSpace(req.TargetUserID)
	if targetUserID == "" {
		return nil, apperrors.Validation("Select a target team member to receive ownership.", "targetUserId")
	}
	if targetUserID == org.OwnerUserID {
		return nil, apperrors.Validation("Selected member is already the organization owner.", "targetUserId")
	}

	targetMember, err := s.store.GetOrganizationMember(ctx, orgID, targetUserID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Target user is not a member of this organization.")
		}
		return nil, apperrors.Internal("Failed to verify target member.", err)
	}
	if targetMember.Status != "Active" {
		return nil, apperrors.Validation("Ownership can only be transferred to an active organization member.", "targetUserId")
	}

	updated, err := s.store.TransferOrganizationOwnership(ctx, orgID, targetUserID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Target member or organization not found.")
		}
		return nil, apperrors.Internal("Failed to transfer organization ownership.", err)
	}
	updated.CallerRole = role

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             newAuthID("aud"),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      role,
		Action:         "organization.ownership_transferred",
		Target:         targetUserID,
		CorrelationID:  reqID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"previousOwnerUserId": org.OwnerUserID,
			"newOwnerUserId":      targetUserID,
			"newOwnerEmail":       targetMember.Email,
		},
		CreatedAt: s.now(),
	})

	return updated, nil
}

// ListMembers lists all members of orgID for any authenticated member of orgID.
func (s *OrganizationService) ListMembers(ctx context.Context, principal models.Principal, orgID string) ([]models.OrganizationMember, *apperrors.AppError) {
	if _, appErr := s.authorizeOrgAccess(ctx, principal, orgID); appErr != nil {
		return nil, appErr
	}
	members, err := s.store.ListOrganizationMembers(ctx, orgID)
	if err != nil {
		return nil, apperrors.Internal("Failed to load organization members.", err)
	}
	return members, nil
}

// UpdateMemberRole changes a member's organization role with strict privilege-escalation protections.
func (s *OrganizationService) UpdateMemberRole(ctx context.Context, principal models.Principal, orgID, targetUserID string, req models.UpdateMemberRoleRequest, reqID, sourceIP string) (*models.OrganizationMember, *apperrors.AppError) {
	role, appErr := s.authorizeOrgAccess(ctx, principal, orgID)
	if appErr != nil {
		return nil, appErr
	}
	if !isOrgAdminRole(role) {
		return nil, apperrors.Forbidden("Only Organization Admins can manage member roles.")
	}

	targetUserID = strings.TrimSpace(targetUserID)
	if targetUserID == "" {
		return nil, apperrors.BadRequest("INVALID_USER_ID", "Target user ID is required.", "userId")
	}

	// Block self-role modification to prevent privilege escalation or accidental admin lockout.
	if targetUserID == principal.UserID {
		return nil, apperrors.Forbidden("You cannot modify your own organization role.")
	}

	// Strictly disallow Super Admin assignment via organization endpoints.
	newRole, err := models.ValidateTeamRole(req.Role)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "role")
	}

	org, err := s.store.GetOrganization(ctx, orgID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Organization not found.")
		}
		return nil, apperrors.Internal("Failed to load organization.", err)
	}

	target, err := s.store.GetOrganizationMember(ctx, orgID, targetUserID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Member not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to load target member.", err)
	}

	// Platform Super Admin accounts cannot be altered by non-Super-Admin org admins.
	if target.Role == "Super Admin" && role != "Super Admin" {
		return nil, apperrors.Forbidden("Platform Super Admin memberships cannot be altered by organization admins.")
	}

	// Protect organization owner from being demoted before ownership transfer.
	if org.OwnerUserID != "" && targetUserID == org.OwnerUserID && newRole != "Organization Admin" {
		return nil, apperrors.Conflict("Transfer organization ownership before changing the owner's role.", "role")
	}

	// Protect against demoting the last active Organization Admin.
	if isOrgAdminRole(target.Role) && !isOrgAdminRole(newRole) {
		adminCount, cErr := s.store.CountOrganizationAdmins(ctx, orgID)
		if cErr != nil {
			return nil, apperrors.Internal("Failed to verify organization admin count.", cErr)
		}
		if adminCount <= 1 {
			return nil, apperrors.Conflict("At least one active Organization Admin must remain in the organization.", "role")
		}
	}

	updated, err := s.store.UpdateOrganizationMemberRole(ctx, orgID, targetUserID, newRole)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Member not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to update member role.", err)
	}

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             newAuthID("aud"),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      role,
		Action:         "member.role_updated",
		Target:         targetUserID,
		CorrelationID:  reqID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"targetEmail":  target.Email,
			"previousRole": target.Role,
			"newRole":      newRole,
		},
		CreatedAt: s.now(),
	})

	return updated, nil
}

// RemoveMember removes a member from orgID (or lets a non-owner member leave voluntarily).
// Prevents removing the organization owner or the last active Organization Admin.
func (s *OrganizationService) RemoveMember(ctx context.Context, principal models.Principal, orgID, targetUserID, reqID, sourceIP string) *apperrors.AppError {
	role, appErr := s.authorizeOrgAccess(ctx, principal, orgID)
	if appErr != nil {
		return appErr
	}

	targetUserID = strings.TrimSpace(targetUserID)
	if targetUserID == "" {
		return apperrors.BadRequest("INVALID_USER_ID", "Target user ID is required.", "userId")
	}

	isSelfLeave := targetUserID == principal.UserID
	if !isSelfLeave && !isOrgAdminRole(role) {
		return apperrors.Forbidden("Only Organization Admins can remove other team members.")
	}

	org, err := s.store.GetOrganization(ctx, orgID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Organization not found.")
		}
		return apperrors.Internal("Failed to load organization.", err)
	}

	if org.OwnerUserID != "" && targetUserID == org.OwnerUserID {
		return apperrors.Conflict("Transfer organization ownership before removing the organization owner.", "userId")
	}

	target, err := s.store.GetOrganizationMember(ctx, orgID, targetUserID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Member not found in this organization.")
		}
		return apperrors.Internal("Failed to load target member.", err)
	}

	if target.Role == "Super Admin" && role != "Super Admin" {
		return apperrors.Forbidden("Platform Super Admin memberships cannot be removed by organization admins.")
	}

	if isOrgAdminRole(target.Role) {
		adminCount, cErr := s.store.CountOrganizationAdmins(ctx, orgID)
		if cErr != nil {
			return apperrors.Internal("Failed to verify organization admin count.", cErr)
		}
		if adminCount <= 1 {
			return apperrors.Conflict("Cannot remove the last active Organization Admin.", "userId")
		}
	}

	if err := s.store.RemoveOrganizationMember(ctx, orgID, targetUserID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Member not found in this organization.")
		}
		return apperrors.Internal("Failed to remove organization member.", err)
	}

	action := "member.removed"
	if isSelfLeave {
		action = "member.left"
	}
	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             newAuthID("aud"),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      role,
		Action:         action,
		Target:         targetUserID,
		CorrelationID:  reqID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"targetEmail": target.Email,
			"targetRole":  target.Role,
		},
		CreatedAt: s.now(),
	})

	return nil
}

// ListInvitations returns all invitations for orgID. Requires Organization Admin or Super Admin.
func (s *OrganizationService) ListInvitations(ctx context.Context, principal models.Principal, orgID string) ([]models.OrganizationInvitation, *apperrors.AppError) {
	role, appErr := s.authorizeOrgAccess(ctx, principal, orgID)
	if appErr != nil {
		return nil, appErr
	}
	if !isOrgAdminRole(role) {
		return nil, apperrors.Forbidden("Only Organization Admins can view organization invitations.")
	}

	records, err := s.store.ListOrganizationInvitations(ctx, orgID)
	if err != nil {
		return nil, apperrors.Internal("Failed to list organization invitations.", err)
	}

	now := s.now()
	out := make([]models.OrganizationInvitation, 0, len(records))
	for _, rec := range records {
		out = append(out, toPublicInvitation(rec, now, ""))
	}
	return out, nil
}

// ListMyPendingInvitations returns non-expired pending invitations addressed to the authenticated user's email.
func (s *OrganizationService) ListMyPendingInvitations(ctx context.Context, principal models.Principal) ([]models.OrganizationInvitation, *apperrors.AppError) {
	normEmail := models.NormalizeEmail(principal.Email)
	if normEmail == "" {
		return []models.OrganizationInvitation{}, nil
	}

	records, err := s.store.ListPendingInvitationsForEmail(ctx, normEmail)
	if err != nil {
		return nil, apperrors.Internal("Failed to list pending invitations.", err)
	}

	now := s.now()
	out := make([]models.OrganizationInvitation, 0, len(records))
	for _, rec := range records {
		if rec.Status == "Pending" && now.Before(rec.ExpiresAt) {
			out = append(out, toPublicInvitation(rec, now, ""))
		}
	}
	return out, nil
}

// CreateInvitation creates a secure single-use expiring invitation token stored only as its SHA-256 hash.
func (s *OrganizationService) CreateInvitation(ctx context.Context, principal models.Principal, orgID string, req models.CreateInvitationRequest, reqID, sourceIP string) (*models.OrganizationInvitation, *apperrors.AppError) {
	role, appErr := s.authorizeOrgAccess(ctx, principal, orgID)
	if appErr != nil {
		return nil, appErr
	}
	if !isOrgAdminRole(role) {
		return nil, apperrors.Forbidden("Only Organization Admins can invite new team members.")
	}

	email, err := models.ValidateEmail(req.Email)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "email")
	}
	inviteRole, err := models.ValidateTeamRole(req.Role)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "role")
	}

	org, err := s.store.GetOrganization(ctx, orgID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Organization not found.")
		}
		return nil, apperrors.Internal("Failed to load organization.", err)
	}

	// Prevent inviting someone who is already a member of this organization.
	if existingUser, uErr := s.store.FindUserByEmail(ctx, email); uErr == nil && existingUser != nil {
		if belongs, _, bErr := s.store.UserBelongsToOrganization(ctx, existingUser.ID, orgID); bErr == nil && belongs {
			return nil, apperrors.Conflict("This user is already a member of the organization.", "email")
		}
	}

	rawToken, err := auth.GenerateOpaqueToken(32)
	if err != nil {
		return nil, apperrors.Internal("Failed to generate invitation token.", err)
	}
	tokenHash := auth.HashOpaqueToken(rawToken)
	now := s.now()

	rec := models.InvitationRecord{
		ID:               newAuthID("inv"),
		OrganizationID:   orgID,
		OrganizationName: org.Name,
		Email:            email,
		Role:             inviteRole,
		Status:           "Pending",
		TokenHash:        tokenHash,
		InvitedByUserID:  principal.UserID,
		InvitedByEmail:   principal.Email,
		ExpiresAt:        now.Add(defaultInvitationTTL),
		CreatedAt:        now,
		UpdatedAt:        now,
	}

	created, err := s.store.CreateOrganizationInvitation(ctx, rec)
	if err != nil {
		if errors.Is(err, repositories.ErrConflict) {
			return nil, apperrors.Conflict("A pending invitation already exists for this email address.", "email")
		}
		return nil, apperrors.Internal("Failed to create invitation.", err)
	}

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             newAuthID("aud"),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      role,
		Action:         "invitation.created",
		Target:         created.ID,
		CorrelationID:  reqID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"invitedEmail": email,
			"role":         inviteRole,
			"expiresAt":    created.ExpiresAt.UTC().Format(time.RFC3339),
		},
		CreatedAt: now,
	})

	devToken := ""
	if s.isDevOrTest() {
		devToken = rawToken
	}
	pub := toPublicInvitation(*created, now, devToken)
	return &pub, nil
}

// ResendInvitation rotates the invitation token hash (invalidating the previous token) and extends expiry.
func (s *OrganizationService) ResendInvitation(ctx context.Context, principal models.Principal, orgID, invitationID, reqID, sourceIP string) (*models.OrganizationInvitation, *apperrors.AppError) {
	role, appErr := s.authorizeOrgAccess(ctx, principal, orgID)
	if appErr != nil {
		return nil, appErr
	}
	if !isOrgAdminRole(role) {
		return nil, apperrors.Forbidden("Only Organization Admins can resend invitations.")
	}

	rawToken, err := auth.GenerateOpaqueToken(32)
	if err != nil {
		return nil, apperrors.Internal("Failed to rotate invitation token.", err)
	}
	newHash := auth.HashOpaqueToken(rawToken)
	now := s.now()
	newExpires := now.Add(defaultInvitationTTL)

	updated, err := s.store.ResendOrganizationInvitation(ctx, orgID, invitationID, newHash, newExpires, now)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Invitation not found.")
		}
		if errors.Is(err, repositories.ErrInvitationNotPending) {
			return nil, apperrors.Conflict("Only pending invitations can be resent.", "invitationId")
		}
		return nil, apperrors.Internal("Failed to resend invitation.", err)
	}

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             newAuthID("aud"),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      role,
		Action:         "invitation.resent",
		Target:         invitationID,
		CorrelationID:  reqID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"invitedEmail": updated.Email,
			"expiresAt":    updated.ExpiresAt.UTC().Format(time.RFC3339),
		},
		CreatedAt: now,
	})

	devToken := ""
	if s.isDevOrTest() {
		devToken = rawToken
	}
	pub := toPublicInvitation(*updated, now, devToken)
	return &pub, nil
}

// RevokeInvitation cancels a pending invitation so its token can no longer be redeemed.
func (s *OrganizationService) RevokeInvitation(ctx context.Context, principal models.Principal, orgID, invitationID, reqID, sourceIP string) (*models.OrganizationInvitation, *apperrors.AppError) {
	role, appErr := s.authorizeOrgAccess(ctx, principal, orgID)
	if appErr != nil {
		return nil, appErr
	}
	if !isOrgAdminRole(role) {
		return nil, apperrors.Forbidden("Only Organization Admins can revoke invitations.")
	}

	now := s.now()
	revoked, err := s.store.RevokeOrganizationInvitation(ctx, orgID, invitationID, now)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Invitation not found.")
		}
		if errors.Is(err, repositories.ErrInvitationNotPending) {
			return nil, apperrors.Conflict("Only pending invitations can be revoked.", "invitationId")
		}
		return nil, apperrors.Internal("Failed to revoke invitation.", err)
	}

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             newAuthID("aud"),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      role,
		Action:         "invitation.revoked",
		Target:         invitationID,
		CorrelationID:  reqID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"invitedEmail": revoked.Email,
		},
		CreatedAt: now,
	})

	pub := toPublicInvitation(*revoked, now, "")
	return &pub, nil
}

// AcceptInvitation validates and consumes a single-use invitation token for the matching authenticated user.
func (s *OrganizationService) AcceptInvitation(ctx context.Context, principal models.Principal, rawToken, reqID, sourceIP string) (*models.InvitationDecisionResponse, *apperrors.AppError) {
	rawToken = strings.TrimSpace(rawToken)
	if len(rawToken) < 16 {
		return nil, apperrors.BadRequest("INVALID_INVITATION_TOKEN", "Invitation token is invalid or malformed.", "token")
	}

	tokenHash := auth.HashOpaqueToken(rawToken)
	now := s.now()
	normEmail := models.NormalizeEmail(principal.Email)

	inv, org, err := s.store.ConsumeInvitationForAccept(ctx, tokenHash, principal.UserID, normEmail, now)
	if err != nil {
		return nil, mapInvitationError(err)
	}

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             newAuthID("aud"),
		OrganizationID: inv.OrganizationID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      inv.Role,
		Action:         "invitation.accepted",
		Target:         inv.ID,
		CorrelationID:  reqID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"assignedRole": inv.Role,
		},
		CreatedAt: now,
	})

	pub := toPublicInvitation(*inv, now, "")
	return &models.InvitationDecisionResponse{
		Invitation:   pub,
		Organization: org,
		Message:      fmt.Sprintf("Joined %s as %s.", org.Name, inv.Role),
	}, nil
}

// RejectInvitation validates and rejects a single-use invitation token for the matching authenticated user.
func (s *OrganizationService) RejectInvitation(ctx context.Context, principal models.Principal, rawToken, reqID, sourceIP string) (*models.InvitationDecisionResponse, *apperrors.AppError) {
	rawToken = strings.TrimSpace(rawToken)
	if len(rawToken) < 16 {
		return nil, apperrors.BadRequest("INVALID_INVITATION_TOKEN", "Invitation token is invalid or malformed.", "token")
	}

	tokenHash := auth.HashOpaqueToken(rawToken)
	now := s.now()
	normEmail := models.NormalizeEmail(principal.Email)

	inv, err := s.store.ConsumeInvitationForReject(ctx, tokenHash, normEmail, now)
	if err != nil {
		return nil, mapInvitationError(err)
	}

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             newAuthID("aud"),
		OrganizationID: inv.OrganizationID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      "Viewer",
		Action:         "invitation.rejected",
		Target:         inv.ID,
		CorrelationID:  reqID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"invitedEmail": inv.Email,
		},
		CreatedAt: now,
	})

	pub := toPublicInvitation(*inv, now, "")
	return &models.InvitationDecisionResponse{
		Invitation: pub,
		Message:    "Invitation declined.",
	}, nil
}

func mapInvitationError(err error) *apperrors.AppError {
	switch {
	case errors.Is(err, repositories.ErrNotFound):
		return apperrors.NotFound("Invitation token was not found or has already been rotated.")
	case errors.Is(err, repositories.ErrInvitationEmailMismatch):
		return apperrors.Forbidden("This invitation was issued to a different email address.")
	case errors.Is(err, repositories.ErrTokenExpired):
		return apperrors.BadRequest("INVITATION_EXPIRED", "This invitation has expired. Ask an Organization Admin to resend it.", "token")
	case errors.Is(err, repositories.ErrInvitationNotPending), errors.Is(err, repositories.ErrTokenUsed):
		return apperrors.Conflict("This invitation has already been used or revoked.", "token")
	default:
		return apperrors.Internal("Failed to process organization invitation.", err)
	}
}

func toPublicInvitation(rec models.InvitationRecord, now time.Time, devToken string) models.OrganizationInvitation {
	status := rec.Status
	if status == "Pending" && now.After(rec.ExpiresAt) {
		status = "Expired"
	}
	pub := models.OrganizationInvitation{
		ID:               rec.ID,
		OrganizationID:   rec.OrganizationID,
		OrganizationName: rec.OrganizationName,
		Email:            rec.Email,
		Role:             rec.Role,
		Status:           status,
		InvitedByEmail:   rec.InvitedByEmail,
		ExpiresAt:        rec.ExpiresAt.UTC().Format(time.RFC3339),
		CreatedAt:        rec.CreatedAt.UTC().Format(time.RFC3339),
		DevInviteToken:   devToken,
	}
	if rec.RespondedAt != nil {
		pub.RespondedAt = rec.RespondedAt.UTC().Format(time.RFC3339)
	}
	return pub
}
