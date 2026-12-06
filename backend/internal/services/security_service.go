package services

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/auth"
	"github.com/mcqueenlink/tunnel/backend/internal/config"
	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
)

// IdentityProviderAdapter decouples authentication policy validation from future OIDC/SAML providers.
type IdentityProviderAdapter interface {
	Status() models.IdentityProviderStatus
	VerifyExternalIdentity(ctx context.Context, provider string, rawAssertion string) (string, *apperrors.AppError)
}

// UnconfiguredIdentityProvider is the safe fail-closed default when external SSO is not configured.
type UnconfiguredIdentityProvider struct {
	mode   string
	issuer string
}

func NewUnconfiguredIdentityProvider(mode, issuer string) *UnconfiguredIdentityProvider {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" {
		m = "unconfigured"
	}
	return &UnconfiguredIdentityProvider{mode: m, issuer: strings.TrimSpace(issuer)}
}

func (u *UnconfiguredIdentityProvider) Status() models.IdentityProviderStatus {
	if u.mode != "unconfigured" && u.issuer != "" {
		return models.IdentityProviderStatus{
			Mode:               u.mode,
			Issuer:             u.issuer,
			Status:             "Configured",
			SupportedAuthModes: []string{"public", "authenticated", "token", "idp_unavailable"},
			Message:            "External Identity Provider metadata is configured; interactive OIDC/SAML callback enforcement remains gated on the Phase 8 ingress relay.",
		}
	}
	return models.IdentityProviderStatus{
		Mode:               "unconfigured",
		Status:             "Unavailable",
		SupportedAuthModes: []string{"public", "authenticated", "token"},
		Message:            "External Identity Providers (OIDC / SAML) are not configured on the control server. Policies referencing external SSO fail closed and will never silently downgrade to public access.",
	}
}

func (u *UnconfiguredIdentityProvider) VerifyExternalIdentity(_ context.Context, provider string, _ string) (string, *apperrors.AppError) {
	return "", apperrors.ServiceUnavailable(
		"IDP_UNAVAILABLE",
		fmt.Sprintf("External Identity Provider (%s) is unavailable in Phase 7; failing closed.", strings.TrimSpace(provider)),
	)
}

// SecurityService manages Phase 7 access policies, IPv4/IPv6 IP rules, rate limits,
// API tokens, session inventory, security events, and append-only audit logs.
type SecurityService struct {
	store       repositories.Store
	cfg         config.Config
	logger      *slog.Logger
	idp         IdentityProviderAdapter
	broadcaster EventBroadcaster
	nowFunc     func() time.Time
}

func NewSecurityService(store repositories.Store, cfg config.Config, logger *slog.Logger) *SecurityService {
	if logger == nil {
		logger = slog.Default()
	}
	return &SecurityService{
		store:   store,
		cfg:     cfg,
		logger:  logger,
		idp:     NewUnconfiguredIdentityProvider(cfg.IdentityProviderMode, cfg.IdentityProviderIssuer),
		nowFunc: func() time.Time { return time.Now().UTC() },
	}
}

func (s *SecurityService) SetBroadcaster(b EventBroadcaster) {
	s.broadcaster = b
}

func (s *SecurityService) SetClock(fn func() time.Time) {
	if fn != nil {
		s.nowFunc = fn
	}
}

func (s *SecurityService) SetIdentityProvider(idp IdentityProviderAdapter) {
	if idp != nil {
		s.idp = idp
	}
}

func (s *SecurityService) now() time.Time {
	return s.nowFunc().UTC()
}

func (s *SecurityService) GetOverview(ctx context.Context, principal models.Principal, orgID string) (*models.SecurityOverviewResponse, *apperrors.AppError) {
	if _, _, err := s.requireOrgMembership(ctx, principal, orgID); err != nil {
		return nil, err
	}

	now := s.now()
	policies, pErr := s.store.ListAccessPolicies(ctx, orgID)
	if pErr != nil {
		return nil, apperrors.Internal("Failed to load access policies.", pErr)
	}
	ipRules, ipErr := s.store.ListIPRules(ctx, orgID)
	if ipErr != nil {
		return nil, apperrors.Internal("Failed to load IP access rules.", ipErr)
	}
	rateRules, rlErr := s.store.ListRateLimitRules(ctx, orgID)
	if rlErr != nil {
		return nil, apperrors.Internal("Failed to load rate limit rules.", rlErr)
	}
	tokens, tokErr := s.store.ListAPITokens(ctx, orgID, now)
	if tokErr != nil {
		return nil, apperrors.Internal("Failed to load API tokens.", tokErr)
	}
	sessions, sessErr := s.store.ListActiveRefreshSessions(ctx, principal.UserID, principal.SessionID, principal.FamilyID, now)
	if sessErr != nil {
		return nil, apperrors.Internal("Failed to load active sessions.", sessErr)
	}
	secEvents, _, seErr := s.store.ListSecurityEvents(ctx, orgID, models.SecurityEventFilter{Page: 1, PageSize: 25})
	if seErr != nil {
		return nil, apperrors.Internal("Failed to load security events.", seErr)
	}
	audits, audErr := s.store.ListRecentAuditEvents(ctx, orgID, 20)
	if audErr != nil {
		return nil, apperrors.Internal("Failed to load audit events.", audErr)
	}

	activePolicies := 0
	for _, p := range policies {
		if p.Enabled {
			activePolicies++
		}
	}
	enabledIP := 0
	for _, r := range ipRules {
		if r.Enabled {
			enabledIP++
		}
	}
	enabledRL := 0
	for _, r := range rateRules {
		if r.Enabled {
			enabledRL++
		}
	}
	activeTokens := 0
	for _, t := range tokens {
		if t.Status == "Active" {
			activeTokens++
		}
	}

	recentLogins := make([]models.SecurityEvent, 0)
	suspiciousAlerts := make([]models.SecurityEvent, 0)
	cutoff7d := now.Add(-7 * 24 * time.Hour)
	suspiciousCount := 0
	for _, ev := range secEvents {
		if ev.Category == "auth" && (ev.EventType == "auth.login_succeeded" || ev.EventType == "auth.login_failed") {
			recentLogins = append(recentLogins, ev)
		}
		if ev.Severity == "warning" || ev.Severity == "critical" {
			suspiciousAlerts = append(suspiciousAlerts, ev)
			if ts, err := time.Parse(time.RFC3339, ev.CreatedAt); err == nil && ts.After(cutoff7d) {
				suspiciousCount++
			}
		}
	}

	idpStatus := s.idp.Status()
	matrix := []models.ProtectionStatusItem{
		{
			Key:              "control_auth_rbac",
			Label:            "Control Plane Authentication & RBAC",
			Category:         "auth",
			Status:           "Enforced",
			EnforcementScope: "Control Plane API",
			Summary:          "Argon2id passwords, rotating HttpOnly refresh families, HS256 JWTs, and strict organization-scoped RBAC roles.",
		},
		{
			Key:              "api_token_scopes",
			Label:            "Scoped API Tokens (SHA-256)",
			Category:         "tokens",
			Status:           "Enforced",
			EnforcementScope: "Control Plane API",
			Summary:          "Tokens are hashed with SHA-256 at rest, validated on every request, track last_used_at, and enforce route-level RequireScope checks.",
		},
		{
			Key:              "session_revocation",
			Label:            "Active Session Revocation",
			Category:         "sessions",
			Status:           "Enforced",
			EnforcementScope: "Control Plane API",
			Summary:          "Individual session termination and revoke-other-sessions immediately invalidate refresh families and JWT claims.",
		},
		{
			Key:              "control_api_rate_limit",
			Label:            "Control Plane Rate Limiting",
			Category:         "rate_limit",
			Status:           "Enforced",
			EnforcementScope: "Control Plane API",
			Summary:          "Sliding-window HTTP 429 enforcement on auth and control endpoints, honoring trusted proxy CIDRs only.",
		},
		{
			Key:              "immutable_audit_log",
			Label:            "Append-Only Audit Trail",
			Category:         "audit",
			Status:           "Enforced",
			EnforcementScope: "PostgreSQL & API",
			Summary:          "Read-only endpoints backed by a PostgreSQL trigger blocking UPDATE/DELETE mutations on audit_events.",
		},
		{
			Key:              "tunnel_access_policies",
			Label:            "Tunnel Access Policies & IP Rules",
			Category:         "policies",
			Status:           "Configured",
			EnforcementScope: "Control Plane Policy Store + Phase 8 Edge",
			Summary:          "Policies and IPv4/IPv6 CIDRs are validated and persisted with deterministic fail-closed evaluation; public tunnel traffic enforcement activates in Phase 8 relay.",
		},
		{
			Key:              "external_idp",
			Label:            "External Identity Providers (OIDC / SAML)",
			Category:         "idp",
			Status:           idpStatus.Status,
			EnforcementScope: "Future Edge / Relay SSO",
			Summary:          idpStatus.Message,
		},
	}

	return &models.SecurityOverviewResponse{
		OrganizationID: orgID,
		Summary: models.SecuritySummaryCounts{
			ActivePolicies:     activePolicies,
			TotalPolicies:      len(policies),
			EnabledIPRules:     enabledIP,
			EnabledRateLimits:  enabledRL,
			ActiveAPITokens:    activeTokens,
			ActiveSessions:     len(sessions),
			SuspiciousAlerts7d: suspiciousCount,
		},
		ProtectionMatrix:     matrix,
		IdentityProvider:     idpStatus,
		RecentSecurityEvents: secEvents,
		RecentLogins:         recentLogins,
		SuspiciousAlerts:     suspiciousAlerts,
		ActiveSessions:       sessions,
		RecentAuditEvents:    audits,
	}, nil
}

// ============================================================================
// Access Policies & Deterministic Fail-Closed Evaluation
// ============================================================================

func (s *SecurityService) ListAccessPolicies(ctx context.Context, principal models.Principal, orgID string) ([]models.AccessPolicy, *apperrors.AppError) {
	if _, _, err := s.requireOrgMembership(ctx, principal, orgID); err != nil {
		return nil, err
	}
	policies, err := s.store.ListAccessPolicies(ctx, orgID)
	if err != nil {
		return nil, apperrors.Internal("Failed to list access policies.", err)
	}
	return policies, nil
}

func (s *SecurityService) CreateAccessPolicy(ctx context.Context, principal models.Principal, orgID, reqID, sourceIP string, req models.CreateAccessPolicyRequest) (*models.AccessPolicy, *apperrors.AppError) {
	if err := requireSecurityAdminRole(principal); err != nil {
		return nil, err
	}
	name, err := models.ValidatePolicyName(req.Name)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "name")
	}
	authMode, err := models.ValidatePolicyAuthMode(req.AuthMode)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "authMode")
	}
	action, err := models.ValidatePolicyAction(req.Action)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "action")
	}
	identities, err := models.NormalizeAllowedIdentities(req.AllowedIdentities)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "allowedIdentities")
	}
	ipAllow, err := models.ValidateCIDRList(req.IPAllowCIDRs)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "ipAllowCidrs")
	}
	ipDeny, err := models.ValidateCIDRList(req.IPDenyCIDRs)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "ipDenyCidrs")
	}

	priority := 100
	if req.Priority != nil {
		if *req.Priority < 1 || *req.Priority > 10000 {
			return nil, apperrors.Validation("priority must be between 1 and 10000", "priority")
		}
		priority = *req.Priority
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	requireOrg := true
	if req.RequireOrgMembership != nil {
		requireOrg = *req.RequireOrgMembership
	}

	tunnelID := strings.TrimSpace(req.TunnelID)
	tunnelName := ""
	if tunnelID != "" {
		t, tErr := s.store.GetTunnel(ctx, orgID, tunnelID)
		if tErr != nil {
			if errors.Is(tErr, repositories.ErrNotFound) {
				return nil, apperrors.Validation("Selected tunnel does not belong to this organization.", "tunnelId")
			}
			return nil, apperrors.Internal("Failed to verify tunnel ownership.", tErr)
		}
		tunnelName = t.Name
	}

	targetHostname := strings.ToLower(strings.TrimSpace(req.TargetHostname))
	if len(targetHostname) > 253 || strings.ContainsAny(targetHostname, " \t\r\n/") {
		return nil, apperrors.Validation("targetHostname must be a valid DNS hostname pattern", "targetHostname")
	}
	desc := strings.TrimSpace(req.Description)
	if len(desc) > 280 {
		return nil, apperrors.Validation("description cannot exceed 280 characters", "description")
	}

	now := s.now()
	enforcementStatus := "Configured"
	if authMode == "idp_unavailable" {
		enforcementStatus = "Unavailable"
	}

	policy := models.AccessPolicy{
		ID:                   newSecurityID("pol"),
		OrganizationID:       orgID,
		TunnelID:             tunnelID,
		TunnelName:           tunnelName,
		Name:                 name,
		Description:          desc,
		TargetHostname:       targetHostname,
		AuthMode:             authMode,
		Action:               action,
		AllowedIdentities:    identities,
		RequireOrgMembership: requireOrg,
		IPAllowCIDRs:         ipAllow,
		IPDenyCIDRs:          ipDeny,
		Priority:             priority,
		Enabled:              enabled,
		CreatedByUserID:      principal.UserID,
		CreatedByEmail:       principal.Email,
		EnforcementStatus:    enforcementStatus,
		CreatedAt:            now.Format(time.RFC3339),
		UpdatedAt:            now.Format(time.RFC3339),
	}

	created, cErr := s.store.CreateAccessPolicy(ctx, policy)
	if cErr != nil {
		if errors.Is(cErr, repositories.ErrConflict) {
			return nil, apperrors.Conflict("An access policy with this name already exists in the organization.", "name")
		}
		return nil, apperrors.Internal("Failed to create access policy.", cErr)
	}

	_ = s.store.CreateAccessPolicyEvent(ctx, models.AccessPolicyEvent{
		ID:             newSecurityID("pev"),
		OrganizationID: orgID,
		PolicyID:       created.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		EventType:      "policy.created",
		Message:        fmt.Sprintf("Access policy %q created (mode=%s, action=%s, priority=%d).", created.Name, created.AuthMode, created.Action, created.Priority),
		CreatedAt:      now.Format(time.RFC3339),
	})
	s.recordSecurityAndAudit(ctx, principal, orgID, reqID, sourceIP, "policy", "info", "security.policy_created", created.ID, "configured", fmt.Sprintf("Created access policy %q", created.Name), now)
	return created, nil
}

func (s *SecurityService) UpdateAccessPolicy(ctx context.Context, principal models.Principal, orgID, policyID, reqID, sourceIP string, req models.UpdateAccessPolicyRequest) (*models.AccessPolicy, *apperrors.AppError) {
	if err := requireSecurityAdminRole(principal); err != nil {
		return nil, err
	}
	if _, gErr := s.store.GetAccessPolicy(ctx, orgID, policyID); gErr != nil {
		if errors.Is(gErr, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Access policy not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to load access policy.", gErr)
	}

	if req.Name != nil {
		n, err := models.ValidatePolicyName(*req.Name)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "name")
		}
		req.Name = &n
	}
	if req.Description != nil {
		d := strings.TrimSpace(*req.Description)
		if len(d) > 280 {
			return nil, apperrors.Validation("description cannot exceed 280 characters", "description")
		}
		req.Description = &d
	}
	if req.TargetHostname != nil {
		th := strings.ToLower(strings.TrimSpace(*req.TargetHostname))
		if len(th) > 253 || strings.ContainsAny(th, " \t\r\n/") {
			return nil, apperrors.Validation("targetHostname must be a valid DNS hostname pattern", "targetHostname")
		}
		req.TargetHostname = &th
	}
	if req.AuthMode != nil {
		m, err := models.ValidatePolicyAuthMode(*req.AuthMode)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "authMode")
		}
		req.AuthMode = &m
	}
	if req.Action != nil {
		a, err := models.ValidatePolicyAction(*req.Action)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "action")
		}
		req.Action = &a
	}
	if req.AllowedIdentities != nil {
		ids, err := models.NormalizeAllowedIdentities(*req.AllowedIdentities)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "allowedIdentities")
		}
		req.AllowedIdentities = &ids
	}
	if req.IPAllowCIDRs != nil {
		allow, err := models.ValidateCIDRList(*req.IPAllowCIDRs)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "ipAllowCidrs")
		}
		req.IPAllowCIDRs = &allow
	}
	if req.IPDenyCIDRs != nil {
		deny, err := models.ValidateCIDRList(*req.IPDenyCIDRs)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "ipDenyCidrs")
		}
		req.IPDenyCIDRs = &deny
	}
	if req.Priority != nil && (*req.Priority < 1 || *req.Priority > 10000) {
		return nil, apperrors.Validation("priority must be between 1 and 10000", "priority")
	}

	tunnelName := ""
	if req.TunnelID != nil {
		tid := strings.TrimSpace(*req.TunnelID)
		req.TunnelID = &tid
		if tid != "" {
			t, tErr := s.store.GetTunnel(ctx, orgID, tid)
			if tErr != nil {
				if errors.Is(tErr, repositories.ErrNotFound) {
					return nil, apperrors.Validation("Selected tunnel does not belong to this organization.", "tunnelId")
				}
				return nil, apperrors.Internal("Failed to verify tunnel ownership.", tErr)
			}
			tunnelName = t.Name
		}
	}

	updated, err := s.store.UpdateAccessPolicy(ctx, orgID, policyID, req, tunnelName)
	if err != nil {
		if errors.Is(err, repositories.ErrConflict) {
			return nil, apperrors.Conflict("An access policy with this name already exists in the organization.", "name")
		}
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Access policy not found.")
		}
		return nil, apperrors.Internal("Failed to update access policy.", err)
	}

	now := s.now()
	_ = s.store.CreateAccessPolicyEvent(ctx, models.AccessPolicyEvent{
		ID:             newSecurityID("pev"),
		OrganizationID: orgID,
		PolicyID:       updated.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		EventType:      "policy.updated",
		Message:        fmt.Sprintf("Access policy %q updated (enabled=%t, priority=%d).", updated.Name, updated.Enabled, updated.Priority),
		CreatedAt:      now.Format(time.RFC3339),
	})
	s.recordSecurityAndAudit(ctx, principal, orgID, reqID, sourceIP, "policy", "info", "security.policy_updated", updated.ID, "configured", fmt.Sprintf("Updated access policy %q", updated.Name), now)
	return updated, nil
}

func (s *SecurityService) DeleteAccessPolicy(ctx context.Context, principal models.Principal, orgID, policyID, reqID, sourceIP string) *apperrors.AppError {
	if err := requireSecurityAdminRole(principal); err != nil {
		return err
	}
	existing, err := s.store.GetAccessPolicy(ctx, orgID, policyID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Access policy not found in this organization.")
		}
		return apperrors.Internal("Failed to verify access policy.", err)
	}
	if err := s.store.DeleteAccessPolicy(ctx, orgID, policyID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Access policy not found.")
		}
		return apperrors.Internal("Failed to delete access policy.", err)
	}
	now := s.now()
	s.recordSecurityAndAudit(ctx, principal, orgID, reqID, sourceIP, "policy", "warning", "security.policy_deleted", policyID, "deleted", fmt.Sprintf("Deleted access policy %q", existing.Name), now)
	return nil
}

func (s *SecurityService) ListAccessPolicyEvents(ctx context.Context, principal models.Principal, orgID, policyID string) ([]models.AccessPolicyEvent, *apperrors.AppError) {
	if _, _, err := s.requireOrgMembership(ctx, principal, orgID); err != nil {
		return nil, err
	}
	if _, err := s.store.GetAccessPolicy(ctx, orgID, policyID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Access policy not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to load access policy.", err)
	}
	events, err := s.store.ListAccessPolicyEvents(ctx, orgID, policyID, 50)
	if err != nil {
		return nil, apperrors.Internal("Failed to list policy events.", err)
	}
	return events, nil
}

// EvaluateAccessPolicy performs deterministic, fail-closed evaluation following explicit precedence:
// 1. Client IP sanity check (invalid IP -> fail closed deny)
// 2. Organization IP Blocklist rules (enabled) -> Deny
// 3. Organization IP Allowlist gate (if any enabled Allowlist exists, IP must match) -> Deny
// 4. Highest-precedence enabled AccessPolicy matching tunnelId/hostname (lowest priority integer)
//    4a. Policy ipDenyCidrs -> Deny
//    4b. Policy ipAllowCidrs (non-empty) -> Deny if unmatched
//    4c. Policy action == deny -> Deny
//    4d. External IdP ("idp_unavailable" / "oidc" / "saml") -> Fail closed when IdP is unavailable (never downgrades to public)
//    4e. AuthMode "authenticated" or Action "require_auth" -> requires identity + org membership (if required) + allowedIdentities match
//    4f. AuthMode "token" -> requires valid scoped token
//    4g. AuthMode "public" + Action "allow" -> Allow
func (s *SecurityService) EvaluateAccessPolicy(ctx context.Context, principal models.Principal, orgID string, req models.PolicyEvaluationRequest) (*models.PolicyEvaluationResult, *apperrors.AppError) {
	if _, _, err := s.requireOrgMembership(ctx, principal, orgID); err != nil {
		return nil, err
	}

	steps := make([]models.PolicyEvaluationStep, 0, 6)
	clientIP := strings.TrimSpace(req.SourceIP)
	if net.ParseIP(clientIP) == nil {
		steps = append(steps, models.PolicyEvaluationStep{
			Stage:   "ip_validation",
			Outcome: "deny",
			Detail:  "Client IP address is missing or malformed; failing closed.",
		})
		return &models.PolicyEvaluationResult{
			Allowed:         false,
			Decision:        "deny",
			Reason:          "Invalid or missing source IP address; request denied (fail closed).",
			EnforcementMode: "configured",
			FailClosed:      true,
			ClientIP:        clientIP,
			EvaluatedSteps:  steps,
		}, nil
	}

	ipRules, ipErr := s.store.ListIPRules(ctx, orgID)
	policies, pErr := s.store.ListAccessPolicies(ctx, orgID)
	if ipErr != nil || pErr != nil {
		steps = append(steps, models.PolicyEvaluationStep{
			Stage:   "policy_store",
			Outcome: "deny",
			Detail:  "Unable to load security policy store; failing closed.",
		})
		return &models.PolicyEvaluationResult{
			Allowed:         false,
			Decision:        "deny",
			Reason:          "Security policy store unavailable; failing closed.",
			EnforcementMode: "configured",
			FailClosed:      true,
			ClientIP:        clientIP,
			EvaluatedSteps:  steps,
		}, nil
	}

	// Stage 1: Organization IP Blocklist precedence
	allowRules := make([]models.IPRule, 0)
	for _, r := range ipRules {
		if !r.Enabled {
			continue
		}
		if r.Mode == "Blocklist" {
			matched, cidr, err := models.IPMatchesCIDRs(clientIP, []string{r.CIDR})
			if err != nil {
				return failClosedResult(clientIP, "IP blocklist evaluation failed; failing closed.", steps), nil
			}
			if matched {
				steps = append(steps, models.PolicyEvaluationStep{
					Stage:   "org_ip_blocklist",
					Outcome: "deny",
					Detail:  fmt.Sprintf("Matched organization blocklist rule %s.", cidr),
				})
				return &models.PolicyEvaluationResult{
					Allowed:         false,
					Decision:        "deny",
					Reason:          fmt.Sprintf("Client IP %s is blocked by organization denylist CIDR %s.", clientIP, cidr),
					EnforcementMode: "configured",
					FailClosed:      true,
					MatchedRule:     cidr,
					ClientIP:        clientIP,
					EvaluatedSteps:  steps,
				}, nil
			}
		} else if r.Mode == "Allowlist" {
			allowRules = append(allowRules, r)
		}
	}
	steps = append(steps, models.PolicyEvaluationStep{
		Stage:   "org_ip_blocklist",
		Outcome: "pass",
		Detail:  "No organization blocklist rule matched.",
	})

	// Stage 2: Organization IP Allowlist gate
	if len(allowRules) > 0 {
		allowCIDRs := make([]string, 0, len(allowRules))
		for _, r := range allowRules {
			allowCIDRs = append(allowCIDRs, r.CIDR)
		}
		matched, matchedCIDR, err := models.IPMatchesCIDRs(clientIP, allowCIDRs)
		if err != nil {
			return failClosedResult(clientIP, "IP allowlist evaluation failed; failing closed.", steps), nil
		}
		if !matched {
			steps = append(steps, models.PolicyEvaluationStep{
				Stage:   "org_ip_allowlist",
				Outcome: "deny",
				Detail:  "Client IP did not match any enabled organization allowlist CIDR.",
			})
			return &models.PolicyEvaluationResult{
				Allowed:         false,
				Decision:        "deny",
				Reason:          fmt.Sprintf("Client IP %s is outside enabled organization IP allowlist CIDRs.", clientIP),
				EnforcementMode: "configured",
				FailClosed:      true,
				ClientIP:        clientIP,
				EvaluatedSteps:  steps,
			}, nil
		}
		steps = append(steps, models.PolicyEvaluationStep{
			Stage:   "org_ip_allowlist",
			Outcome: "pass",
			Detail:  fmt.Sprintf("Matched organization allowlist CIDR %s.", matchedCIDR),
		})
	}

	// Stage 3: Match enabled access policies ordered by lowest priority
	var matchedPolicy *models.AccessPolicy
	reqHost := strings.ToLower(strings.TrimSpace(req.Hostname))
	reqTunnel := strings.TrimSpace(req.TunnelID)
	for i := range policies {
		p := &policies[i]
		if !p.Enabled {
			continue
		}
		if p.TunnelID != "" && reqTunnel != "" && p.TunnelID != reqTunnel {
			continue
		}
		if p.TunnelID != "" && reqTunnel == "" {
			continue
		}
		if p.TargetHostname != "" && !hostnameMatchesPattern(p.TargetHostname, reqHost) {
			continue
		}
		matchedPolicy = p
		break
	}

	idpStatus := s.idp.Status()
	provider := strings.ToLower(strings.TrimSpace(req.AuthProvider))

	if matchedPolicy == nil {
		if provider == "oidc" || provider == "saml" {
			steps = append(steps, models.PolicyEvaluationStep{
				Stage:   "identity_provider",
				Outcome: "unavailable",
				Detail:  idpStatus.Message,
			})
			return &models.PolicyEvaluationResult{
				Allowed:         false,
				Decision:        "deny",
				Reason:          "External Identity Provider unavailable; failing closed.",
				EnforcementMode: "unavailable",
				FailClosed:      true,
				ClientIP:        clientIP,
				IdPStatus:       idpStatus.Status,
				EvaluatedSteps:  steps,
			}, nil
		}
		steps = append(steps, models.PolicyEvaluationStep{
			Stage:   "access_policy_match",
			Outcome: "pass",
			Detail:  "No tunnel/hostname access policy restricted this request.",
		})
		return &models.PolicyEvaluationResult{
			Allowed:         true,
			Decision:        "allow",
			Reason:          "Allowed: passed IP checks with no matching restrictive access policy.",
			EnforcementMode: "configured",
			FailClosed:      false,
			ClientIP:        clientIP,
			IdPStatus:       idpStatus.Status,
			EvaluatedSteps:  steps,
		}, nil
	}

	steps = append(steps, models.PolicyEvaluationStep{
		Stage:   "access_policy_match",
		Outcome: "match",
		Detail:  fmt.Sprintf("Matched policy %q (priority %d, mode=%s, action=%s).", matchedPolicy.Name, matchedPolicy.Priority, matchedPolicy.AuthMode, matchedPolicy.Action),
	})

	// Policy-level IP deny
	if len(matchedPolicy.IPDenyCIDRs) > 0 {
		denied, cidr, err := models.IPMatchesCIDRs(clientIP, matchedPolicy.IPDenyCIDRs)
		if err != nil {
			return failClosedResult(clientIP, "Policy IP deny evaluation error; failing closed.", steps), nil
		}
		if denied {
			steps = append(steps, models.PolicyEvaluationStep{
				Stage:   "policy_ip_deny",
				Outcome: "deny",
				Detail:  fmt.Sprintf("Matched policy IP denylist %s.", cidr),
			})
			return &models.PolicyEvaluationResult{
				Allowed:           false,
				Decision:          "deny",
				Reason:            fmt.Sprintf("Denied by policy %q IP denylist CIDR %s.", matchedPolicy.Name, cidr),
				EnforcementMode:   "configured",
				FailClosed:        true,
				MatchedPolicyID:   matchedPolicy.ID,
				MatchedPolicyName: matchedPolicy.Name,
				MatchedRule:       cidr,
				ClientIP:          clientIP,
				IdPStatus:         idpStatus.Status,
				EvaluatedSteps:    steps,
			}, nil
		}
	}

	// Policy-level IP allow
	if len(matchedPolicy.IPAllowCIDRs) > 0 {
		allowed, cidr, err := models.IPMatchesCIDRs(clientIP, matchedPolicy.IPAllowCIDRs)
		if err != nil {
			return failClosedResult(clientIP, "Policy IP allow evaluation error; failing closed.", steps), nil
		}
		if !allowed {
			steps = append(steps, models.PolicyEvaluationStep{
				Stage:   "policy_ip_allow",
				Outcome: "deny",
				Detail:  "Client IP did not match policy allowlist CIDRs.",
			})
			return &models.PolicyEvaluationResult{
				Allowed:           false,
				Decision:          "deny",
				Reason:            fmt.Sprintf("Client IP %s is not in policy %q allowlist CIDRs.", clientIP, matchedPolicy.Name),
				EnforcementMode:   "configured",
				FailClosed:        true,
				MatchedPolicyID:   matchedPolicy.ID,
				MatchedPolicyName: matchedPolicy.Name,
				ClientIP:          clientIP,
				IdPStatus:         idpStatus.Status,
				EvaluatedSteps:    steps,
			}, nil
		}
		steps = append(steps, models.PolicyEvaluationStep{
			Stage:   "policy_ip_allow",
			Outcome: "pass",
			Detail:  fmt.Sprintf("Matched policy allowlist CIDR %s.", cidr),
		})
	}

	// Explicit Deny action
	if matchedPolicy.Action == "deny" {
		steps = append(steps, models.PolicyEvaluationStep{
			Stage:   "policy_action",
			Outcome: "deny",
			Detail:  "Policy action is explicit deny.",
		})
		return &models.PolicyEvaluationResult{
			Allowed:           false,
			Decision:          "deny",
			Reason:            fmt.Sprintf("Blocked by explicit deny action on policy %q.", matchedPolicy.Name),
			EnforcementMode:   "configured",
			FailClosed:        true,
			MatchedPolicyID:   matchedPolicy.ID,
			MatchedPolicyName: matchedPolicy.Name,
			ClientIP:          clientIP,
			IdPStatus:         idpStatus.Status,
			EvaluatedSteps:    steps,
		}, nil
	}

	// External IdP unavailable (never downgrade to public!)
	if matchedPolicy.AuthMode == "idp_unavailable" || provider == "oidc" || provider == "saml" {
		if idpStatus.Status == "Unavailable" {
			steps = append(steps, models.PolicyEvaluationStep{
				Stage:   "identity_provider",
				Outcome: "unavailable",
				Detail:  "External Identity Provider unavailable; refusing to downgrade to public.",
			})
			return &models.PolicyEvaluationResult{
				Allowed:           false,
				Decision:          "deny",
				Reason:            fmt.Sprintf("Policy %q requires external Identity Provider authentication which is unavailable; failing closed.", matchedPolicy.Name),
				EnforcementMode:   "unavailable",
				FailClosed:        true,
				MatchedPolicyID:   matchedPolicy.ID,
				MatchedPolicyName: matchedPolicy.Name,
				ClientIP:          clientIP,
				IdPStatus:         idpStatus.Status,
				EvaluatedSteps:    steps,
			}, nil
		}
	}

	identity := strings.ToLower(strings.TrimSpace(req.UserEmail))
	if identity == "" {
		identity = strings.ToLower(strings.TrimSpace(req.AuthenticatedUser))
	}

	switch {
	case matchedPolicy.AuthMode == "authenticated" || matchedPolicy.Action == "require_auth":
		if identity == "" {
			steps = append(steps, models.PolicyEvaluationStep{
				Stage:   "authentication",
				Outcome: "deny",
				Detail:  "Authenticated session required; no identity presented.",
			})
			return &models.PolicyEvaluationResult{
				Allowed:           false,
				Decision:          "require_auth",
				Reason:            fmt.Sprintf("Authentication required by policy %q.", matchedPolicy.Name),
				EnforcementMode:   "configured",
				FailClosed:        true,
				MatchedPolicyID:   matchedPolicy.ID,
				MatchedPolicyName: matchedPolicy.Name,
				ClientIP:          clientIP,
				IdPStatus:         idpStatus.Status,
				EvaluatedSteps:    steps,
			}, nil
		}
		if matchedPolicy.RequireOrgMembership && !req.IsOrgMember {
			steps = append(steps, models.PolicyEvaluationStep{
				Stage:   "org_membership",
				Outcome: "deny",
				Detail:  "Identity is not an active member of this organization.",
			})
			return &models.PolicyEvaluationResult{
				Allowed:           false,
				Decision:          "deny",
				Reason:            fmt.Sprintf("Organization membership required by policy %q.", matchedPolicy.Name),
				EnforcementMode:   "configured",
				FailClosed:        true,
				MatchedPolicyID:   matchedPolicy.ID,
				MatchedPolicyName: matchedPolicy.Name,
				ClientIP:          clientIP,
				ResolvedIdentity:  identity,
				IdPStatus:         idpStatus.Status,
				EvaluatedSteps:    steps,
			}, nil
		}
		if len(matchedPolicy.AllowedIdentities) > 0 && !identityMatchesAny(identity, matchedPolicy.AllowedIdentities) {
			steps = append(steps, models.PolicyEvaluationStep{
				Stage:   "allowed_identities",
				Outcome: "deny",
				Detail:  fmt.Sprintf("Identity %q does not match policy allowedIdentities.", identity),
			})
			return &models.PolicyEvaluationResult{
				Allowed:           false,
				Decision:          "deny",
				Reason:            fmt.Sprintf("Identity %q is not permitted by policy %q.", identity, matchedPolicy.Name),
				EnforcementMode:   "configured",
				FailClosed:        true,
				MatchedPolicyID:   matchedPolicy.ID,
				MatchedPolicyName: matchedPolicy.Name,
				ClientIP:          clientIP,
				ResolvedIdentity:  identity,
				IdPStatus:         idpStatus.Status,
				EvaluatedSteps:    steps,
			}, nil
		}
		steps = append(steps, models.PolicyEvaluationStep{
			Stage:   "authentication",
			Outcome: "pass",
			Detail:  fmt.Sprintf("Identity %q satisfied authenticated policy requirements.", identity),
		})
		return &models.PolicyEvaluationResult{
			Allowed:           true,
			Decision:          "allow",
			Reason:            fmt.Sprintf("Allowed under authenticated policy %q.", matchedPolicy.Name),
			EnforcementMode:   "configured",
			FailClosed:        false,
			MatchedPolicyID:   matchedPolicy.ID,
			MatchedPolicyName: matchedPolicy.Name,
			ClientIP:          clientIP,
			ResolvedIdentity:  identity,
			IdPStatus:         idpStatus.Status,
			EvaluatedSteps:    steps,
		}, nil

	case matchedPolicy.AuthMode == "token":
		if !req.HasValidToken || !req.TokenScopeValid {
			steps = append(steps, models.PolicyEvaluationStep{
				Stage:   "token_auth",
				Outcome: "deny",
				Detail:  "Valid scoped API token required.",
			})
			return &models.PolicyEvaluationResult{
				Allowed:           false,
				Decision:          "deny",
				Reason:            fmt.Sprintf("Valid scoped API token required by policy %q.", matchedPolicy.Name),
				EnforcementMode:   "configured",
				FailClosed:        true,
				MatchedPolicyID:   matchedPolicy.ID,
				MatchedPolicyName: matchedPolicy.Name,
				ClientIP:          clientIP,
				IdPStatus:         idpStatus.Status,
				EvaluatedSteps:    steps,
			}, nil
		}
		steps = append(steps, models.PolicyEvaluationStep{
			Stage:   "token_auth",
			Outcome: "pass",
			Detail:  "Valid scoped token verified.",
		})
		return &models.PolicyEvaluationResult{
			Allowed:           true,
			Decision:          "allow",
			Reason:            fmt.Sprintf("Allowed by token policy %q.", matchedPolicy.Name),
			EnforcementMode:   "configured",
			FailClosed:        false,
			MatchedPolicyID:   matchedPolicy.ID,
			MatchedPolicyName: matchedPolicy.Name,
			ClientIP:          clientIP,
			IdPStatus:         idpStatus.Status,
			EvaluatedSteps:    steps,
		}, nil

	case matchedPolicy.AuthMode == "public" && matchedPolicy.Action == "allow":
		steps = append(steps, models.PolicyEvaluationStep{
			Stage:   "public_allow",
			Outcome: "pass",
			Detail:  "Policy explicitly permits public access after passing IP checks.",
		})
		return &models.PolicyEvaluationResult{
			Allowed:           true,
			Decision:          "allow",
			Reason:            fmt.Sprintf("Allowed by public access policy %q.", matchedPolicy.Name),
			EnforcementMode:   "configured",
			FailClosed:        false,
			MatchedPolicyID:   matchedPolicy.ID,
			MatchedPolicyName: matchedPolicy.Name,
			ClientIP:          clientIP,
			IdPStatus:         idpStatus.Status,
			EvaluatedSteps:    steps,
		}, nil
	}

	return failClosedResult(clientIP, "Unhandled policy combination; failing closed.", steps), nil
}

// ============================================================================
// IP Rules CRUD
// ============================================================================

func (s *SecurityService) ListIPRules(ctx context.Context, principal models.Principal, orgID string) ([]models.IPRule, *apperrors.AppError) {
	if _, _, err := s.requireOrgMembership(ctx, principal, orgID); err != nil {
		return nil, err
	}
	rules, err := s.store.ListIPRules(ctx, orgID)
	if err != nil {
		return nil, apperrors.Internal("Failed to list IP rules.", err)
	}
	return rules, nil
}

func (s *SecurityService) CreateIPRule(ctx context.Context, principal models.Principal, orgID, reqID, sourceIP string, req models.CreateIPRuleRequest) (*models.IPRule, *apperrors.AppError) {
	if err := requireSecurityAdminRole(principal); err != nil {
		return nil, err
	}
	normCIDR, ipVersion, err := models.ValidateCIDR(req.CIDR)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "cidr")
	}
	mode, err := normalizeIPRuleMode(req.Mode)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "mode")
	}
	desc := strings.TrimSpace(req.Description)
	if len(desc) > 200 {
		return nil, apperrors.Validation("description cannot exceed 200 characters", "description")
	}
	sortOrder := 100
	if req.SortOrder != nil {
		if *req.SortOrder < 1 || *req.SortOrder > 10000 {
			return nil, apperrors.Validation("sortOrder must be between 1 and 10000", "sortOrder")
		}
		sortOrder = *req.SortOrder
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	now := s.now()
	rule := models.IPRule{
		ID:             newSecurityID("ipr"),
		OrganizationID: orgID,
		CIDR:           normCIDR,
		IPVersion:      ipVersion,
		Mode:           mode,
		Description:    desc,
		SortOrder:      sortOrder,
		Enabled:        enabled,
		CreatedAt:      now.Format(time.RFC3339),
		UpdatedAt:      now.Format(time.RFC3339),
	}
	created, cErr := s.store.CreateIPRule(ctx, rule)
	if cErr != nil {
		if errors.Is(cErr, repositories.ErrConflict) {
			return nil, apperrors.Conflict("This CIDR and mode rule already exists.", "cidr")
		}
		return nil, apperrors.Internal("Failed to create IP access rule.", cErr)
	}
	s.recordSecurityAndAudit(ctx, principal, orgID, reqID, sourceIP, "ip_rule", "info", "security.ip_rule_created", created.ID, "configured", fmt.Sprintf("Created IPv%d %s rule %s", created.IPVersion, created.Mode, created.CIDR), now)
	return created, nil
}

func (s *SecurityService) UpdateIPRule(ctx context.Context, principal models.Principal, orgID, ruleID, reqID, sourceIP string, req models.UpdateIPRuleRequest) (*models.IPRule, *apperrors.AppError) {
	if err := requireSecurityAdminRole(principal); err != nil {
		return nil, err
	}
	var normCIDR *string
	var ipVersion *int
	if req.CIDR != nil {
		c, v, err := models.ValidateCIDR(*req.CIDR)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "cidr")
		}
		normCIDR = &c
		ipVersion = &v
	}
	if req.Mode != nil {
		m, err := normalizeIPRuleMode(*req.Mode)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "mode")
		}
		req.Mode = &m
	}
	if req.Description != nil {
		d := strings.TrimSpace(*req.Description)
		if len(d) > 200 {
			return nil, apperrors.Validation("description cannot exceed 200 characters", "description")
		}
		req.Description = &d
	}
	if req.SortOrder != nil && (*req.SortOrder < 1 || *req.SortOrder > 10000) {
		return nil, apperrors.Validation("sortOrder must be between 1 and 10000", "sortOrder")
	}
	updated, err := s.store.UpdateIPRule(ctx, orgID, ruleID, req, normCIDR, ipVersion)
	if err != nil {
		if errors.Is(err, repositories.ErrConflict) {
			return nil, apperrors.Conflict("Duplicate CIDR and mode rule.", "cidr")
		}
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("IP rule not found.")
		}
		return nil, apperrors.Internal("Failed to update IP rule.", err)
	}
	now := s.now()
	s.recordSecurityAndAudit(ctx, principal, orgID, reqID, sourceIP, "ip_rule", "info", "security.ip_rule_updated", updated.ID, "configured", fmt.Sprintf("Updated IP rule %s (%s)", updated.CIDR, updated.Mode), now)
	return updated, nil
}

func (s *SecurityService) DeleteIPRule(ctx context.Context, principal models.Principal, orgID, ruleID, reqID, sourceIP string) *apperrors.AppError {
	if err := requireSecurityAdminRole(principal); err != nil {
		return err
	}
	existing, err := s.store.GetIPRule(ctx, orgID, ruleID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("IP rule not found.")
		}
		return apperrors.Internal("Failed to load IP rule.", err)
	}
	if err := s.store.DeleteIPRule(ctx, orgID, ruleID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("IP rule not found.")
		}
		return apperrors.Internal("Failed to delete IP rule.", err)
	}
	s.recordSecurityAndAudit(ctx, principal, orgID, reqID, sourceIP, "ip_rule", "warning", "security.ip_rule_deleted", ruleID, "deleted", fmt.Sprintf("Deleted IP rule %s", existing.CIDR), s.now())
	return nil
}

// ============================================================================
// Rate Limit Rules CRUD
// ============================================================================

func (s *SecurityService) ListRateLimitRules(ctx context.Context, principal models.Principal, orgID string) ([]models.RateLimitRule, *apperrors.AppError) {
	if _, _, err := s.requireOrgMembership(ctx, principal, orgID); err != nil {
		return nil, err
	}
	rules, err := s.store.ListRateLimitRules(ctx, orgID)
	if err != nil {
		return nil, apperrors.Internal("Failed to list rate limit rules.", err)
	}
	return rules, nil
}

func (s *SecurityService) CreateRateLimitRule(ctx context.Context, principal models.Principal, orgID, reqID, sourceIP string, req models.CreateRateLimitRuleRequest) (*models.RateLimitRule, *apperrors.AppError) {
	if err := requireSecurityAdminRole(principal); err != nil {
		return nil, err
	}
	name, err := models.ValidatePolicyName(req.Name)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "name")
	}
	windowSec := 60
	if req.WindowSec != nil {
		windowSec = *req.WindowSec
	}
	burst := 20
	if req.Burst != nil {
		burst = *req.Burst
	}
	scope, pathPattern, action, err := models.ValidateRateLimitRuleInput(req.Scope, req.PathPattern, req.RequestsPerMinute, windowSec, burst, req.Action)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "")
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	tunnelID := strings.TrimSpace(req.TunnelID)
	tunnelName := ""
	if tunnelID != "" {
		t, tErr := s.store.GetTunnel(ctx, orgID, tunnelID)
		if tErr != nil {
			if errors.Is(tErr, repositories.ErrNotFound) {
				return nil, apperrors.Validation("Selected tunnel does not belong to this organization.", "tunnelId")
			}
			return nil, apperrors.Internal("Failed to verify tunnel ownership.", tErr)
		}
		tunnelName = t.Name
	}

	enforcementStatus := "Edge Data Plane Pending"
	if scope == "per_ip" && tunnelID == "" {
		enforcementStatus = "Control API Enforced"
	}

	now := s.now()
	rule := models.RateLimitRule{
		ID:                newSecurityID("rlr"),
		OrganizationID:    orgID,
		TunnelID:          tunnelID,
		TunnelName:        tunnelName,
		Name:              name,
		Scope:             scope,
		PathPattern:       pathPattern,
		RequestsPerMinute: req.RequestsPerMinute,
		WindowSec:         windowSec,
		Burst:             burst,
		Action:            action,
		Enabled:           enabled,
		EnforcementStatus: enforcementStatus,
		CreatedAt:         now.Format(time.RFC3339),
		UpdatedAt:         now.Format(time.RFC3339),
	}
	created, cErr := s.store.CreateRateLimitRule(ctx, rule)
	if cErr != nil {
		if errors.Is(cErr, repositories.ErrConflict) {
			return nil, apperrors.Conflict("A rate limit rule with this name already exists.", "name")
		}
		return nil, apperrors.Internal("Failed to create rate limit rule.", cErr)
	}
	s.recordSecurityAndAudit(ctx, principal, orgID, reqID, sourceIP, "rate_limit", "info", "security.rate_limit_created", created.ID, "enforced", fmt.Sprintf("Created rate limit rule %q (%d req/%ds)", created.Name, created.RequestsPerMinute, created.WindowSec), now)
	return created, nil
}

func (s *SecurityService) UpdateRateLimitRule(ctx context.Context, principal models.Principal, orgID, ruleID, reqID, sourceIP string, req models.UpdateRateLimitRuleRequest) (*models.RateLimitRule, *apperrors.AppError) {
	if err := requireSecurityAdminRole(principal); err != nil {
		return nil, err
	}
	existing, err := s.store.GetRateLimitRule(ctx, orgID, ruleID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Rate limit rule not found.")
		}
		return nil, apperrors.Internal("Failed to load rate limit rule.", err)
	}

	nextName := existing.Name
	if req.Name != nil {
		n, vErr := models.ValidatePolicyName(*req.Name)
		if vErr != nil {
			return nil, apperrors.Validation(vErr.Error(), "name")
		}
		nextName = n
		req.Name = &nextName
	}
	nextScope := existing.Scope
	if req.Scope != nil {
		nextScope = *req.Scope
	}
	nextPath := existing.PathPattern
	if req.PathPattern != nil {
		nextPath = *req.PathPattern
	}
	nextRPM := existing.RequestsPerMinute
	if req.RequestsPerMinute != nil {
		nextRPM = *req.RequestsPerMinute
	}
	nextWin := existing.WindowSec
	if req.WindowSec != nil {
		nextWin = *req.WindowSec
	}
	nextBurst := existing.Burst
	if req.Burst != nil {
		nextBurst = *req.Burst
	}
	nextAction := existing.Action
	if req.Action != nil {
		nextAction = *req.Action
	}
	sNorm, pNorm, aNorm, vErr := models.ValidateRateLimitRuleInput(nextScope, nextPath, nextRPM, nextWin, nextBurst, nextAction)
	if vErr != nil {
		return nil, apperrors.Validation(vErr.Error(), "")
	}
	if req.Scope != nil {
		req.Scope = &sNorm
	}
	if req.PathPattern != nil {
		req.PathPattern = &pNorm
	}
	if req.Action != nil {
		req.Action = &aNorm
	}

	tunnelName := existing.TunnelName
	if req.TunnelID != nil {
		tid := strings.TrimSpace(*req.TunnelID)
		req.TunnelID = &tid
		if tid == "" {
			tunnelName = ""
		} else {
			t, tErr := s.store.GetTunnel(ctx, orgID, tid)
			if tErr != nil {
				if errors.Is(tErr, repositories.ErrNotFound) {
					return nil, apperrors.Validation("Selected tunnel does not belong to this organization.", "tunnelId")
				}
				return nil, apperrors.Internal("Failed to verify tunnel ownership.", tErr)
			}
			tunnelName = t.Name
		}
	}

	updated, uErr := s.store.UpdateRateLimitRule(ctx, orgID, ruleID, req, tunnelName)
	if uErr != nil {
		if errors.Is(uErr, repositories.ErrConflict) {
			return nil, apperrors.Conflict("A rate limit rule with this name already exists.", "name")
		}
		return nil, apperrors.Internal("Failed to update rate limit rule.", uErr)
	}
	s.recordSecurityAndAudit(ctx, principal, orgID, reqID, sourceIP, "rate_limit", "info", "security.rate_limit_updated", updated.ID, "enforced", fmt.Sprintf("Updated rate limit rule %q", updated.Name), s.now())
	return updated, nil
}

func (s *SecurityService) DeleteRateLimitRule(ctx context.Context, principal models.Principal, orgID, ruleID, reqID, sourceIP string) *apperrors.AppError {
	if err := requireSecurityAdminRole(principal); err != nil {
		return err
	}
	existing, err := s.store.GetRateLimitRule(ctx, orgID, ruleID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Rate limit rule not found.")
		}
		return apperrors.Internal("Failed to load rate limit rule.", err)
	}
	if err := s.store.DeleteRateLimitRule(ctx, orgID, ruleID); err != nil {
		return apperrors.Internal("Failed to delete rate limit rule.", err)
	}
	s.recordSecurityAndAudit(ctx, principal, orgID, reqID, sourceIP, "rate_limit", "warning", "security.rate_limit_deleted", ruleID, "deleted", fmt.Sprintf("Deleted rate limit rule %q", existing.Name), s.now())
	return nil
}

// ============================================================================
// API Tokens (Create, List, Revoke) — Plaintext Returned Once Only
// ============================================================================

func (s *SecurityService) ListAPITokens(ctx context.Context, principal models.Principal, orgID string) ([]models.APITokenSummary, *apperrors.AppError) {
	if _, _, err := s.requireOrgMembership(ctx, principal, orgID); err != nil {
		return nil, err
	}
	tokens, err := s.store.ListAPITokens(ctx, orgID, s.now())
	if err != nil {
		return nil, apperrors.Internal("Failed to list API tokens.", err)
	}
	return tokens, nil
}

func (s *SecurityService) CreateAPIToken(ctx context.Context, principal models.Principal, orgID, reqID, sourceIP string, req models.CreateAPITokenRequest) (*models.CreateAPITokenResponse, *apperrors.AppError) {
	if err := requireTokenWriteRole(principal); err != nil {
		return nil, err
	}
	name, err := models.ValidatePolicyName(req.Name)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "name")
	}
	scopes, err := models.NormalizeAPITokenScopes(req.Scopes)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "scopes")
	}
	days := req.ExpiresDays
	if days < 1 || days > 365 {
		return nil, apperrors.Validation("expiresDays must be between 1 and 365", "expiresDays")
	}

	rawSecret, tokenHash, tokErr := auth.GenerateOpaqueToken(32)
	if tokErr != nil {
		return nil, apperrors.Internal("Failed to generate API token.", tokErr)
	}
	plaintext := "mql_tok_" + rawSecret
	tokenHash = auth.HashToken(plaintext)
	prefix := plaintext[:15]

	now := s.now()
	rec := models.APITokenRecord{
		ID:             newSecurityID("tok"),
		Name:           name,
		TokenPrefix:    prefix,
		TokenHash:      tokenHash,
		UserID:         principal.UserID,
		UserEmail:      principal.Email,
		UserRole:       principal.Role,
		CreatedByEmail: principal.Email,
		OrganizationID: orgID,
		Scopes:         scopes,
		ExpiresAt:      now.Add(time.Duration(days) * 24 * time.Hour),
		CreatedAt:      now,
	}

	summary, cErr := s.store.CreateAPIToken(ctx, rec)
	if cErr != nil {
		return nil, apperrors.Internal("Failed to store API token.", cErr)
	}

	s.recordSecurityAndAudit(ctx, principal, orgID, reqID, sourceIP, "api_token", "info", "api_token.created", summary.ID, "created", fmt.Sprintf("Issued API token %q (%s...)", summary.Name, summary.TokenPrefix), now)
	return &models.CreateAPITokenResponse{
		Token:          *summary,
		PlaintextToken: plaintext,
		Notice:         "Copy this API token now. Only its SHA-256 digest is stored on the server; it cannot be displayed again.",
	}, nil
}

func (s *SecurityService) RevokeAPIToken(ctx context.Context, principal models.Principal, orgID, tokenID, reqID, sourceIP string) (*models.APITokenSummary, *apperrors.AppError) {
	if err := requireTokenWriteRole(principal); err != nil {
		return nil, err
	}
	now := s.now()
	summary, err := s.store.RevokeAPIToken(ctx, orgID, tokenID, now)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("API token not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to revoke API token.", err)
	}
	s.recordSecurityAndAudit(ctx, principal, orgID, reqID, sourceIP, "api_token", "warning", "api_token.revoked", summary.ID, "revoked", fmt.Sprintf("Revoked API token %q (%s...)", summary.Name, summary.TokenPrefix), now)
	return summary, nil
}

// ============================================================================
// Session Security (List & Immediate Revocation)
// ============================================================================

func (s *SecurityService) ListActiveSessions(ctx context.Context, principal models.Principal) ([]models.ActiveSessionInfo, *apperrors.AppError) {
	sessions, err := s.store.ListActiveRefreshSessions(ctx, principal.UserID, principal.SessionID, principal.FamilyID, s.now())
	if err != nil {
		return nil, apperrors.Internal("Failed to list active sessions.", err)
	}
	return sessions, nil
}

func (s *SecurityService) RevokeSession(ctx context.Context, principal models.Principal, sessionID, reqID, sourceIP string) *apperrors.AppError {
	now := s.now()
	_, err := s.store.RevokeRefreshSessionByID(ctx, principal.UserID, sessionID, now)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Active session not found.")
		}
		return apperrors.Internal("Failed to revoke session.", err)
	}
	if principal.DefaultOrgID != "" {
		s.recordSecurityAndAudit(ctx, principal, principal.DefaultOrgID, reqID, sourceIP, "session", "warning", "session.revoked", sessionID, "revoked", fmt.Sprintf("Revoked active session %s", sessionID), now)
	}
	return nil
}

func (s *SecurityService) RevokeOtherSessions(ctx context.Context, principal models.Principal, reqID, sourceIP string) (int, *apperrors.AppError) {
	now := s.now()
	revokedCount, err := s.store.RevokeOtherRefreshSessions(ctx, principal.UserID, principal.SessionID, principal.FamilyID, now)
	if err != nil {
		return 0, apperrors.Internal("Failed to revoke other active sessions.", err)
	}
	if principal.DefaultOrgID != "" {
		s.recordSecurityAndAudit(ctx, principal, principal.DefaultOrgID, reqID, sourceIP, "session", "warning", "session.revoked_others", principal.UserID, "revoked", fmt.Sprintf("Revoked %d other active session(s)", revokedCount), now)
	}
	return revokedCount, nil
}

// ============================================================================
// Security Events & Immutable Audit Logs (Read-Only)
// ============================================================================

func (s *SecurityService) ListSecurityEvents(ctx context.Context, principal models.Principal, orgID string, filter models.SecurityEventFilter) ([]models.SecurityEvent, models.Pagination, *apperrors.AppError) {
	if _, _, err := s.requireOrgMembership(ctx, principal, orgID); err != nil {
		return nil, models.Pagination{}, err
	}
	events, total, err := s.store.ListSecurityEvents(ctx, orgID, filter)
	if err != nil {
		return nil, models.Pagination{}, apperrors.Internal("Failed to list security events.", err)
	}
	return events, buildPagination(filter.Page, filter.PageSize, total), nil
}

func (s *SecurityService) ListAuditLogs(ctx context.Context, principal models.Principal, orgID string, filter models.AuditLogFilter) ([]models.AuditEvent, models.Pagination, *apperrors.AppError) {
	if _, _, err := s.requireOrgMembership(ctx, principal, orgID); err != nil {
		return nil, models.Pagination{}, err
	}
	logs, total, err := s.store.ListAuditEventsFiltered(ctx, orgID, filter)
	if err != nil {
		return nil, models.Pagination{}, apperrors.Internal("Failed to list organization audit logs.", err)
	}
	return logs, buildPagination(filter.Page, filter.PageSize, total), nil
}

func (s *SecurityService) RecordRateLimitTrigger(ctx context.Context, principal models.Principal, orgID, reqID, sourceIP, targetPath, ruleName, action string) {
	now := s.now()
	severity := "warning"
	if action == "block_429" {
		severity = "critical"
	}
	s.recordSecurityAndAudit(ctx, principal, orgID, reqID, sourceIP, "rate_limit", severity, "rate_limit.triggered", targetPath, action, fmt.Sprintf("Rate limit rule %q triggered on %s (%s)", ruleName, targetPath, action), now)
}

func (s *SecurityService) requireOrgMembership(ctx context.Context, principal models.Principal, orgID string) (bool, string, *apperrors.AppError) {
	isMember, role, err := s.store.UserBelongsToOrganization(ctx, principal.UserID, orgID)
	if err != nil {
		return false, "", apperrors.Internal("Failed to verify organization membership.", err)
	}
	if !isMember {
		return false, "", apperrors.Forbidden("You are not a member of this organization.")
	}
	return true, role, nil
}

func requireSecurityAdminRole(principal models.Principal) *apperrors.AppError {
	switch principal.Role {
	case "Super Admin", "Organization Admin":
		return nil
	default:
		return apperrors.Forbidden("Only Organization Admin or Super Admin roles can modify security policies, IP rules, or rate limits.")
	}
}

func requireTokenWriteRole(principal models.Principal) *apperrors.AppError {
	switch principal.Role {
	case "Super Admin", "Organization Admin", "Developer":
		return nil
	default:
		return apperrors.Forbidden("Viewer role cannot create or revoke API tokens.")
	}
}

func (s *SecurityService) recordSecurityAndAudit(
	ctx context.Context,
	principal models.Principal,
	orgID, reqID, sourceIP, category, severity, action, target, outcome, message string,
	now time.Time,
) {
	cleanMsg := models.RedactSensitiveText(message)
	secEvent := models.SecurityEvent{
		ID:              newSecurityID("sec"),
		OrganizationID:  orgID,
		ActorID:         principal.UserID,
		ActorEmail:      principal.Email,
		Category:        category,
		Severity:        severity,
		EventType:       action,
		SourceIP:        sourceIP,
		Target:          target,
		Outcome:         outcome,
		EnforcementMode: "enforced",
		Message:         cleanMsg,
		CreatedAt:       now.Format(time.RFC3339),
	}
	_ = s.store.CreateSecurityEvent(ctx, secEvent)
	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             newSecurityID("aud"),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         action,
		Target:         target,
		CorrelationID:  reqID,
		SourceIP:       sourceIP,
		CreatedAt:      now,
	})

	logLvl := "INFO"
	if strings.EqualFold(severity, "warning") {
		logLvl = "WARN"
	} else if strings.EqualFold(severity, "critical") {
		logLvl = "ERROR"
	}
	logEntry := models.SanitizeLogEntry(models.LogEntry{
		ID:             newSecurityID("log"),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		SourceIP:       sourceIP,
		Category:       models.LogCategorySecurity,
		Action:         action,
		Timestamp:      now.Format(time.RFC3339),
		Level:          logLvl,
		Component:      "security-engine",
		CorrelationID:  reqID,
		Message:        cleanMsg,
		Metadata: map[string]any{
			"target":          target,
			"outcome":         outcome,
			"securityCategory": category,
		},
	})
	_ = s.store.CreateLogEntry(ctx, logEntry)

	if s.broadcaster != nil {
		ts := now.UTC().Format(time.RFC3339)
		s.broadcaster.BroadcastToOrg(orgID, models.WSEvent{
			Version:        "1",
			Type:           models.WSEventSecurityEvent,
			OrganizationID: orgID,
			Timestamp:      ts,
			Payload:        secEvent,
		})
		s.broadcaster.BroadcastToOrg(orgID, models.WSEvent{
			Version:        "1",
			Type:           models.WSEventLogEntry,
			OrganizationID: orgID,
			Timestamp:      ts,
			Payload:        logEntry,
		})
		s.broadcaster.BroadcastToOrg(orgID, models.WSEvent{
			Version:        "1",
			Type:           models.WSEventDashboardRefresh,
			OrganizationID: orgID,
			Timestamp:      ts,
			Payload: map[string]any{
				"scope":  "security",
				"action": action,
			},
		})
	}
}

func failClosedResult(clientIP, reason string, steps []models.PolicyEvaluationStep) *models.PolicyEvaluationResult {
	return &models.PolicyEvaluationResult{
		Allowed:         false,
		Decision:        "deny",
		Reason:          reason,
		EnforcementMode: "configured",
		FailClosed:      true,
		ClientIP:        clientIP,
		EvaluatedSteps:  steps,
	}
}

func normalizeIPRuleMode(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "allowlist", "allow":
		return "Allowlist", nil
	case "blocklist", "denylist", "deny", "block":
		return "Blocklist", nil
	default:
		return "", fmt.Errorf("mode must be Allowlist or Blocklist")
	}
}

func hostnameMatchesPattern(pattern, host string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	h := strings.ToLower(strings.TrimSpace(host))
	if p == "" || p == "*" {
		return true
	}
	if h == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:] // ".example.com"
		return strings.HasSuffix(h, suffix) && len(h) > len(suffix)
	}
	return p == h
}

func identityMatchesAny(identity string, patterns []string) bool {
	id := strings.ToLower(strings.TrimSpace(identity))
	if id == "" {
		return false
	}
	for _, raw := range patterns {
		pat := strings.ToLower(strings.TrimSpace(raw))
		if pat == "*" || pat == id {
			return true
		}
		if strings.HasPrefix(pat, "*@") && strings.HasSuffix(id, pat[1:]) {
			return true
		}
	}
	return false
}

func newSecurityID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}
