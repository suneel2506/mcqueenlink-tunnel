package services

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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

// AuthService orchestrates customer registration, Argon2id login, email verification,
// password resets, and rotating refresh token sessions.
type AuthService struct {
	store     repositories.Store
	cfg       config.Config
	jwtSecret []byte
	logger    *slog.Logger
	nowFunc   func() time.Time
}

// NewAuthService creates an AuthService bound to persistent Store and validated Config.
func NewAuthService(store repositories.Store, cfg config.Config, logger *slog.Logger) *AuthService {
	if logger == nil {
		logger = slog.Default()
	}
	return &AuthService{
		store:     store,
		cfg:       cfg,
		jwtSecret: []byte(cfg.AuthJWTSecret),
		logger:    logger,
		nowFunc:   func() time.Time { return time.Now().UTC() },
	}
}

// SetClock overrides the time source for deterministic expiry tests.
func (s *AuthService) SetClock(fn func() time.Time) {
	if fn != nil {
		s.nowFunc = fn
	}
}

func (s *AuthService) now() time.Time {
	return s.nowFunc().UTC()
}

func (s *AuthService) isDevOrTest() bool {
	return s.cfg.AppEnv == "development" || s.cfg.AppEnv == "test"
}

// Register creates a free user account, a personal organization workspace,
// an initial Organization Admin membership (never Super Admin), and an email verification token.
func (s *AuthService) Register(ctx context.Context, req models.RegisterRequest, reqID, sourceIP string) (*models.RegisterResponse, *apperrors.AppError) {
	fullName, err := models.ValidateFullName(req.FullName)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "fullName")
	}

	email, err := models.ValidateEmail(req.Email)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "email")
	}

	if err := models.ValidatePasswordStrength(req.Password); err != nil {
		return nil, apperrors.Validation(err.Error(), "password")
	}

	if req.Password != req.ConfirmPassword {
		return nil, apperrors.Validation("Passwords do not match.", "confirmPassword")
	}

	if !req.AcceptTerms {
		return nil, apperrors.Validation("You must accept the Fair Use Policy, Terms, and Privacy Policy.", "acceptTerms")
	}

	workspaceName, err := models.ValidateWorkspaceName(req.WorkspaceName, fullName)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "workspaceName")
	}

	// Reject duplicate email early before Argon2id work.
	if existing, lookupErr := s.store.FindUserByEmail(ctx, email); lookupErr == nil && existing != nil {
		return nil, apperrors.Conflict("An account with this email address already exists.", "email")
	} else if lookupErr != nil && !errors.Is(lookupErr, repositories.ErrNotFound) {
		return nil, apperrors.Internal("Unable to verify email availability.", lookupErr)
	}

	passwordHash, err := auth.HashPassword(req.Password)
	if err != nil {
		return nil, apperrors.Internal("Failed to secure password credentials.", err)
	}

	now := s.now()
	userID := newAuthID("usr")
	orgID := newAuthID("org")
	slugSuffix := randomHex(3)
	orgSlug := fmt.Sprintf("%s-%s", models.SlugifyWorkspace(workspaceName), slugSuffix)

	termsAt := now
	userRec := models.UserRecord{
		ID:              userID,
		Name:            fullName,
		Email:           email,
		PasswordHash:    passwordHash,
		Status:          "Active",
		MFAEnabled:      false,
		TermsAcceptedAt: &termsAt,
		CreatedAt:       now,
	}

	var rawVerifyToken string
	var verifyTokenRec *models.OneTimeToken
	if s.cfg.AuthRequireEmailVerification {
		rawTok, hashHex, tokErr := auth.GenerateOpaqueToken(32)
		if tokErr != nil {
			return nil, apperrors.Internal("Failed to generate verification token.", tokErr)
		}
		rawVerifyToken = rawTok
		verifyTokenRec = &models.OneTimeToken{
			ID:        newAuthID("evf"),
			UserID:    userID,
			TokenHash: hashHex,
			ExpiresAt: now.Add(s.cfg.AuthEmailVerifyTTL),
			CreatedAt: now,
		}
	} else {
		verifiedAt := now
		userRec.EmailVerifiedAt = &verifiedAt
	}

	org := models.Organization{
		ID:          orgID,
		Name:        workspaceName,
		Slug:        orgSlug,
		Description: "Personal workspace provisioned automatically on registration.",
		AvatarURL:   "",
		Plan:        "Free Public Platform",
		Region:      "Public Relay / Debian Linux",
		Status:      "Active",
		IsPersonal:  true,
		OwnerUserID: userID,
		CallerRole:  "Organization Admin",
		CreatedAt:   now.Format("2006-01-02"),
		MemberCount: 1,
	}

	// Server-enforced initial role: always Organization Admin for the user's own personal workspace.
	// Never Super Admin and never derived from client input.
	const initialRole = "Organization Admin"

	if err := s.store.RegisterUserWithWorkspace(ctx, userRec, org, initialRole, verifyTokenRec); err != nil {
		if errors.Is(err, repositories.ErrConflict) {
			return nil, apperrors.Conflict("An account with this email address already exists.", "email")
		}
		return nil, apperrors.Internal("Failed to create account and personal workspace.", err)
	}

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             newAuthID("aud"),
		OrganizationID: org.ID,
		ActorID:        userRec.ID,
		ActorEmail:     userRec.Email,
		ActorRole:      initialRole,
		Action:         "user.registered",
		Target:         org.ID,
		CorrelationID:  reqID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"workspaceSlug":             org.Slug,
			"emailVerificationRequired": s.cfg.AuthRequireEmailVerification,
		},
		CreatedAt: now,
	})
	_ = s.store.CreateLogEntry(ctx, models.SanitizeLogEntry(models.LogEntry{
		ID:             newAuthID("log"),
		OrganizationID: org.ID,
		ActorID:        userRec.ID,
		ActorEmail:     userRec.Email,
		SourceIP:       sourceIP,
		Category:       models.LogCategoryAuthentication,
		Action:         "user.registered",
		Timestamp:      now.Format(time.RFC3339),
		Level:          "INFO",
		Component:      "auth-service",
		CorrelationID:  reqID,
		Message:        fmt.Sprintf("Account registered for %s with personal workspace %s.", userRec.Email, org.Name),
	}))

	s.logger.Info("auth_user_registered",
		slog.String("request_id", reqID),
		slog.String("user_id", userRec.ID),
		slog.String("organization_id", org.ID),
		slog.Bool("email_verification_required", s.cfg.AuthRequireEmailVerification),
	)

	resp := &models.RegisterResponse{
		User:                      toPublicUser(userRec, initialRole, org.ID),
		Organization:              org,
		EmailVerificationRequired: s.cfg.AuthRequireEmailVerification,
		Message:                   "Account and personal workspace created. Please verify your email address before signing in.",
	}
	if !s.cfg.AuthRequireEmailVerification {
		resp.Message = "Account and personal workspace created. You can now sign in."
	}
	if s.isDevOrTest() && rawVerifyToken != "" {
		resp.DevVerificationToken = rawVerifyToken
	}

	return resp, nil
}

// VerifyEmail validates a single-use email verification token and activates sign-in for the user.
func (s *AuthService) VerifyEmail(ctx context.Context, rawToken, reqID, sourceIP string) (*models.VerifyEmailResponse, *apperrors.AppError) {
	trimmed := strings.TrimSpace(rawToken)
	if len(trimmed) < 16 {
		return nil, apperrors.Validation("Provide a valid email verification token.", "token")
	}

	now := s.now()
	tok, err := s.store.ConsumeEmailVerificationToken(ctx, auth.HashToken(trimmed), now)
	if err != nil {
		switch {
		case errors.Is(err, repositories.ErrNotFound):
			return nil, apperrors.BadRequest("INVALID_TOKEN", "Verification link is invalid or unrecognized.", "token")
		case errors.Is(err, repositories.ErrTokenUsed):
			return nil, apperrors.BadRequest("TOKEN_ALREADY_USED", "This verification link has already been used.", "token")
		case errors.Is(err, repositories.ErrTokenExpired):
			return nil, apperrors.BadRequest("TOKEN_EXPIRED", "This verification link has expired. Please request a new one.", "token")
		default:
			return nil, apperrors.Internal("Failed to verify email token.", err)
		}
	}

	if err := s.store.MarkUserEmailVerified(ctx, tok.UserID, now); err != nil {
		return nil, apperrors.Internal("Failed to mark account email as verified.", err)
	}

	user, err := s.store.FindUserByID(ctx, tok.UserID)
	if err != nil {
		return nil, apperrors.Internal("Failed to load verified account.", err)
	}

	orgs, _, _ := s.store.ListOrganizationsForUser(ctx, user.ID, 1, 10)
	if len(orgs) > 0 {
		_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
			ID:             newAuthID("aud"),
			OrganizationID: orgs[0].ID,
			ActorID:        user.ID,
			ActorEmail:     user.Email,
			ActorRole:      "Organization Admin",
			Action:         "user.email_verified",
			Target:         user.ID,
			CorrelationID:  reqID,
			SourceIP:       sourceIP,
			CreatedAt:      now,
		})
	}

	return &models.VerifyEmailResponse{
		Verified: true,
		Email:    user.Email,
		Message:  "Email address verified. You may now sign in to your MCQUEENLINK workspace.",
	}, nil
}

// Login authenticates credentials via Argon2id, checks email verification, and issues
// a short-lived HS256 access token plus a rotating opaque refresh token.
func (s *AuthService) Login(ctx context.Context, req models.LoginRequest, reqID, sourceIP, userAgent string) (*models.AuthSessionResponse, string, *apperrors.AppError) {
	email, err := models.ValidateEmail(req.Email)
	if err != nil {
		return nil, "", apperrors.Validation("Enter a valid email address.", "email")
	}
	if strings.TrimSpace(req.Password) == "" {
		return nil, "", apperrors.Validation("Password is required.", "password")
	}

	user, err := s.store.FindUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			auth.DummyPasswordCheck(req.Password)
			return nil, "", apperrors.Unauthorized("Invalid email address or password.")
		}
		return nil, "", apperrors.Internal("Failed to process sign-in.", err)
	}

	ok, verifyErr := auth.VerifyPassword(req.Password, user.PasswordHash)
	if verifyErr != nil || !ok {
		orgs, _, _ := s.store.ListOrganizationsForUser(ctx, user.ID, 1, 1)
		if len(orgs) > 0 {
			now := s.now()
			_ = s.store.CreateSecurityEvent(ctx, models.SecurityEvent{
				ID:              newAuthID("sec"),
				OrganizationID:  orgs[0].ID,
				ActorID:         user.ID,
				ActorEmail:      user.Email,
				Category:        "auth",
				Severity:        "warning",
				EventType:       "auth.login_failed",
				SourceIP:        sourceIP,
				Target:          user.Email,
				Outcome:         "denied",
				EnforcementMode: "enforced",
				Message:         "Failed password authentication attempt.",
				CreatedAt:       now.Format(time.RFC3339),
			})
			_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
				ID:             newAuthID("aud"),
				OrganizationID: orgs[0].ID,
				ActorID:        user.ID,
				ActorEmail:     user.Email,
				ActorRole:      orgs[0].CallerRole,
				Action:         "auth.login_failed",
				Target:         user.Email,
				CorrelationID:  reqID,
				SourceIP:       sourceIP,
				CreatedAt:      now,
			})
			_ = s.store.CreateLogEntry(ctx, models.SanitizeLogEntry(models.LogEntry{
				ID:             newAuthID("log"),
				OrganizationID: orgs[0].ID,
				ActorID:        user.ID,
				ActorEmail:     user.Email,
				SourceIP:       sourceIP,
				Category:       models.LogCategoryAuthentication,
				Action:         "auth.login_failed",
				Timestamp:      now.Format(time.RFC3339),
				Level:          "WARN",
				Component:      "auth-service",
				CorrelationID:  reqID,
				Message:        fmt.Sprintf("Failed sign-in attempt for %s from %s.", user.Email, sourceIP),
			}))
		}
		return nil, "", apperrors.Unauthorized("Invalid email address or password.")
	}

	if user.Status == "Suspended" {
		orgs, _, _ := s.store.ListOrganizationsForUser(ctx, user.ID, 1, 1)
		if len(orgs) > 0 {
			_ = s.store.CreateSecurityEvent(ctx, models.SecurityEvent{
				ID:              newAuthID("sec"),
				OrganizationID:  orgs[0].ID,
				ActorID:         user.ID,
				ActorEmail:      user.Email,
				Category:        "auth",
				Severity:        "critical",
				EventType:       "auth.suspended_login_blocked",
				SourceIP:        sourceIP,
				Target:          user.Email,
				Outcome:         "blocked",
				EnforcementMode: "enforced",
				Message:         "Suspended user account sign-in attempt rejected.",
				CreatedAt:       s.now().Format(time.RFC3339),
			})
		}
		return nil, "", apperrors.Forbidden("This account has been suspended. Contact platform support.")
	}

	if s.cfg.AuthRequireEmailVerification && user.EmailVerifiedAt == nil {
		return nil, "", apperrors.EmailNotVerified("Please verify your email address before signing in.")
	}

	return s.issueFreshSession(ctx, *user, "", reqID, sourceIP, userAgent, "user.login")
}

// Refresh rotates an active refresh session and revokes the entire token family if reuse is detected.
func (s *AuthService) Refresh(ctx context.Context, rawRefreshToken, reqID, sourceIP, userAgent string) (*models.AuthSessionResponse, string, *apperrors.AppError) {
	trimmed := strings.TrimSpace(rawRefreshToken)
	if trimmed == "" {
		return nil, "", apperrors.Unauthorized("Refresh session cookie is missing.")
	}

	now := s.now()
	tokenHash := auth.HashToken(trimmed)
	sess, err := s.store.FindRefreshSessionByHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, "", apperrors.Unauthorized("Invalid or expired session.")
		}
		return nil, "", apperrors.Internal("Failed to look up refresh session.", err)
	}

	// Token replay / reuse detection: if already rotated or revoked, revoke the entire session family.
	if sess.RotatedAt != nil || sess.RevokedAt != nil {
		_ = s.store.RevokeRefreshFamily(ctx, sess.FamilyID, now)
		orgs, _, _ := s.store.ListOrganizationsForUser(ctx, sess.UserID, 1, 1)
		if len(orgs) > 0 {
			_ = s.store.CreateSecurityEvent(ctx, models.SecurityEvent{
				ID:              newAuthID("sec"),
				OrganizationID:  orgs[0].ID,
				ActorID:         sess.UserID,
				Category:        "session",
				Severity:        "critical",
				EventType:       "session.refresh_replay_detected",
				SourceIP:        sourceIP,
				Target:          sess.FamilyID,
				Outcome:         "family_revoked",
				EnforcementMode: "enforced",
				Message:         "Rotated or revoked refresh token replayed; revoked entire session family.",
				CreatedAt:       now.Format(time.RFC3339),
			})
		}
		s.logger.Warn("auth_refresh_reuse_detected",
			slog.String("request_id", reqID),
			slog.String("user_id", sess.UserID),
			slog.String("family_id", sess.FamilyID),
			slog.String("remote_ip", sourceIP),
		)
		return nil, "", apperrors.Unauthorized("Session token reuse detected. All sessions in this family were revoked; please sign in again.")
	}

	if now.After(sess.ExpiresAt) {
		_ = s.store.RevokeRefreshSessionByHash(ctx, tokenHash, now)
		return nil, "", apperrors.Unauthorized("Session has expired. Please sign in again.")
	}

	user, err := s.store.FindUserByID(ctx, sess.UserID)
	if err != nil {
		return nil, "", apperrors.Unauthorized("Account not found.")
	}
	if user.Status == "Suspended" {
		_ = s.store.RevokeAllUserRefreshSessions(ctx, user.ID, now)
		return nil, "", apperrors.Forbidden("This account has been suspended.")
	}

	orgs, defaultOrgID, defaultRole, appErr := s.resolveUserOrganizations(ctx, user.ID)
	if appErr != nil {
		return nil, "", appErr
	}

	rawNextRefresh, nextRefreshHash, tokErr := auth.GenerateOpaqueToken(32)
	if tokErr != nil {
		return nil, "", apperrors.Internal("Failed to rotate refresh token.", tokErr)
	}

	nextSess := models.RefreshSession{
		ID:        newAuthID("ses"),
		UserID:    user.ID,
		FamilyID:  sess.FamilyID,
		TokenHash: nextRefreshHash,
		UserAgent: truncateString(userAgent, 255),
		IPAddress: truncateString(sourceIP, 64),
		ExpiresAt: now.Add(s.cfg.AuthRefreshTTL),
		CreatedAt: now,
	}

	if err := s.store.RotateRefreshSession(ctx, sess.ID, nextSess, now); err != nil {
		// Concurrent replay race on the same refresh token revokes the family.
		_ = s.store.RevokeRefreshFamily(ctx, sess.FamilyID, now)
		return nil, "", apperrors.Unauthorized("Session could not be rotated. Please sign in again.")
	}

	accessToken, appErr := s.signUserAccessToken(*user, defaultOrgID, defaultRole, nextSess.ID, nextSess.FamilyID, now)
	if appErr != nil {
		return nil, "", appErr
	}

	_ = s.store.UpdateUserLastActive(ctx, user.ID, now)

	return &models.AuthSessionResponse{
		AccessToken:      accessToken,
		TokenType:        "Bearer",
		ExpiresInSeconds: int64(s.cfg.AuthAccessTTL.Seconds()),
		User:             toPublicUser(*user, defaultRole, defaultOrgID),
		Organizations:    orgs,
	}, rawNextRefresh, nil
}

// Logout revokes the caller's refresh session server-side.
func (s *AuthService) Logout(ctx context.Context, rawRefreshToken, reqID, sourceIP string) *apperrors.AppError {
	trimmed := strings.TrimSpace(rawRefreshToken)
	if trimmed == "" {
		return nil
	}
	now := s.now()
	tokenHash := auth.HashToken(trimmed)
	sess, err := s.store.FindRefreshSessionByHash(ctx, tokenHash)
	if err == nil && sess != nil {
		_ = s.store.RevokeRefreshSessionByHash(ctx, tokenHash, now)
		orgs, _, _ := s.store.ListOrganizationsForUser(ctx, sess.UserID, 1, 5)
		user, _ := s.store.FindUserByID(ctx, sess.UserID)
		if len(orgs) > 0 && user != nil {
			_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
				ID:             newAuthID("aud"),
				OrganizationID: orgs[0].ID,
				ActorID:        user.ID,
				ActorEmail:     user.Email,
				ActorRole:      "Organization Admin",
				Action:         "user.logout",
				Target:         sess.ID,
				CorrelationID:  reqID,
				SourceIP:       sourceIP,
				CreatedAt:      now,
			})
		}
	}
	return nil
}

// ForgotPassword creates a hashed single-use password reset token while returning
// a constant, non-enumerating success response regardless of whether the email exists.
func (s *AuthService) ForgotPassword(ctx context.Context, req models.ForgotPasswordRequest, reqID, sourceIP string) (*models.ForgotPasswordResponse, *apperrors.AppError) {
	email, err := models.ValidateEmail(req.Email)
	if err != nil {
		return nil, apperrors.Validation("Enter a valid email address.", "email")
	}

	resp := &models.ForgotPasswordResponse{
		Submitted: true,
		Message:   "If an account exists for that email address, password reset instructions have been issued.",
	}

	user, lookupErr := s.store.FindUserByEmail(ctx, email)
	if lookupErr != nil || user == nil || user.Status == "Suspended" {
		return resp, nil
	}

	rawToken, hashHex, tokErr := auth.GenerateOpaqueToken(32)
	if tokErr != nil {
		return nil, apperrors.Internal("Failed to create password reset token.", tokErr)
	}

	now := s.now()
	resetRec := models.OneTimeToken{
		ID:        newAuthID("pwr"),
		UserID:    user.ID,
		TokenHash: hashHex,
		ExpiresAt: now.Add(s.cfg.AuthPasswordResetTTL),
		CreatedAt: now,
	}
	if err := s.store.CreatePasswordResetToken(ctx, resetRec); err != nil {
		return nil, apperrors.Internal("Failed to store password reset token.", err)
	}

	orgs, _, _ := s.store.ListOrganizationsForUser(ctx, user.ID, 1, 5)
	if len(orgs) > 0 {
		_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
			ID:             newAuthID("aud"),
			OrganizationID: orgs[0].ID,
			ActorID:        user.ID,
			ActorEmail:     user.Email,
			ActorRole:      "Organization Admin",
			Action:         "user.password_reset_requested",
			Target:         user.ID,
			CorrelationID:  reqID,
			SourceIP:       sourceIP,
			CreatedAt:      now,
		})
	}

	s.logger.Info("auth_password_reset_issued",
		slog.String("request_id", reqID),
		slog.String("user_id", user.ID),
	)

	if s.isDevOrTest() {
		resp.DevResetToken = rawToken
	}
	return resp, nil
}

// ResetPassword validates a single-use password reset token, updates the Argon2id hash,
// and revokes all existing refresh sessions for the user.
func (s *AuthService) ResetPassword(ctx context.Context, req models.ResetPasswordRequest, reqID, sourceIP string) (*models.ResetPasswordResponse, *apperrors.AppError) {
	trimmedToken := strings.TrimSpace(req.Token)
	if len(trimmedToken) < 16 {
		return nil, apperrors.Validation("Provide a valid password reset token.", "token")
	}
	if err := models.ValidatePasswordStrength(req.Password); err != nil {
		return nil, apperrors.Validation(err.Error(), "password")
	}
	if req.Password != req.ConfirmPassword {
		return nil, apperrors.Validation("Passwords do not match.", "confirmPassword")
	}

	now := s.now()
	tok, err := s.store.ConsumePasswordResetToken(ctx, auth.HashToken(trimmedToken), now)
	if err != nil {
		switch {
		case errors.Is(err, repositories.ErrNotFound):
			return nil, apperrors.BadRequest("INVALID_TOKEN", "Password reset token is invalid or unrecognized.", "token")
		case errors.Is(err, repositories.ErrTokenUsed):
			return nil, apperrors.BadRequest("TOKEN_ALREADY_USED", "This password reset token has already been used.", "token")
		case errors.Is(err, repositories.ErrTokenExpired):
			return nil, apperrors.BadRequest("TOKEN_EXPIRED", "This password reset token has expired. Request a new reset link.", "token")
		default:
			return nil, apperrors.Internal("Failed to process password reset token.", err)
		}
	}

	newHash, err := auth.HashPassword(req.Password)
	if err != nil {
		return nil, apperrors.Internal("Failed to hash new password.", err)
	}
	if err := s.store.UpdateUserPasswordHash(ctx, tok.UserID, newHash); err != nil {
		return nil, apperrors.Internal("Failed to update user password.", err)
	}
	// Invalidate all active refresh sessions so compromised sessions cannot persist across a reset.
	_ = s.store.RevokeAllUserRefreshSessions(ctx, tok.UserID, now)

	user, _ := s.store.FindUserByID(ctx, tok.UserID)
	orgs, _, _ := s.store.ListOrganizationsForUser(ctx, tok.UserID, 1, 5)
	if len(orgs) > 0 && user != nil {
		_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
			ID:             newAuthID("aud"),
			OrganizationID: orgs[0].ID,
			ActorID:        user.ID,
			ActorEmail:     user.Email,
			ActorRole:      "Organization Admin",
			Action:         "user.password_reset_completed",
			Target:         user.ID,
			CorrelationID:  reqID,
			SourceIP:       sourceIP,
			CreatedAt:      now,
		})
	}

	return &models.ResetPasswordResponse{
		Reset:   true,
		Message: "Password updated successfully. All prior sessions were signed out; please sign in with your new password.",
	}, nil
}

// GetMe returns the authenticated caller's profile and server-verified workspace memberships.
func (s *AuthService) GetMe(ctx context.Context, principal models.Principal) (*models.MeResponse, *apperrors.AppError) {
	orgs, _, err := s.store.ListOrganizationsForUser(ctx, principal.UserID, 1, 100)
	if err != nil {
		return nil, apperrors.Internal("Failed to load user organizations.", err)
	}
	memberships, err := s.store.ListMembershipsForUser(ctx, principal.UserID)
	if err != nil {
		return nil, apperrors.Internal("Failed to load workspace memberships.", err)
	}

	defaultOrgID := principal.DefaultOrgID
	defaultRole := principal.Role
	if len(memberships) > 0 {
		if defaultOrgID == "" {
			defaultOrgID = memberships[0].OrganizationID
		}
		for _, m := range memberships {
			if m.OrganizationID == defaultOrgID {
				defaultRole = m.Role
				break
			}
		}
	}

	userRec, err := s.store.FindUserByID(ctx, principal.UserID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) && (principal.AuthMethod == "dev-token" || principal.AuthMethod == "api-token") {
			return &models.MeResponse{
				User: models.PublicUser{
					ID:             principal.UserID,
					Name:           principal.Email,
					Email:          principal.Email,
					Role:           defaultRole,
					Status:         "Active",
					EmailVerified:  true,
					OrganizationID: defaultOrgID,
					LastActive:     s.now().Format(time.RFC3339),
				},
				Organizations: orgs,
				Memberships:   memberships,
				AuthMethod:    principal.AuthMethod,
			}, nil
		}
		return nil, apperrors.Unauthorized("Authenticated user could not be found.")
	}

	return &models.MeResponse{
		User:          toPublicUser(*userRec, defaultRole, defaultOrgID),
		Organizations: orgs,
		Memberships:   memberships,
		AuthMethod:    principal.AuthMethod,
	}, nil
}

func (s *AuthService) issueFreshSession(ctx context.Context, user models.UserRecord, familyID, reqID, sourceIP, userAgent, auditAction string) (*models.AuthSessionResponse, string, *apperrors.AppError) {
	now := s.now()
	orgs, defaultOrgID, defaultRole, appErr := s.resolveUserOrganizations(ctx, user.ID)
	if appErr != nil {
		return nil, "", appErr
	}

	if familyID == "" {
		familyID = newAuthID("fam")
	}

	rawRefresh, refreshHash, tokErr := auth.GenerateOpaqueToken(32)
	if tokErr != nil {
		return nil, "", apperrors.Internal("Failed to issue refresh session.", tokErr)
	}

	sess := models.RefreshSession{
		ID:        newAuthID("ses"),
		UserID:    user.ID,
		FamilyID:  familyID,
		TokenHash: refreshHash,
		UserAgent: truncateString(userAgent, 255),
		IPAddress: truncateString(sourceIP, 64),
		ExpiresAt: now.Add(s.cfg.AuthRefreshTTL),
		CreatedAt: now,
	}
	if err := s.store.CreateRefreshSession(ctx, sess); err != nil {
		return nil, "", apperrors.Internal("Failed to persist refresh session.", err)
	}

	accessToken, appErr := s.signUserAccessToken(user, defaultOrgID, defaultRole, sess.ID, sess.FamilyID, now)
	if appErr != nil {
		return nil, "", appErr
	}

	_ = s.store.UpdateUserLastActive(ctx, user.ID, now)
	if defaultOrgID != "" {
		_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
			ID:             newAuthID("aud"),
			OrganizationID: defaultOrgID,
			ActorID:        user.ID,
			ActorEmail:     user.Email,
			ActorRole:      defaultRole,
			Action:         auditAction,
			Target:         sess.ID,
			CorrelationID:  reqID,
			SourceIP:       sourceIP,
			CreatedAt:      now,
		})
		_ = s.store.CreateSecurityEvent(ctx, models.SecurityEvent{
			ID:              newAuthID("sec"),
			OrganizationID:  defaultOrgID,
			ActorID:         user.ID,
			ActorEmail:      user.Email,
			Category:        "auth",
			Severity:        "info",
			EventType:       "auth.login_succeeded",
			SourceIP:        sourceIP,
			Target:          sess.ID,
			Outcome:         "allowed",
			EnforcementMode: "enforced",
			Message:         "Authenticated session established.",
			CreatedAt:       now.Format(time.RFC3339),
		})
		_ = s.store.CreateLogEntry(ctx, models.SanitizeLogEntry(models.LogEntry{
			ID:             newAuthID("log"),
			OrganizationID: defaultOrgID,
			ActorID:        user.ID,
			ActorEmail:     user.Email,
			SourceIP:       sourceIP,
			Category:       models.LogCategoryAuthentication,
			Action:         auditAction,
			Timestamp:      now.Format(time.RFC3339),
			Level:          "INFO",
			Component:      "auth-service",
			CorrelationID:  reqID,
			Message:        fmt.Sprintf("Authenticated session issued for %s (%s).", user.Email, auditAction),
		}))
	}

	return &models.AuthSessionResponse{
		AccessToken:      accessToken,
		TokenType:        "Bearer",
		ExpiresInSeconds: int64(s.cfg.AuthAccessTTL.Seconds()),
		User:             toPublicUser(user, defaultRole, defaultOrgID),
		Organizations:    orgs,
	}, rawRefresh, nil
}

func (s *AuthService) resolveUserOrganizations(ctx context.Context, userID string) ([]models.Organization, string, string, *apperrors.AppError) {
	orgs, _, err := s.store.ListOrganizationsForUser(ctx, userID, 1, 100)
	if err != nil {
		return nil, "", "", apperrors.Internal("Failed to load user workspaces.", err)
	}
	memberships, err := s.store.ListMembershipsForUser(ctx, userID)
	if err != nil {
		return nil, "", "", apperrors.Internal("Failed to load workspace memberships.", err)
	}

	defaultOrgID := ""
	defaultRole := "Organization Admin"
	if len(memberships) > 0 {
		defaultOrgID = memberships[0].OrganizationID
		defaultRole = memberships[0].Role
	} else if len(orgs) > 0 {
		defaultOrgID = orgs[0].ID
	}
	return orgs, defaultOrgID, defaultRole, nil
}

func (s *AuthService) signUserAccessToken(user models.UserRecord, defaultOrgID, defaultRole, sessionID, familyID string, now time.Time) (string, *apperrors.AppError) {
	claims := auth.AccessTokenClaims{
		Sub:          user.ID,
		Email:        user.Email,
		Role:         defaultRole,
		DefaultOrgID: defaultOrgID,
		SessionID:    sessionID,
		FamilyID:     familyID,
		Iat:          now.Unix(),
		Exp:          now.Add(s.cfg.AuthAccessTTL).Unix(),
		Jti:          newAuthID("jti"),
	}
	token, err := auth.SignAccessToken(s.jwtSecret, claims)
	if err != nil {
		return "", apperrors.Internal("Failed to sign access token.", err)
	}
	return token, nil
}

func toPublicUser(u models.UserRecord, role, orgID string) models.PublicUser {
	pub := models.PublicUser{
		ID:             u.ID,
		Name:           u.Name,
		Email:          u.Email,
		Role:           role,
		Status:         u.Status,
		EmailVerified:  u.EmailVerifiedAt != nil,
		MFAEnabled:     u.MFAEnabled,
		OrganizationID: orgID,
		LastActive:     "Active now",
		CreatedAt:      u.CreatedAt.UTC().Format(time.RFC3339),
	}
	if u.EmailVerifiedAt != nil {
		pub.EmailVerifiedAt = u.EmailVerifiedAt.UTC().Format(time.RFC3339)
	}
	if u.LastActiveAt != nil {
		pub.LastActive = u.LastActiveAt.UTC().Format(time.RFC3339)
	}
	return pub
}

func newAuthID(prefix string) string {
	return prefix + "_" + randomHex(8)
}

func randomHex(numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func truncateString(s string, max int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= max {
		return trimmed
	}
	return trimmed[:max]
}
