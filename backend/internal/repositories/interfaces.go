package repositories

import (
	"context"
	"errors"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

var (
	// ErrNotFound is returned when a resource does not exist within the caller's organization.
	ErrNotFound = errors.New("resource not found")
	// ErrConflict is returned when a unique constraint (e.g. email, hostname, or ID) is violated.
	ErrConflict = errors.New("resource already exists")
	// ErrTokenExpired is returned when a single-use token is past its expiry timestamp.
	ErrTokenExpired = errors.New("token expired")
	// ErrTokenUsed is returned when a single-use token has already been redeemed.
	ErrTokenUsed = errors.New("token already used")
	// ErrLastAdmin is returned when a role change or removal would leave an organization without an active admin.
	ErrLastAdmin = errors.New("cannot remove or demote the last organization admin")
	// ErrInvitationEmailMismatch is returned when an authenticated user attempts to accept/reject another email's invite.
	ErrInvitationEmailMismatch = errors.New("invitation email does not match authenticated account")
	// ErrInvitationNotPending is returned when an invitation has already been accepted, rejected, or revoked.
	ErrInvitationNotPending = errors.New("invitation is no longer pending")
	// ErrTokenRevoked is returned when an enrollment token or agent credential has been revoked.
	ErrTokenRevoked = errors.New("token has been revoked")
	// ErrConnectorRevoked is returned when an operation is attempted on a revoked connector.
	ErrConnectorRevoked = errors.New("connector has been revoked")
	// ErrCrossOrgAccess is returned when an agent attempts to enroll or heartbeat under a mismatched organization or connector ID.
	ErrCrossOrgAccess = errors.New("cross-organization connector access denied")
	// ErrDomainAlreadyClaimed is returned when another organization already verified or locked ownership of a domain.
	ErrDomainAlreadyClaimed = errors.New("domain is already verified by another organization")
	// ErrDomainInUse is returned when deleting a domain that still has active tunnel hostname bindings.
	ErrDomainInUse = errors.New("domain still has active tunnel hostname assignments")
	// ErrAuditImmutable is returned if code attempts to alter or delete an append-only audit event.
	ErrAuditImmutable = errors.New("audit events are append-only and immutable")
)

// Store defines the persistence contract for the MCQUEENLINK control plane.
// Every organization-scoped method takes orgID explicitly to enforce tenant isolation.
type Store interface {
	Ping(ctx context.Context) error

	// Customer Accounts, Auth Sessions & Verification Tokens (Phase 2)
	RegisterUserWithWorkspace(ctx context.Context, user models.UserRecord, org models.Organization, role string, verifyToken *models.OneTimeToken) error
	FindUserByEmail(ctx context.Context, normalizedEmail string) (*models.UserRecord, error)
	FindUserByID(ctx context.Context, userID string) (*models.UserRecord, error)
	MarkUserEmailVerified(ctx context.Context, userID string, verifiedAt time.Time) error
	UpdateUserPasswordHash(ctx context.Context, userID, passwordHash string) error
	UpdateUserLastActive(ctx context.Context, userID string, at time.Time) error
	ListMembershipsForUser(ctx context.Context, userID string) ([]models.MembershipSummary, error)

	CreateRefreshSession(ctx context.Context, session models.RefreshSession) error
	FindRefreshSessionByHash(ctx context.Context, tokenHash string) (*models.RefreshSession, error)
	RotateRefreshSession(ctx context.Context, oldSessionID string, newSession models.RefreshSession, rotatedAt time.Time) error
	RevokeRefreshSessionByHash(ctx context.Context, tokenHash string, revokedAt time.Time) error
	RevokeRefreshFamily(ctx context.Context, familyID string, revokedAt time.Time) error
	RevokeAllUserRefreshSessions(ctx context.Context, userID string, revokedAt time.Time) error
	IsRefreshSessionActive(ctx context.Context, sessionID, familyID string, now time.Time) (bool, error)
	ListActiveRefreshSessions(ctx context.Context, userID, currentSessionID, currentFamilyID string, now time.Time) ([]models.ActiveSessionInfo, error)
	RevokeRefreshSessionByID(ctx context.Context, userID, sessionID string, revokedAt time.Time) (string, error)
	RevokeOtherRefreshSessions(ctx context.Context, userID, currentSessionID, currentFamilyID string, revokedAt time.Time) (int, error)

	CreateEmailVerificationToken(ctx context.Context, token models.OneTimeToken) error
	ConsumeEmailVerificationToken(ctx context.Context, tokenHash string, now time.Time) (*models.OneTimeToken, error)
	CreatePasswordResetToken(ctx context.Context, token models.OneTimeToken) error
	ConsumePasswordResetToken(ctx context.Context, tokenHash string, now time.Time) (*models.OneTimeToken, error)

	// API Token Auth, CRUD & Membership verification (Phases 2 & 7)
	FindAPITokenByHash(ctx context.Context, tokenHash string) (*models.APITokenRecord, error)
	TouchAPITokenLastUsed(ctx context.Context, tokenID string, at time.Time) error
	ListAPITokens(ctx context.Context, orgID string, now time.Time) ([]models.APITokenSummary, error)
	CreateAPIToken(ctx context.Context, rec models.APITokenRecord) (*models.APITokenSummary, error)
	RevokeAPIToken(ctx context.Context, orgID, tokenID string, revokedAt time.Time) (*models.APITokenSummary, error)
	UserBelongsToOrganization(ctx context.Context, userID, orgID string) (bool, string, error)
	ListOrganizationsForUser(ctx context.Context, userID string, page, pageSize int) ([]models.Organization, int, error)

	// Organizations, Team Members, Ownership & Invitations (Phase 3)
	GetOrganization(ctx context.Context, orgID string) (*models.Organization, error)
	CreateOrganization(ctx context.Context, org models.Organization, creatorUserID, role string) (*models.Organization, error)
	UpdateOrganization(ctx context.Context, orgID string, req models.UpdateOrganizationRequest) (*models.Organization, error)
	DeleteOrganization(ctx context.Context, orgID string) error
	TransferOrganizationOwnership(ctx context.Context, orgID, targetUserID string) (*models.Organization, error)
	GetOrganizationDetailCounts(ctx context.Context, orgID string) (tunnels, connectors, domains, pendingInvites int, err error)

	ListOrganizationMembers(ctx context.Context, orgID string) ([]models.OrganizationMember, error)
	GetOrganizationMember(ctx context.Context, orgID, userID string) (*models.OrganizationMember, error)
	CountOrganizationAdmins(ctx context.Context, orgID string) (int, error)
	UpdateOrganizationMemberRole(ctx context.Context, orgID, userID, role string) (*models.OrganizationMember, error)
	RemoveOrganizationMember(ctx context.Context, orgID, userID string) error

	ListOrganizationInvitations(ctx context.Context, orgID string) ([]models.InvitationRecord, error)
	ListPendingInvitationsForEmail(ctx context.Context, normalizedEmail string) ([]models.InvitationRecord, error)
	GetOrganizationInvitation(ctx context.Context, orgID, invitationID string) (*models.InvitationRecord, error)
	CreateOrganizationInvitation(ctx context.Context, inv models.InvitationRecord) (*models.InvitationRecord, error)
	ResendOrganizationInvitation(ctx context.Context, orgID, invitationID, newTokenHash string, newExpiresAt, now time.Time) (*models.InvitationRecord, error)
	RevokeOrganizationInvitation(ctx context.Context, orgID, invitationID string, now time.Time) (*models.InvitationRecord, error)
	ConsumeInvitationForAccept(ctx context.Context, tokenHash, userID, normalizedEmail string, now time.Time) (*models.InvitationRecord, *models.Organization, error)
	ConsumeInvitationForReject(ctx context.Context, tokenHash, normalizedEmail string, now time.Time) (*models.InvitationRecord, error)

	// Tunnels & Tunnel Lifecycle Events (strictly scoped by orgID)
	ListTunnels(ctx context.Context, orgID string, filter models.TunnelListFilter) ([]models.Tunnel, int, error)
	GetTunnel(ctx context.Context, orgID, tunnelID string) (*models.Tunnel, error)
	CreateTunnel(ctx context.Context, tunnel models.Tunnel) (*models.Tunnel, error)
	UpdateTunnel(ctx context.Context, orgID, tunnelID string, req models.UpdateTunnelRequest) (*models.Tunnel, error)
	UpdateTunnelLifecycle(ctx context.Context, orgID, tunnelID, desiredState, observedState, status string, enabled bool, action string, at time.Time) (*models.Tunnel, error)
	DeleteTunnel(ctx context.Context, orgID, tunnelID string) error
	CreateTunnelEvent(ctx context.Context, event models.TunnelEvent) error
	ListTunnelEvents(ctx context.Context, orgID, tunnelID string, page, pageSize int) ([]models.TunnelEvent, int, error)

	// Connectors, Enrollments, Agent Auth & Connector Events (Phase 5)
	ListConnectors(ctx context.Context, orgID string, filter models.ConnectorListFilter) ([]models.Connector, int, error)
	GetConnector(ctx context.Context, orgID, connectorID string) (*models.Connector, error)
	CreateConnectorWithEnrollment(ctx context.Context, connector models.Connector, enrollment models.ConnectorEnrollmentRecord) (*models.Connector, error)
	UpdateConnector(ctx context.Context, orgID, connectorID string, req models.UpdateConnectorRequest) (*models.Connector, error)
	RevokeConnector(ctx context.Context, orgID, connectorID, reason string, at time.Time) (*models.Connector, error)
	RotateConnectorToken(ctx context.Context, orgID, connectorID, tokenPrefix, credentialHash string, at time.Time) (*models.Connector, error)
	DeleteConnector(ctx context.Context, orgID, connectorID string) error
	ConsumeEnrollmentAndIssueCredential(
		ctx context.Context,
		enrollmentTokenHash, claimedOrgID, claimedConnectorID, agentTokenPrefix, agentCredentialHash, version, hostname, publicKeyID, sourceIP string,
		now time.Time,
	) (*models.Connector, error)
	RecordAgentHeartbeat(
		ctx context.Context,
		agentCredentialHash, claimedOrgID, claimedConnectorID, version, hostname, osLabel, archLabel, platformLabel, sourceIP string,
		now time.Time,
	) (*models.Connector, error)
	CreateConnectorEvent(ctx context.Context, event models.ConnectorEvent) error
	ListConnectorEvents(ctx context.Context, orgID, connectorID string, page, pageSize int) ([]models.ConnectorEvent, int, error)

	// Domains, DNS Verification Challenges, DNS Records, Hostnames & TLS Certificates (Phase 6)
	ListDomains(ctx context.Context, orgID string, page, pageSize int) ([]models.Domain, int, error)
	ListDomainsFiltered(ctx context.Context, orgID string, filter models.DomainListFilter) ([]models.Domain, int, error)
	GetDomain(ctx context.Context, orgID, domainID string) (*models.Domain, error)
	IsDomainClaimedByOtherOrg(ctx context.Context, orgID, domainName string) (bool, error)
	CreateDomainWithChallenge(ctx context.Context, domain models.Domain, challenge models.DomainVerificationChallenge, initialCert models.CertificateMetadata) (*models.Domain, error)
	GetLatestDomainChallenge(ctx context.Context, orgID, domainID string) (*models.DomainVerificationChallenge, error)
	CreateDomainChallenge(ctx context.Context, challenge models.DomainVerificationChallenge) (*models.DomainVerificationChallenge, error)
	RecordDomainVerificationResult(
		ctx context.Context,
		orgID, domainID, challengeID, nextDomainStatus, nextDNSDetail, errMsg string,
		verified bool,
		checkedAt time.Time,
	) (*models.Domain, *models.DomainVerificationChallenge, error)
	DeleteDomain(ctx context.Context, orgID, domainID string) error

	ListDNSRecords(ctx context.Context, orgID, domainID string) ([]models.DNSRecord, error)
	GetDNSRecord(ctx context.Context, orgID, domainID, recordID string) (*models.DNSRecord, error)
	CreateDNSRecord(ctx context.Context, record models.DNSRecord) (*models.DNSRecord, error)
	UpdateDNSRecord(ctx context.Context, orgID, domainID, recordID string, req models.UpdateDNSRecordRequest) (*models.DNSRecord, error)
	DeleteDNSRecord(ctx context.Context, orgID, domainID, recordID string) error

	ListTunnelHostnamesByDomain(ctx context.Context, orgID, domainID string) ([]models.TunnelHostname, error)
	ListTunnelHostnamesByTunnel(ctx context.Context, orgID, tunnelID string) ([]models.TunnelHostname, error)
	AssignTunnelHostname(ctx context.Context, binding models.TunnelHostname) (*models.TunnelHostname, error)
	DeleteTunnelHostname(ctx context.Context, orgID, tunnelID, hostnameID string) error

	ListDomainCertificates(ctx context.Context, orgID, domainID string) ([]models.CertificateMetadata, error)
	UpsertCertificateMetadata(ctx context.Context, cert models.CertificateMetadata) (*models.CertificateMetadata, error)

	CreateDomainEvent(ctx context.Context, event models.DomainEvent) error
	ListDomainEvents(ctx context.Context, orgID, domainID string, page, pageSize int) ([]models.DomainEvent, int, error)

	// Phase 7 Security & Access Policies, IP Rules, Rate Limits, Security Events
	ListAccessPolicies(ctx context.Context, orgID string) ([]models.AccessPolicy, error)
	GetAccessPolicy(ctx context.Context, orgID, policyID string) (*models.AccessPolicy, error)
	CreateAccessPolicy(ctx context.Context, policy models.AccessPolicy) (*models.AccessPolicy, error)
	UpdateAccessPolicy(ctx context.Context, orgID, policyID string, req models.UpdateAccessPolicyRequest, tunnelName string) (*models.AccessPolicy, error)
	DeleteAccessPolicy(ctx context.Context, orgID, policyID string) error
	CreateAccessPolicyEvent(ctx context.Context, event models.AccessPolicyEvent) error
	ListAccessPolicyEvents(ctx context.Context, orgID, policyID string, limit int) ([]models.AccessPolicyEvent, error)

	ListIPRules(ctx context.Context, orgID string) ([]models.IPRule, error)
	GetIPRule(ctx context.Context, orgID, ruleID string) (*models.IPRule, error)
	CreateIPRule(ctx context.Context, rule models.IPRule) (*models.IPRule, error)
	UpdateIPRule(ctx context.Context, orgID, ruleID string, req models.UpdateIPRuleRequest, normCIDR *string, ipVersion *int) (*models.IPRule, error)
	DeleteIPRule(ctx context.Context, orgID, ruleID string) error

	ListRateLimitRules(ctx context.Context, orgID string) ([]models.RateLimitRule, error)
	GetRateLimitRule(ctx context.Context, orgID, ruleID string) (*models.RateLimitRule, error)
	CreateRateLimitRule(ctx context.Context, rule models.RateLimitRule) (*models.RateLimitRule, error)
	UpdateRateLimitRule(ctx context.Context, orgID, ruleID string, req models.UpdateRateLimitRuleRequest, tunnelName string) (*models.RateLimitRule, error)
	DeleteRateLimitRule(ctx context.Context, orgID, ruleID string) error

	CreateSecurityEvent(ctx context.Context, event models.SecurityEvent) error
	ListSecurityEvents(ctx context.Context, orgID string, filter models.SecurityEventFilter) ([]models.SecurityEvent, int, error)

	// Analytics, Logs & Audit (strictly scoped by orgID; AuditEvents are append-only)
	GetOverviewAnalytics(ctx context.Context, orgID string) (*models.OverviewAnalytics, error)
	ListLogs(ctx context.Context, orgID string, filter models.LogListFilter) ([]models.LogEntry, int, error)
	GetLogEntry(ctx context.Context, orgID, logID string) (*models.LogEntry, error)
	CreateLogEntry(ctx context.Context, entry models.LogEntry) error
	ListTrafficMeasurements(ctx context.Context, orgID, tunnelID string, from, to time.Time) ([]models.TrafficMeasurementRecord, error)
	CreateTrafficMeasurement(ctx context.Context, rec models.TrafficMeasurementRecord) error
	CreateConnectorHeartbeatRecord(ctx context.Context, rec models.ConnectorHeartbeatRecord) error
	ListConnectorHeartbeatHistory(ctx context.Context, orgID, connectorID string, from, to time.Time, limit int) ([]models.ConnectorHeartbeatRecord, error)
	CreateAuditEvent(ctx context.Context, event models.AuditEvent) error
	ListRecentAuditEvents(ctx context.Context, orgID string, limit int) ([]models.AuditEvent, error)
	ListAuditEventsFiltered(ctx context.Context, orgID string, filter models.AuditLogFilter) ([]models.AuditEvent, int, error)
}



