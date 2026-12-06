package services

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
)

func (s *ControlService) now() time.Time {
	if s.nowFunc != nil {
		return s.nowFunc().UTC()
	}
	return time.Now().UTC()
}

// SetHeartbeatTimeout configures the server-side connector heartbeat timeout (default 90s).
func (s *ControlService) SetHeartbeatTimeout(d time.Duration) {
	if d > 0 {
		s.heartbeatTimeout = d
	}
}

// SetEnrollmentTTL configures the single-use enrollment token TTL (default 30m).
func (s *ControlService) SetEnrollmentTTL(d time.Duration) {
	if d > 0 {
		s.enrollmentTTL = d
	}
}

// SetNowFunc overrides the internal clock for deterministic heartbeat and expiry tests.
func (s *ControlService) SetNowFunc(fn func() time.Time) {
	if fn != nil {
		s.nowFunc = fn
	}
}

func sha256TokenHex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ListConnectors returns filtered, sorted, paginated connectors belonging to orgID,
// evaluating server-side heartbeat expiry (Online -> Offline when heartbeat timeout has elapsed).
func (s *ControlService) ListConnectors(
	ctx context.Context,
	orgID string,
	filter models.ConnectorListFilter,
) ([]models.Connector, apperrors.Pagination, error) {
	filter.Page, filter.PageSize = normalizePagination(filter.Page, filter.PageSize)

	requestedStatus := strings.TrimSpace(filter.Status)
	storeFilter := filter
	if strings.EqualFold(requestedStatus, "Online") || strings.EqualFold(requestedStatus, "Offline") {
		storeFilter.Status = ""
		storeFilter.Page = 1
		storeFilter.PageSize = 500
	}

	items, total, err := s.store.ListConnectors(ctx, orgID, storeFilter)
	if err != nil {
		return nil, apperrors.Pagination{}, apperrors.Internal("Failed to list connectors.", err)
	}

	now := s.now()
	evaluated := make([]models.Connector, 0, len(items))
	for _, c := range items {
		ev := models.EvaluateConnectorHealth(c, now, s.heartbeatTimeout)
		if strings.EqualFold(requestedStatus, "Online") || strings.EqualFold(requestedStatus, "Offline") {
			if !strings.EqualFold(ev.Status, requestedStatus) {
				continue
			}
		}
		evaluated = append(evaluated, ev)
	}

	if strings.EqualFold(requestedStatus, "Online") || strings.EqualFold(requestedStatus, "Offline") {
		total = len(evaluated)
		start := (filter.Page - 1) * filter.PageSize
		if start >= total {
			evaluated = []models.Connector{}
		} else {
			end := start + filter.PageSize
			if end > total {
				end = total
			}
			evaluated = evaluated[start:end]
		}
	}

	return evaluated, makePagination(filter.Page, filter.PageSize, total), nil
}

// GetConnector fetches a single connector strictly within orgID and evaluates heartbeat health.
func (s *ControlService) GetConnector(ctx context.Context, orgID, connectorID string) (*models.Connector, error) {
	if strings.TrimSpace(connectorID) == "" {
		return nil, apperrors.BadRequest("INVALID_ID", "Connector ID is required.", "id")
	}
	c, err := s.store.GetConnector(ctx, orgID, connectorID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Connector not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to load connector.", err)
	}
	evaluated := models.EvaluateConnectorHealth(*c, s.now(), s.heartbeatTimeout)
	return &evaluated, nil
}

// CreateConnectorEnrollment registers a new connector in Pending status (never Online until verified heartbeat)
// and issues a single-use, expiring, revocable enrollment token stored strictly as a SHA-256 hash.
func (s *ControlService) CreateConnectorEnrollment(
	ctx context.Context,
	principal models.Principal,
	orgID, requestID, sourceIP string,
	req models.CreateConnectorEnrollmentRequest,
) (*models.ConnectorEnrollmentResponse, error) {
	if principal.Role == "Viewer" {
		return nil, apperrors.Forbidden("Viewer role cannot register connectors.")
	}

	name, err := models.ValidateConnectorName(req.Name)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "name")
	}
	description, err := models.ValidateConnectorDescription(req.Description)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "description")
	}
	osLabel, archLabel, platformLabel, err := models.NormalizeConnectorOSAndPlatform(req.OS, req.Arch, req.Platform)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "os")
	}

	now := s.now()
	nowISO := now.Format(time.RFC3339)
	connectorID := "agt_" + randomHex(6)
	enrollmentID := "enr_" + randomHex(6)

	enrollmentToken := "mql_enr_" + randomHex(24)
	tokenPrefix := enrollmentToken[:16]
	tokenHash := sha256TokenHex(enrollmentToken)
	expiresAt := now.Add(s.enrollmentTTL)

	connector := models.Connector{
		ID:              connectorID,
		OrganizationID:  orgID,
		Name:            name,
		Description:     description,
		OS:              osLabel,
		Arch:            archLabel,
		Platform:        platformLabel,
		Hostname:        "",
		Version:         "Pending enrollment",
		Transport:       "QUIC / TLS 1.3",
		Status:          "Pending",
		IPAddress:       "Awaiting agent",
		PublicKeyID:     "ed25519:pending",
		TokenPrefix:     tokenPrefix,
		AssignedTunnels: 0,
		LastSeen:        "Never connected",
		RegisteredAt:    nowISO,
		CreatedAt:       nowISO,
		UpdatedAt:       nowISO,
		CPUPercent:      0,
		MemoryMb:        0,
		Uptime:          "Awaiting enrollment",
	}

	enrollmentRecord := models.ConnectorEnrollmentRecord{
		ID:              enrollmentID,
		OrganizationID:  orgID,
		ConnectorID:     connectorID,
		TokenPrefix:     tokenPrefix,
		TokenHash:       tokenHash,
		ExpiresAt:       expiresAt,
		CreatedByUserID: principal.UserID,
		CreatedByEmail:  principal.Email,
		CreatedAt:       now,
	}

	created, err := s.store.CreateConnectorWithEnrollment(ctx, connector, enrollmentRecord)
	if err != nil {
		if errors.Is(err, repositories.ErrConflict) {
			return nil, apperrors.Conflict("A connector with this name already exists in the organization.", "name")
		}
		return nil, apperrors.Internal("Failed to register connector.", err)
	}

	evaluated := models.EvaluateConnectorHealth(*created, now, s.heartbeatTimeout)

	_ = s.store.CreateConnectorEvent(ctx, models.ConnectorEvent{
		ID:             "cev_" + randomHex(6),
		OrganizationID: orgID,
		ConnectorID:    evaluated.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      "connector.enrollment_created",
		Status:         evaluated.Status,
		Message:        fmt.Sprintf("Connector %s registered (%s). Single-use enrollment credential issued (prefix %s).", evaluated.Name, evaluated.Platform, tokenPrefix),
		Metadata: map[string]any{
			"os":           evaluated.OS,
			"arch":         evaluated.Arch,
			"platform":     evaluated.Platform,
			"tokenPrefix":  tokenPrefix,
			"enrollmentId": enrollmentID,
			"expiresAt":    expiresAt.Format(time.RFC3339),
		},
		CreatedAt: nowISO,
	})

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "connector.registered",
		Target:         evaluated.ID,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"name":        evaluated.Name,
			"os":          evaluated.OS,
			"platform":    evaluated.Platform,
			"tokenPrefix": tokenPrefix,
		},
		CreatedAt: now,
	})

	connLog := models.SanitizeLogEntry(models.LogEntry{
		ID:             "log_" + randomHex(6),
		OrganizationID: orgID,
		ConnectorID:    evaluated.ID,
		ConnectorName:  evaluated.Name,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		SourceIP:       sourceIP,
		Category:       models.LogCategoryConnector,
		Action:         "connector.registered",
		Timestamp:      nowISO,
		Level:          "INFO",
		Component:      "connector-api",
		CorrelationID:  requestID,
		Message:        fmt.Sprintf("Connector %s registered (%s, tokenPrefix=%s)", evaluated.Name, evaluated.Platform, tokenPrefix),
		Metadata: map[string]any{
			"os":          evaluated.OS,
			"platform":    evaluated.Platform,
			"tokenPrefix": tokenPrefix,
		},
	})
	_ = s.store.CreateLogEntry(ctx, connLog)

	s.publish(orgID, models.WSEventConnectorHealth, map[string]any{
		"action":    "registered",
		"connector": evaluated,
	})
	s.publish(orgID, models.WSEventLogEntry, connLog)
	s.publish(orgID, models.WSEventDashboardRefresh, map[string]any{
		"scope":  "connectors",
		"action": "registered",
	})

	return &models.ConnectorEnrollmentResponse{
		Connector:       evaluated,
		EnrollmentID:    enrollmentID,
		EnrollmentToken: enrollmentToken,
		TokenPrefix:     tokenPrefix,
		ExpiresAt:       expiresAt.Format(time.RFC3339),
		InstallExamples: models.BuildConnectorInstallExamples(evaluated.ID, evaluated.Name, evaluated.OS, enrollmentToken),
	}, nil
}

// UpdateConnector renames or updates description metadata on an organization connector.
func (s *ControlService) UpdateConnector(
	ctx context.Context,
	principal models.Principal,
	orgID, connectorID, requestID, sourceIP string,
	req models.UpdateConnectorRequest,
) (*models.Connector, error) {
	if principal.Role == "Viewer" {
		return nil, apperrors.Forbidden("Viewer role cannot modify connectors.")
	}
	if strings.TrimSpace(connectorID) == "" {
		return nil, apperrors.BadRequest("INVALID_ID", "Connector ID is required.", "id")
	}

	if req.Name != nil {
		v, err := models.ValidateConnectorName(*req.Name)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "name")
		}
		req.Name = &v
	}
	if req.Description != nil {
		v, err := models.ValidateConnectorDescription(*req.Description)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "description")
		}
		req.Description = &v
	}

	updated, err := s.store.UpdateConnector(ctx, orgID, connectorID, req)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Connector not found in this organization.")
		}
		if errors.Is(err, repositories.ErrConflict) {
			return nil, apperrors.Conflict("A connector with this name already exists in the organization.", "name")
		}
		return nil, apperrors.Internal("Failed to update connector.", err)
	}

	now := s.now()
	nowISO := now.Format(time.RFC3339)
	evaluated := models.EvaluateConnectorHealth(*updated, now, s.heartbeatTimeout)

	_ = s.store.CreateConnectorEvent(ctx, models.ConnectorEvent{
		ID:             "cev_" + randomHex(6),
		OrganizationID: orgID,
		ConnectorID:    evaluated.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      "connector.updated",
		Status:         evaluated.Status,
		Message:        fmt.Sprintf("Connector %s metadata updated by %s.", evaluated.Name, principal.Email),
		Metadata: map[string]any{
			"name":        evaluated.Name,
			"description": evaluated.Description,
		},
		CreatedAt: nowISO,
	})

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "connector.updated",
		Target:         evaluated.ID,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"name": evaluated.Name,
		},
		CreatedAt: now,
	})

	s.publish(orgID, models.WSEventConnectorHealth, map[string]any{
		"action":    "updated",
		"connector": evaluated,
	})

	return &evaluated, nil
}

// RevokeConnector permanently invalidates a connector's enrollment and agent credentials and sets status to Revoked.
func (s *ControlService) RevokeConnector(
	ctx context.Context,
	principal models.Principal,
	orgID, connectorID, requestID, sourceIP string,
	req models.RevokeConnectorRequest,
) (*models.Connector, error) {
	if principal.Role == "Viewer" {
		return nil, apperrors.Forbidden("Viewer role cannot revoke connectors.")
	}
	if strings.TrimSpace(connectorID) == "" {
		return nil, apperrors.BadRequest("INVALID_ID", "Connector ID is required.", "id")
	}

	reason, err := models.ValidateConnectorDescription(req.Reason)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "reason")
	}
	if reason == "" {
		reason = fmt.Sprintf("Revoked by %s", principal.Email)
	}

	now := s.now()
	nowISO := now.Format(time.RFC3339)

	revoked, err := s.store.RevokeConnector(ctx, orgID, connectorID, reason, now)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Connector not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to revoke connector.", err)
	}

	evaluated := models.EvaluateConnectorHealth(*revoked, now, s.heartbeatTimeout)

	_ = s.store.CreateConnectorEvent(ctx, models.ConnectorEvent{
		ID:             "cev_" + randomHex(6),
		OrganizationID: orgID,
		ConnectorID:    evaluated.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      "connector.revoked",
		Status:         "Revoked",
		Message:        fmt.Sprintf("Connector credentials revoked by %s (%s). Future enrollments and heartbeats are blocked.", principal.Email, reason),
		Metadata: map[string]any{
			"reason": reason,
		},
		CreatedAt: nowISO,
	})

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "connector.revoked",
		Target:         evaluated.ID,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"reason": reason,
		},
		CreatedAt: now,
	})

	_ = s.store.CreateConnectorHeartbeatRecord(ctx, models.ConnectorHeartbeatRecord{
		ID:             "chb_" + randomHex(6),
		OrganizationID: orgID,
		ConnectorID:    evaluated.ID,
		ConnectorName:  evaluated.Name,
		Status:         "Revoked",
		EventKind:      "revoked",
		Version:        evaluated.Version,
		OS:             evaluated.OS,
		Hostname:       evaluated.Hostname,
		SourceIP:       sourceIP,
		RecordedAt:     nowISO,
	})

	revLog := models.SanitizeLogEntry(models.LogEntry{
		ID:             "log_" + randomHex(6),
		OrganizationID: orgID,
		ConnectorID:    evaluated.ID,
		ConnectorName:  evaluated.Name,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		SourceIP:       sourceIP,
		Category:       models.LogCategoryConnector,
		Action:         "connector.revoked",
		Timestamp:      nowISO,
		Level:          "WARN",
		Component:      "connector-api",
		CorrelationID:  requestID,
		Message:        fmt.Sprintf("Connector %s revoked (%s)", evaluated.Name, reason),
		Metadata:       map[string]any{"reason": reason},
	})
	_ = s.store.CreateLogEntry(ctx, revLog)

	s.publish(orgID, models.WSEventConnectorHealth, map[string]any{
		"action":    "revoked",
		"connector": evaluated,
	})
	s.publish(orgID, models.WSEventLogEntry, revLog)
	s.publish(orgID, models.WSEventDashboardRefresh, map[string]any{
		"scope":  "connectors",
		"action": "revoked",
	})

	return &evaluated, nil
}

// RotateConnectorToken generates a new agent credential hash, immediately invalidating any prior agent token.
func (s *ControlService) RotateConnectorToken(
	ctx context.Context,
	principal models.Principal,
	orgID, connectorID, requestID, sourceIP string,
) (*models.ConnectorRotateTokenResponse, error) {
	if principal.Role == "Viewer" {
		return nil, apperrors.Forbidden("Viewer role cannot rotate connector credentials.")
	}
	if strings.TrimSpace(connectorID) == "" {
		return nil, apperrors.BadRequest("INVALID_ID", "Connector ID is required.", "id")
	}

	now := s.now()
	nowISO := now.Format(time.RFC3339)

	newAgentToken := "mql_agt_" + randomHex(24)
	tokenPrefix := newAgentToken[:16]
	credentialHash := sha256TokenHex(newAgentToken)

	rotated, err := s.store.RotateConnectorToken(ctx, orgID, connectorID, tokenPrefix, credentialHash, now)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Connector not found in this organization.")
		}
		if errors.Is(err, repositories.ErrConnectorRevoked) {
			return nil, apperrors.Conflict("Revoked connectors cannot rotate credentials.", "status")
		}
		return nil, apperrors.Internal("Failed to rotate connector token.", err)
	}

	evaluated := models.EvaluateConnectorHealth(*rotated, now, s.heartbeatTimeout)

	_ = s.store.CreateConnectorEvent(ctx, models.ConnectorEvent{
		ID:             "cev_" + randomHex(6),
		OrganizationID: orgID,
		ConnectorID:    evaluated.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      "connector.token_rotated",
		Status:         evaluated.Status,
		Message:        fmt.Sprintf("Agent credential rotated by %s (new prefix %s). Previous agent token immediately invalidated.", principal.Email, tokenPrefix),
		Metadata: map[string]any{
			"tokenPrefix": tokenPrefix,
		},
		CreatedAt: nowISO,
	})

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "connector.token_rotated",
		Target:         evaluated.ID,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"tokenPrefix": tokenPrefix,
		},
		CreatedAt: now,
	})

	s.publish(orgID, models.WSEventConnectorHealth, map[string]any{
		"action":    "token_rotated",
		"connector": evaluated,
	})

	return &models.ConnectorRotateTokenResponse{
		Connector:   evaluated,
		AgentToken:  newAgentToken,
		TokenPrefix: tokenPrefix,
		RotatedAt:   nowISO,
		Message:     "New agent credential generated. Previous token has been invalidated.",
	}, nil
}

// DeleteConnector removes a connector strictly within orgID and safely unbinds any assigned tunnels.
// Only Organization Admin and Super Admin roles may delete connectors.
func (s *ControlService) DeleteConnector(
	ctx context.Context,
	principal models.Principal,
	orgID, connectorID, requestID, sourceIP string,
) error {
	if principal.Role != "Organization Admin" && principal.Role != "Super Admin" {
		return apperrors.Forbidden("Only Organization Admins can delete connectors.")
	}
	if strings.TrimSpace(connectorID) == "" {
		return apperrors.BadRequest("INVALID_ID", "Connector ID is required.", "id")
	}

	if err := s.store.DeleteConnector(ctx, orgID, connectorID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Connector not found in this organization.")
		}
		return apperrors.Internal("Failed to delete connector.", err)
	}

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "connector.deleted",
		Target:         connectorID,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		CreatedAt:      s.now(),
	})

	s.publish(orgID, models.WSEventConnectorHealth, map[string]any{
		"action":      "deleted",
		"connectorId": connectorID,
	})
	return nil
}

// ListConnectorEvents returns paginated activity and lifecycle events for a connector strictly within orgID.
func (s *ControlService) ListConnectorEvents(
	ctx context.Context,
	orgID, connectorID string,
	page, pageSize int,
) ([]models.ConnectorEvent, apperrors.Pagination, error) {
	if strings.TrimSpace(connectorID) == "" {
		return nil, apperrors.Pagination{}, apperrors.BadRequest("INVALID_ID", "Connector ID is required.", "id")
	}
	if _, err := s.store.GetConnector(ctx, orgID, connectorID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.Pagination{}, apperrors.NotFound("Connector not found in this organization.")
		}
		return nil, apperrors.Pagination{}, apperrors.Internal("Failed to verify connector.", err)
	}
	page, pageSize = normalizePagination(page, pageSize)
	events, total, err := s.store.ListConnectorEvents(ctx, orgID, connectorID, page, pageSize)
	if err != nil {
		return nil, apperrors.Pagination{}, apperrors.Internal("Failed to list connector events.", err)
	}
	return events, makePagination(page, pageSize, total), nil
}

// AgentEnroll exchanges a single-use enrollment token for a long-lived agent credential token.
// Never trusts agent-supplied organization IDs: resolves organization ownership from the server-side enrollment record
// and rejects cross-organization enrollment attempts.
func (s *ControlService) AgentEnroll(
	ctx context.Context,
	bearerToken, headerOrgID, requestID, sourceIP string,
	req models.AgentEnrollRequest,
) (*models.AgentEnrollResponse, error) {
	rawToken := strings.TrimSpace(bearerToken)
	if rawToken == "" {
		rawToken = strings.TrimSpace(req.EnrollmentToken)
	}
	if rawToken == "" {
		return nil, apperrors.Unauthorized("Connector enrollment token is required.")
	}

	version, err := models.ValidateAgentVersion(req.Version)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "version")
	}
	hostname, err := models.ValidateAgentHostname(req.Hostname)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "hostname")
	}

	claimedOrgID := strings.TrimSpace(req.OrganizationID)
	if claimedOrgID == "" && strings.TrimSpace(headerOrgID) != "" {
		claimedOrgID = strings.TrimSpace(headerOrgID)
	}
	if strings.TrimSpace(req.OrganizationID) != "" && strings.TrimSpace(headerOrgID) != "" && strings.TrimSpace(req.OrganizationID) != strings.TrimSpace(headerOrgID) {
		return nil, apperrors.Forbidden("Cross-organization enrollment is not permitted.")
	}

	enrollmentHash := sha256TokenHex(rawToken)
	agentToken := "mql_agt_" + randomHex(24)
	agentPrefix := agentToken[:16]
	agentHash := sha256TokenHex(agentToken)

	now := s.now()
	nowISO := now.Format(time.RFC3339)

	enrolled, err := s.store.ConsumeEnrollmentAndIssueCredential(
		ctx,
		enrollmentHash,
		claimedOrgID,
		strings.TrimSpace(req.ConnectorID),
		agentPrefix,
		agentHash,
		version,
		hostname,
		strings.TrimSpace(req.PublicKeyID),
		sourceIP,
		now,
	)
	if err != nil {
		switch {
		case errors.Is(err, repositories.ErrNotFound):
			return nil, apperrors.Unauthorized("Invalid connector enrollment token.")
		case errors.Is(err, repositories.ErrTokenExpired):
			return nil, apperrors.Unauthorized("Connector enrollment token has expired.")
		case errors.Is(err, repositories.ErrTokenUsed):
			return nil, apperrors.Conflict("Connector enrollment token has already been used.", "enrollmentToken")
		case errors.Is(err, repositories.ErrTokenRevoked), errors.Is(err, repositories.ErrConnectorRevoked):
			return nil, apperrors.Forbidden("Connector or enrollment credential has been revoked.")
		case errors.Is(err, repositories.ErrCrossOrgAccess):
			return nil, apperrors.Forbidden("Enrollment token does not belong to the specified organization or connector.")
		default:
			return nil, apperrors.Internal("Failed to complete connector enrollment.", err)
		}
	}

	evaluated := models.EvaluateConnectorHealth(*enrolled, now, s.heartbeatTimeout)

	_ = s.store.CreateConnectorEvent(ctx, models.ConnectorEvent{
		ID:             "cev_" + randomHex(6),
		OrganizationID: evaluated.OrganizationID,
		ConnectorID:    evaluated.ID,
		ActorEmail:     "connector-agent",
		ActorRole:      "Agent",
		EventType:      "connector.enrolled",
		Status:         evaluated.Status,
		Message:        fmt.Sprintf("Agent enrolled using single-use credential (version %s, host %s). Awaiting first heartbeat.", evaluated.Version, evaluated.Hostname),
		Metadata: map[string]any{
			"version":     evaluated.Version,
			"hostname":    evaluated.Hostname,
			"tokenPrefix": agentPrefix,
			"sourceIp":    sourceIP,
		},
		CreatedAt: nowISO,
	})

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: evaluated.OrganizationID,
		ActorEmail:     "connector-agent",
		ActorRole:      "Agent",
		Action:         "connector.enrolled",
		Target:         evaluated.ID,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"version":     evaluated.Version,
			"hostname":    evaluated.Hostname,
			"tokenPrefix": agentPrefix,
		},
		CreatedAt: now,
	})

	_ = s.store.CreateConnectorHeartbeatRecord(ctx, models.ConnectorHeartbeatRecord{
		ID:             "chb_" + randomHex(6),
		OrganizationID: evaluated.OrganizationID,
		ConnectorID:    evaluated.ID,
		ConnectorName:  evaluated.Name,
		Status:         evaluated.Status,
		PreviousStatus: "Pending",
		EventKind:      "enrolled",
		Version:        evaluated.Version,
		OS:             evaluated.OS,
		Hostname:       evaluated.Hostname,
		SourceIP:       sourceIP,
		RecordedAt:     nowISO,
	})

	enrLog := models.SanitizeLogEntry(models.LogEntry{
		ID:             "log_" + randomHex(6),
		OrganizationID: evaluated.OrganizationID,
		ConnectorID:    evaluated.ID,
		ConnectorName:  evaluated.Name,
		ActorEmail:     "connector-agent",
		SourceIP:       sourceIP,
		Category:       models.LogCategoryConnector,
		Action:         "connector.enrolled",
		Timestamp:      nowISO,
		Level:          "INFO",
		Component:      "connector-agent",
		CorrelationID:  requestID,
		Message:        fmt.Sprintf("Connector %s enrolled (version=%s, host=%s)", evaluated.Name, evaluated.Version, evaluated.Hostname),
		Metadata: map[string]any{
			"version":     evaluated.Version,
			"hostname":    evaluated.Hostname,
			"tokenPrefix": agentPrefix,
		},
	})
	_ = s.store.CreateLogEntry(ctx, enrLog)

	s.publish(evaluated.OrganizationID, models.WSEventConnectorHealth, map[string]any{
		"action":    "enrolled",
		"connector": evaluated,
	})
	s.publish(evaluated.OrganizationID, models.WSEventLogEntry, enrLog)
	s.publish(evaluated.OrganizationID, models.WSEventDashboardRefresh, map[string]any{
		"scope":  "connectors",
		"action": "enrolled",
	})

	timeoutSec := int(s.heartbeatTimeout.Seconds())
	if timeoutSec <= 0 {
		timeoutSec = 90
	}
	intervalSec := timeoutSec / 3
	if intervalSec < 10 {
		intervalSec = 10
	}

	return &models.AgentEnrollResponse{
		Connector:            evaluated,
		AgentToken:           agentToken,
		TokenPrefix:          agentPrefix,
		HeartbeatIntervalSec: intervalSec,
		HeartbeatTimeoutSec:  timeoutSec,
		Message:              "Enrollment complete. Send periodic heartbeats to /api/v1/agent/heartbeat to transition status to Online.",
	}, nil
}

// AgentHeartbeat authenticates an agent via its Bearer credential token, resolves organization & connector ownership
// strictly from storage, and records a server-side heartbeat timestamp setting status to Online.
func (s *ControlService) AgentHeartbeat(
	ctx context.Context,
	bearerToken, headerOrgID, requestID, sourceIP string,
	req models.AgentHeartbeatRequest,
) (*models.AgentHeartbeatResponse, error) {
	rawToken := strings.TrimSpace(bearerToken)
	if rawToken == "" {
		return nil, apperrors.Unauthorized("Agent credential Bearer token is required.")
	}

	var version string
	if strings.TrimSpace(req.Version) != "" {
		v, err := models.ValidateAgentVersion(req.Version)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "version")
		}
		version = v
	}
	hostname, err := models.ValidateAgentHostname(req.Hostname)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "hostname")
	}

	var osLabel, archLabel, platformLabel string
	if strings.TrimSpace(req.OS) != "" || strings.TrimSpace(req.Platform) != "" {
		o, a, p, osErr := models.NormalizeConnectorOSAndPlatform(req.OS, req.Arch, req.Platform)
		if osErr != nil {
			return nil, apperrors.Validation(osErr.Error(), "os")
		}
		osLabel, archLabel, platformLabel = o, a, p
	}

	claimedOrgID := strings.TrimSpace(req.OrganizationID)
	if claimedOrgID == "" && strings.TrimSpace(headerOrgID) != "" {
		claimedOrgID = strings.TrimSpace(headerOrgID)
	}
	if strings.TrimSpace(req.OrganizationID) != "" && strings.TrimSpace(headerOrgID) != "" && strings.TrimSpace(req.OrganizationID) != strings.TrimSpace(headerOrgID) {
		return nil, apperrors.Forbidden("Cross-organization heartbeat is not permitted.")
	}

	credHash := sha256TokenHex(rawToken)
	now := s.now()
	nowISO := now.Format(time.RFC3339)

	updated, err := s.store.RecordAgentHeartbeat(
		ctx,
		credHash,
		claimedOrgID,
		strings.TrimSpace(req.ConnectorID),
		version,
		hostname,
		osLabel,
		archLabel,
		platformLabel,
		sourceIP,
		now,
	)
	if err != nil {
		switch {
		case errors.Is(err, repositories.ErrNotFound):
			return nil, apperrors.Unauthorized("Invalid or unrecognized agent credential token.")
		case errors.Is(err, repositories.ErrConnectorRevoked):
			return nil, apperrors.Forbidden("Connector has been revoked and cannot send heartbeats.")
		case errors.Is(err, repositories.ErrCrossOrgAccess):
			return nil, apperrors.Forbidden("Agent credential does not belong to the specified organization or connector.")
		default:
			return nil, apperrors.Internal("Failed to record connector heartbeat.", err)
		}
	}

	evaluated := models.EvaluateConnectorHealth(*updated, now, s.heartbeatTimeout)

	prevHist, _ := s.store.ListConnectorHeartbeatHistory(ctx, evaluated.OrganizationID, evaluated.ID, time.Time{}, time.Time{}, 1)
	eventKind := "heartbeat"
	prevStatus := "Online"
	if len(prevHist) == 0 || prevHist[0].Status == "Pending" || prevHist[0].EventKind == "enrolled" {
		eventKind = "reconnected"
		prevStatus = "Pending"
	} else {
		prevStatus = prevHist[0].Status
		if prevT, parseErr := time.Parse(time.RFC3339, prevHist[0].RecordedAt); parseErr == nil {
			if now.Sub(prevT) > s.heartbeatTimeout && prevHist[0].EventKind != "offline_transition" {
				offlineAt := prevT.Add(s.heartbeatTimeout).UTC()
				_ = s.store.CreateConnectorHeartbeatRecord(ctx, models.ConnectorHeartbeatRecord{
					ID:             "chb_" + randomHex(6),
					OrganizationID: evaluated.OrganizationID,
					ConnectorID:    evaluated.ID,
					ConnectorName:  evaluated.Name,
					Status:         "Offline",
					PreviousStatus: "Online",
					EventKind:      "offline_transition",
					Version:        evaluated.Version,
					OS:             evaluated.OS,
					Hostname:       evaluated.Hostname,
					SourceIP:       sourceIP,
					RecordedAt:     offlineAt.Format(time.RFC3339),
				})
				eventKind = "reconnected"
				prevStatus = "Offline"
			} else if prevHist[0].Status == "Offline" || prevHist[0].EventKind == "offline_transition" {
				eventKind = "reconnected"
				prevStatus = "Offline"
			}
		}
	}

	_ = s.store.CreateConnectorHeartbeatRecord(ctx, models.ConnectorHeartbeatRecord{
		ID:             "chb_" + randomHex(6),
		OrganizationID: evaluated.OrganizationID,
		ConnectorID:    evaluated.ID,
		ConnectorName:  evaluated.Name,
		Status:         evaluated.Status,
		PreviousStatus: prevStatus,
		EventKind:      eventKind,
		Version:        evaluated.Version,
		OS:             evaluated.OS,
		Hostname:       evaluated.Hostname,
		SourceIP:       sourceIP,
		RecordedAt:     nowISO,
	})

	_ = s.store.CreateConnectorEvent(ctx, models.ConnectorEvent{
		ID:             "cev_" + randomHex(6),
		OrganizationID: evaluated.OrganizationID,
		ConnectorID:    evaluated.ID,
		ActorEmail:     "connector-agent",
		ActorRole:      "Agent",
		EventType:      "connector.heartbeat",
		Status:         evaluated.Status,
		Message:        fmt.Sprintf("Heartbeat verified from %s (version %s, status %s).", sourceIP, evaluated.Version, evaluated.Status),
		Metadata: map[string]any{
			"version":   evaluated.Version,
			"hostname":  evaluated.Hostname,
			"sourceIp":  sourceIP,
			"eventKind": eventKind,
		},
		CreatedAt: nowISO,
	})

	if eventKind == "reconnected" {
		hbLog := models.SanitizeLogEntry(models.LogEntry{
			ID:             "log_" + randomHex(6),
			OrganizationID: evaluated.OrganizationID,
			ConnectorID:    evaluated.ID,
			ConnectorName:  evaluated.Name,
			ActorEmail:     "connector-agent",
			SourceIP:       sourceIP,
			Category:       models.LogCategoryConnector,
			Action:         "connector.reconnected",
			Timestamp:      nowISO,
			Level:          "INFO",
			Component:      "connector-agent",
			CorrelationID:  requestID,
			Message:        fmt.Sprintf("Connector %s transitioned %s -> %s (version=%s)", evaluated.Name, prevStatus, evaluated.Status, evaluated.Version),
			Metadata: map[string]any{
				"previousStatus": prevStatus,
				"version":        evaluated.Version,
				"hostname":       evaluated.Hostname,
			},
		})
		_ = s.store.CreateLogEntry(ctx, hbLog)
		s.publish(evaluated.OrganizationID, models.WSEventLogEntry, hbLog)
	}

	s.publish(evaluated.OrganizationID, models.WSEventConnectorHealth, map[string]any{
		"action":    eventKind,
		"connector": evaluated,
	})
	s.publish(evaluated.OrganizationID, models.WSEventDashboardRefresh, map[string]any{
		"scope":  "connectors",
		"action": eventKind,
	})

	timeoutSec := int(s.heartbeatTimeout.Seconds())
	if timeoutSec <= 0 {
		timeoutSec = 90
	}
	intervalSec := timeoutSec / 3
	if intervalSec < 10 {
		intervalSec = 10
	}

	return &models.AgentHeartbeatResponse{
		Connector:           evaluated,
		ServerTimestamp:     nowISO,
		HeartbeatTimeoutSec: timeoutSec,
		NextHeartbeatInSec:  intervalSec,
	}, nil
}

// GetAgentConfig authenticates a Connector Agent via its Bearer credential token and returns all tunnels assigned
// to that connector strictly within its organization so out-of-process agents can synchronize routes.
func (s *ControlService) GetAgentConfig(
	ctx context.Context,
	bearerToken, headerOrgID, queryConnectorID, sourceIP string,
) (map[string]any, error) {
	hbResp, err := s.AgentHeartbeat(ctx, bearerToken, headerOrgID, "cfg_sync", sourceIP, models.AgentHeartbeatRequest{
		ConnectorID:    strings.TrimSpace(queryConnectorID),
		OrganizationID: strings.TrimSpace(headerOrgID),
	})
	if err != nil {
		return nil, err
	}

	tunnels, _, err := s.store.ListTunnels(ctx, hbResp.Connector.OrganizationID, models.TunnelListFilter{Page: 1, PageSize: 500})
	if err != nil {
		return nil, apperrors.Internal("Failed to load connector tunnel routes.", err)
	}

	routes := make([]map[string]any, 0)
	for _, t := range tunnels {
		if t.ConnectorID != hbResp.Connector.ID {
			continue
		}
		routes = append(routes, map[string]any{
			"tunnelId":       t.ID,
			"tunnelName":     t.Name,
			"organizationId": t.OrganizationID,
			"connectorId":    t.ConnectorID,
			"hostname":       t.Hostname,
			"protocol":       t.Protocol,
			"localOrigin":    t.LocalOrigin,
			"serviceAddress": t.ServiceAddress,
			"servicePort":    t.ServicePort,
			"servicePath":    t.ServicePath,
			"desiredState":   t.DesiredState,
			"enabled":        t.Enabled,
		})
	}

	return map[string]any{
		"organizationId": hbResp.Connector.OrganizationID,
		"connectorId":    hbResp.Connector.ID,
		"connector":      hbResp.Connector,
		"tunnels":        routes,
		"syncedAt":       s.now().Format(time.RFC3339),
	}, nil
}

// GetRelayStatus returns truthful runtime and transport metadata for the Phase 9 Public Relay Engine.
func (s *ControlService) GetRelayStatus() map[string]any {
	nowISO := s.now().Format(time.RFC3339)
	if s.relayRuntime == nil {
		return map[string]any{
			"status":                  models.ComponentStatusNotConfigured,
			"relayAttached":           false,
			"protocolVersion":         "mql-tunnel/v1",
			"transportMode":           "tls13-framed-tcp",
			"transportLabel":          "TLS 1.3 Framed Transport (QUIC Interface Ready)",
			"quicProductionActive":    false,
			"activeConnectorSessions": 0,
			"detail":                  "Phase 9 networking engine implemented. Start mcqueenlink-relay or run in-process relay to accept live connector sessions.",
			"checkedAt":               nowISO,
		}
	}
	return map[string]any{
		"status":                  models.ComponentStatusOperational,
		"relayAttached":           true,
		"protocolVersion":         "mql-tunnel/v1",
		"transportMode":           "tls13-framed-tcp",
		"transportLabel":          "TLS 1.3 Framed Transport (QUIC Interface Ready)",
		"quicProductionActive":    false,
		"activeConnectorSessions": s.relayRuntime.ActiveSessionCount(),
		"httpAddr":                s.relayRuntime.HTTPAddr(),
		"httpsAddr":               s.relayRuntime.HTTPSAddr(),
		"agentTls13Addr":          s.relayRuntime.AgentAddr(),
		"checkedAt":               nowISO,
	}
}

