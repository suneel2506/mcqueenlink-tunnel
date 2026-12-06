package services

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/repositories"
)

// EventBroadcaster publishes tenant-scoped real-time events to connected WebSocket clients.
type EventBroadcaster interface {
	BroadcastToOrg(orgID string, event models.WSEvent)
}

// RelayRuntimeProvider exposes live telemetry from an attached Phase 9 Public Relay Server.
type RelayRuntimeProvider interface {
	ActiveSessionCount() int
	HTTPAddr() string
	HTTPSAddr() string
	AgentAddr() string
}

// ControlService implements Phase 2-9 control-plane use cases with input validation,
// audit logging, and real-time event broadcasting.
type ControlService struct {
	store            repositories.Store
	broadcaster      EventBroadcaster
	startedAt        time.Time
	version          string
	appEnv           string
	heartbeatTimeout time.Duration
	enrollmentTTL    time.Duration
	nowFunc          func() time.Time

	// Phase 6 Domain, DNS & TLS provider abstractions
	dnsLookup            DNSLookupClient
	dnsProvider          DNSProviderAdapter
	tlsProvider          CertificateAuthorityProvider
	domainVerifyTTL      time.Duration
	domainVerifyRateMax  int
	verifyAttemptMu      sync.Mutex
	verifyAttemptsWindow map[string][]time.Time

	// Phase 8 Monitoring & Phase 9 Relay Runtime integration
	redisURL     string
	relayRuntime RelayRuntimeProvider
}

// NewControlService builds a ControlService wired to a Store and optional EventBroadcaster.
func NewControlService(store repositories.Store, broadcaster EventBroadcaster, version, appEnv string) *ControlService {
	return &ControlService{
		store:                store,
		broadcaster:          broadcaster,
		startedAt:            time.Now().UTC(),
		version:              version,
		appEnv:               appEnv,
		heartbeatTimeout:     90 * time.Second,
		enrollmentTTL:        30 * time.Minute,
		nowFunc:              func() time.Time { return time.Now().UTC() },
		dnsLookup:            StdlibDNSResolver{Timeout: 5 * time.Second},
		dnsProvider:          ManualUnconfiguredDNSProvider{},
		tlsProvider:          UnconfiguredACMEProvider{},
		domainVerifyTTL:      24 * time.Hour,
		domainVerifyRateMax:  10,
		verifyAttemptsWindow: make(map[string][]time.Time),
	}
}

// SetRedisURL configures optional Redis endpoint probing for system health reporting.
func (s *ControlService) SetRedisURL(raw string) {
	s.redisURL = strings.TrimSpace(raw)
}

// AttachRelayRuntime links an active Phase 9 Public Relay Server instance for truthful health and status reporting.
func (s *ControlService) AttachRelayRuntime(r RelayRuntimeProvider) {
	s.relayRuntime = r
}

// Health inspects database, optional Redis, WebSocket, and relay connectivity.
func (s *ControlService) Health(ctx context.Context) models.HealthStatus {
	dbState := "connected"
	status := "healthy"
	if s.store == nil {
		dbState = "unconfigured"
		status = "degraded"
	} else if err := s.store.Ping(ctx); err != nil {
		dbState = "unreachable"
		status = "degraded"
	}

	redisStatus, _ := s.checkRedisStatus(ctx)
	wsState := "not_configured"
	if s.broadcaster != nil {
		wsState = "operational"
	}
	relayState := "not_configured"
	if s.relayRuntime != nil {
		relayState = "operational"
	}

	return models.HealthStatus{
		Status:      status,
		Service:     "mcqueenlink-control-api",
		Version:     s.version,
		Environment: s.appEnv,
		Database:    dbState,
		Redis:       strings.ToLower(strings.ReplaceAll(redisStatus, " ", "_")),
		WebSocket:   wsState,
		Relay:       relayState,
		UptimeSec:   int64(time.Since(s.startedAt).Seconds()),
	}
}

// ListOrganizations returns organizations the authenticated user belongs to.
func (s *ControlService) ListOrganizations(ctx context.Context, principal models.Principal, page, pageSize int) ([]models.Organization, apperrors.Pagination, error) {
	page, pageSize = normalizePagination(page, pageSize)
	orgs, total, err := s.store.ListOrganizationsForUser(ctx, principal.UserID, page, pageSize)
	if err != nil {
		return nil, apperrors.Pagination{}, apperrors.Internal("Failed to load organizations.", err)
	}
	return orgs, makePagination(page, pageSize, total), nil
}

// ListTunnels returns filtered, paginated tunnels within orgID.
func (s *ControlService) ListTunnels(ctx context.Context, orgID string, filter models.TunnelListFilter) ([]models.Tunnel, apperrors.Pagination, error) {
	filter.Page, filter.PageSize = normalizePagination(filter.Page, filter.PageSize)
	tunnels, total, err := s.store.ListTunnels(ctx, orgID, filter)
	if err != nil {
		return nil, apperrors.Pagination{}, apperrors.Internal("Failed to list tunnels.", err)
	}
	return tunnels, makePagination(filter.Page, filter.PageSize, total), nil
}

// GetTunnel fetches a single tunnel strictly within orgID.
func (s *ControlService) GetTunnel(ctx context.Context, orgID, tunnelID string) (*models.Tunnel, error) {
	if strings.TrimSpace(tunnelID) == "" {
		return nil, apperrors.BadRequest("INVALID_ID", "Tunnel ID is required.", "id")
	}
	tunnel, err := s.store.GetTunnel(ctx, orgID, tunnelID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Tunnel not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to load tunnel.", err)
	}
	return tunnel, nil
}

// CreateTunnel validates input, verifies optional connector/domain tenancy, persists the tunnel + default route,
// records tunnel lifecycle events, structured logs, audit events, and broadcasts real-time updates to the organization.
func (s *ControlService) CreateTunnel(
	ctx context.Context,
	principal models.Principal,
	orgID, requestID, sourceIP string,
	req models.CreateTunnelRequest,
) (*models.Tunnel, error) {
	if principal.Role == "Viewer" {
		return nil, apperrors.Forbidden("Viewer role cannot create tunnels.")
	}

	name, err := models.ValidateTunnelName(req.Name)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "name")
	}
	description, err := models.ValidateTunnelDescription(req.Description)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "description")
	}
	hostname, err := models.ValidateHostname(req.Hostname)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "hostname")
	}
	protocol, err := models.ValidateProtocol(req.Protocol)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "protocol")
	}

	var serviceAddr string
	var servicePort int
	var servicePath string
	var origin string

	if strings.TrimSpace(req.ServiceAddress) != "" || req.ServicePort > 0 {
		serviceAddr, err = models.ValidateServiceAddress(req.ServiceAddress)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "serviceAddress")
		}
		servicePort, err = models.ValidateServicePort(req.ServicePort)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "servicePort")
		}
		servicePath, err = models.ValidateServicePath(req.ServicePath)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "servicePath")
		}
		origin = models.BuildLocalOrigin(protocol, serviceAddr, servicePort, servicePath)
	} else {
		origin, err = models.ValidateLocalOrigin(req.LocalOrigin)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "localOrigin")
		}
		serviceAddr, servicePort, servicePath, err = models.ParseLocalOriginParts(origin, protocol)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "localOrigin")
		}
		if strings.TrimSpace(req.ServicePath) != "" {
			servicePath, err = models.ValidateServicePath(req.ServicePath)
			if err != nil {
				return nil, apperrors.Validation(err.Error(), "servicePath")
			}
		}
	}

	tunnelID, err := models.ValidateTunnelID(req.ID)
	if err != nil {
		return nil, apperrors.Validation(err.Error(), "id")
	}
	if tunnelID == "" {
		tunnelID = "tnl_" + randomHex(6)
	}

	domainID := strings.TrimSpace(req.DomainID)
	var domainObj *models.Domain
	if domainID != "" {
		d, dErr := s.store.GetDomain(ctx, orgID, domainID)
		if dErr != nil {
			if errors.Is(dErr, repositories.ErrNotFound) {
				return nil, apperrors.Validation("Selected domain does not belong to this organization.", "domainId")
			}
			return nil, apperrors.Internal("Failed to verify domain.", dErr)
		}
		domainObj = d
	}
	subdomain := strings.ToLower(strings.TrimSpace(req.Subdomain))
	if subdomain == "" {
		if parts := strings.SplitN(hostname, ".", 2); len(parts) == 2 {
			subdomain = parts[0]
		}
	}
	dnsReadiness := models.ComputeDNSReadiness(domainObj, hostname)

	connectorID := strings.TrimSpace(req.ConnectorID)
	connectorName := "No connector assigned"
	if connectorID != "" {
		connector, cErr := s.store.GetConnector(ctx, orgID, connectorID)
		if cErr != nil {
			if errors.Is(cErr, repositories.ErrNotFound) {
				return nil, apperrors.Validation("Assigned connector does not belong to this organization.", "connectorId")
			}
			return nil, apperrors.Internal("Failed to verify connector.", cErr)
		}
		if connector.Status == "Revoked" || connector.RevokedAt != "" {
			return nil, apperrors.Validation("Revoked connectors cannot be assigned to tunnels.", "connectorId")
		}
		connectorName = connector.Name
	}

	desiredState := "running"
	if strings.TrimSpace(req.DesiredState) != "" {
		ds, dsErr := models.ValidateDesiredState(req.DesiredState)
		if dsErr != nil {
			return nil, apperrors.Validation(dsErr.Error(), "desiredState")
		}
		desiredState = ds
	} else if req.Enabled != nil && !*req.Enabled {
		desiredState = "stopped"
	}

	enabled := desiredState == "running"
	observedState := models.ComputeObservedState(desiredState, connectorID)
	status := "Connecting"
	if !enabled {
		status = "Disabled"
	}

	now := time.Now().UTC()
	nowISO := now.Format(time.RFC3339)
	tunnel := models.Tunnel{
		ID:                 tunnelID,
		OrganizationID:     orgID,
		Name:               name,
		Description:        description,
		ConnectorID:        connectorID,
		ConnectorName:      connectorName,
		Hostname:           hostname,
		DomainID:           domainID,
		Subdomain:          subdomain,
		DNSReadinessStatus: dnsReadiness,
		LocalOrigin:        origin,
		ServiceAddress:     serviceAddr,
		ServicePort:        servicePort,
		ServicePath:        servicePath,
		Protocol:           protocol,
		Status:             status,
		DesiredState:       desiredState,
		ObservedState:      observedState,
		Enabled:            enabled,
		LastHeartbeat:      "Never connected",
		CreatedAt:          nowISO,
		UpdatedAt:          nowISO,
		Routes: []models.TunnelRoute{
			{
				ID:            "rt_" + randomHex(4),
				Hostname:      hostname,
				PathPrefix:    servicePath,
				OriginAddress: origin,
				Enabled:       enabled,
			},
		},
	}
	if enabled {
		tunnel.StartedAt = nowISO
	}

	created, err := s.store.CreateTunnel(ctx, tunnel)
	if err != nil {
		if errors.Is(err, repositories.ErrConflict) {
			return nil, apperrors.Conflict("A tunnel with this ID or hostname already exists in the organization.", "hostname")
		}
		return nil, apperrors.Internal("Failed to create tunnel.", err)
	}

	_ = s.store.CreateTunnelEvent(ctx, models.TunnelEvent{
		ID:             "tev_" + randomHex(6),
		OrganizationID: orgID,
		TunnelID:       created.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      "tunnel.created",
		DesiredState:   created.DesiredState,
		ObservedState:  created.ObservedState,
		Message:        fmt.Sprintf("Tunnel configured for %s -> %s (%s). Observed state: %s.", created.Hostname, created.LocalOrigin, created.Protocol, created.ObservedState),
		Metadata: map[string]any{
			"hostname":       created.Hostname,
			"serviceAddress": created.ServiceAddress,
			"servicePort":    created.ServicePort,
			"protocol":       created.Protocol,
			"connectorId":    created.ConnectorID,
		},
		CreatedAt: nowISO,
	})

	logEntry := models.SanitizeLogEntry(models.LogEntry{
		ID:             "log_" + randomHex(6),
		OrganizationID: orgID,
		TunnelID:       created.ID,
		TunnelName:     created.Name,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		SourceIP:       sourceIP,
		Category:       models.LogCategoryTunnel,
		Action:         "tunnel.created",
		Timestamp:      nowISO,
		Level:          "INFO",
		Component:      "control-api",
		CorrelationID:  requestID,
		Message:        fmt.Sprintf("Tunnel %s created for %s -> %s (desired=%s, observed=%s)", created.ID, created.Hostname, created.LocalOrigin, created.DesiredState, created.ObservedState),
		Metadata: map[string]any{
			"hostname":      created.Hostname,
			"desiredState":  created.DesiredState,
			"observedState": created.ObservedState,
		},
	})
	_ = s.store.CreateLogEntry(ctx, logEntry)
	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "tunnel.created",
		Target:         created.ID,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"hostname":      created.Hostname,
			"localOrigin":   created.LocalOrigin,
			"desiredState":  created.DesiredState,
			"observedState": created.ObservedState,
		},
		CreatedAt: now,
	})

	s.publish(orgID, models.WSEventTunnelStatus, map[string]any{
		"action": "created",
		"tunnel": created,
	})
	s.publish(orgID, models.WSEventLogEntry, logEntry)
	s.publish(orgID, models.WSEventDashboardRefresh, map[string]any{
		"scope":  "tunnels",
		"action": "created",
	})
	s.publish(orgID, models.WSEventNotificationCreated, map[string]any{
		"id":        "ntf_" + randomHex(5),
		"title":     fmt.Sprintf("Tunnel %s created", created.Name),
		"message":   fmt.Sprintf("%s configured (%s)", created.Hostname, created.ObservedState),
		"timestamp": nowISO,
		"category":  "tunnel",
	})

	return created, nil
}

// UpdateTunnel applies validated partial updates to an organization's tunnel,
// always recomputing honest observed_state server-side.
func (s *ControlService) UpdateTunnel(
	ctx context.Context,
	principal models.Principal,
	orgID, tunnelID, requestID, sourceIP string,
	req models.UpdateTunnelRequest,
) (*models.Tunnel, error) {
	if principal.Role == "Viewer" {
		return nil, apperrors.Forbidden("Viewer role cannot modify tunnels.")
	}

	existing, err := s.store.GetTunnel(ctx, orgID, tunnelID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Tunnel not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to load tunnel.", err)
	}

	eventType := "tunnel.updated"

	if req.Name != nil {
		v, err := models.ValidateTunnelName(*req.Name)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "name")
		}
		req.Name = &v
	}
	if req.Description != nil {
		v, err := models.ValidateTunnelDescription(*req.Description)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "description")
		}
		req.Description = &v
	}

	nextHostname := existing.Hostname
	if req.Hostname != nil {
		v, err := models.ValidateHostname(*req.Hostname)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "hostname")
		}
		req.Hostname = &v
		nextHostname = v
		if req.Subdomain == nil {
			if parts := strings.SplitN(v, ".", 2); len(parts) == 2 {
				sub := parts[0]
				req.Subdomain = &sub
			}
		}
		eventType = "tunnel.hostname_updated"
	}

	nextDomainID := existing.DomainID
	var domainObj *models.Domain
	if req.DomainID != nil {
		did := strings.TrimSpace(*req.DomainID)
		if did != "" {
			d, dErr := s.store.GetDomain(ctx, orgID, did)
			if dErr != nil {
				if errors.Is(dErr, repositories.ErrNotFound) {
					return nil, apperrors.Validation("Selected domain does not belong to this organization.", "domainId")
				}
				return nil, apperrors.Internal("Failed to verify domain.", dErr)
			}
			domainObj = d
		}
		req.DomainID = &did
		nextDomainID = did
		eventType = "tunnel.hostname_updated"
	} else if nextDomainID != "" {
		if d, dErr := s.store.GetDomain(ctx, orgID, nextDomainID); dErr == nil {
			domainObj = d
		}
	}
	if req.Hostname != nil || req.DomainID != nil {
		readiness := models.ComputeDNSReadiness(domainObj, nextHostname)
		req.DNSReadinessStatus = &readiness
	}

	nextProtocol := existing.Protocol
	if req.Protocol != nil {
		v, err := models.ValidateProtocol(*req.Protocol)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "protocol")
		}
		req.Protocol = &v
		nextProtocol = v
	}

	if req.ServiceAddress != nil || req.ServicePort != nil || req.ServicePath != nil {
		addr := existing.ServiceAddress
		if req.ServiceAddress != nil {
			v, err := models.ValidateServiceAddress(*req.ServiceAddress)
			if err != nil {
				return nil, apperrors.Validation(err.Error(), "serviceAddress")
			}
			req.ServiceAddress = &v
			addr = v
		}
		port := existing.ServicePort
		if req.ServicePort != nil {
			v, err := models.ValidateServicePort(*req.ServicePort)
			if err != nil {
				return nil, apperrors.Validation(err.Error(), "servicePort")
			}
			req.ServicePort = &v
			port = v
		}
		path := existing.ServicePath
		if req.ServicePath != nil {
			v, err := models.ValidateServicePath(*req.ServicePath)
			if err != nil {
				return nil, apperrors.Validation(err.Error(), "servicePath")
			}
			req.ServicePath = &v
			path = v
		}
		if addr == "" {
			addr = "127.0.0.1"
		}
		if port < 1 {
			port = 80
		}
		if path == "" {
			path = "/"
		}
		rebuilt := models.BuildLocalOrigin(nextProtocol, addr, port, path)
		req.LocalOrigin = &rebuilt
	} else if req.LocalOrigin != nil {
		v, err := models.ValidateLocalOrigin(*req.LocalOrigin)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "localOrigin")
		}
		req.LocalOrigin = &v
		addr, port, path, pErr := models.ParseLocalOriginParts(v, nextProtocol)
		if pErr != nil {
			return nil, apperrors.Validation(pErr.Error(), "localOrigin")
		}
		req.ServiceAddress = &addr
		req.ServicePort = &port
		req.ServicePath = &path
	}

	nextConnectorID := existing.ConnectorID
	if req.ConnectorID != nil {
		cid := strings.TrimSpace(*req.ConnectorID)
		if cid != "" {
			conn, cErr := s.store.GetConnector(ctx, orgID, cid)
			if cErr != nil {
				if errors.Is(cErr, repositories.ErrNotFound) {
					return nil, apperrors.Validation("Assigned connector does not belong to this organization.", "connectorId")
				}
				return nil, apperrors.Internal("Failed to verify connector.", cErr)
			}
			if conn.Status == "Revoked" || conn.RevokedAt != "" {
				return nil, apperrors.Validation("Revoked connectors cannot be assigned to tunnels.", "connectorId")
			}
		}
		req.ConnectorID = &cid
		nextConnectorID = cid
		eventType = "tunnel.connector_changed"
	}

	nextDesired := existing.DesiredState
	if nextDesired == "" {
		if existing.Enabled {
			nextDesired = "running"
		} else {
			nextDesired = "stopped"
		}
	}
	if req.DesiredState != nil {
		v, err := models.ValidateDesiredState(*req.DesiredState)
		if err != nil {
			return nil, apperrors.Validation(err.Error(), "desiredState")
		}
		req.DesiredState = &v
		nextDesired = v
		en := v == "running"
		req.Enabled = &en
	} else if req.Enabled != nil {
		if *req.Enabled {
			nextDesired = "running"
		} else {
			nextDesired = "stopped"
		}
		req.DesiredState = &nextDesired
	}

	// Never let client payloads forge fake Connected/Active observed states.
	honestObserved := models.ComputeObservedState(nextDesired, nextConnectorID)
	req.ObservedState = &honestObserved
	legacyStatus := "Connecting"
	if nextDesired == "stopped" {
		legacyStatus = "Disabled"
	}
	req.Status = &legacyStatus

	updated, err := s.store.UpdateTunnel(ctx, orgID, tunnelID, req)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Tunnel not found in this organization.")
		}
		if errors.Is(err, repositories.ErrConflict) {
			return nil, apperrors.Conflict("Hostname is already assigned to another tunnel in this organization.", "hostname")
		}
		return nil, apperrors.Internal("Failed to update tunnel.", err)
	}

	now := time.Now().UTC()
	nowISO := now.Format(time.RFC3339)

	_ = s.store.CreateTunnelEvent(ctx, models.TunnelEvent{
		ID:             "tev_" + randomHex(6),
		OrganizationID: orgID,
		TunnelID:       updated.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      eventType,
		DesiredState:   updated.DesiredState,
		ObservedState:  updated.ObservedState,
		Message:        fmt.Sprintf("Configuration updated (%s -> %s). Desired: %s, Observed: %s.", updated.Hostname, updated.LocalOrigin, updated.DesiredState, updated.ObservedState),
		Metadata: map[string]any{
			"hostname":       updated.Hostname,
			"localOrigin":    updated.LocalOrigin,
			"connectorId":    updated.ConnectorID,
			"desiredState":   updated.DesiredState,
			"observedState":  updated.ObservedState,
		},
		CreatedAt: nowISO,
	})

	logEntry := models.SanitizeLogEntry(models.LogEntry{
		ID:             "log_" + randomHex(6),
		OrganizationID: orgID,
		TunnelID:       updated.ID,
		TunnelName:     updated.Name,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		SourceIP:       sourceIP,
		Category:       models.LogCategoryTunnel,
		Action:         eventType,
		Timestamp:      nowISO,
		Level:          "INFO",
		Component:      "control-api",
		CorrelationID:  requestID,
		Message:        fmt.Sprintf("Tunnel %s updated (desired=%s, observed=%s)", updated.ID, updated.DesiredState, updated.ObservedState),
		Metadata: map[string]any{
			"desiredState":  updated.DesiredState,
			"observedState": updated.ObservedState,
		},
	})
	_ = s.store.CreateLogEntry(ctx, logEntry)
	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "tunnel.updated",
		Target:         updated.ID,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"desiredState":  updated.DesiredState,
			"observedState": updated.ObservedState,
			"enabled":       updated.Enabled,
		},
		CreatedAt: now,
	})

	s.publish(orgID, models.WSEventTunnelStatus, map[string]any{
		"action": "updated",
		"tunnel": updated,
	})
	s.publish(orgID, models.WSEventLogEntry, logEntry)
	s.publish(orgID, models.WSEventDashboardRefresh, map[string]any{
		"scope":  "tunnels",
		"action": "updated",
	})

	return updated, nil
}

// StartTunnel records a desired_state="running" request without fabricating a live Connected state.
func (s *ControlService) StartTunnel(ctx context.Context, principal models.Principal, orgID, tunnelID, requestID, sourceIP string) (*models.Tunnel, error) {
	return s.transitionTunnelLifecycle(ctx, principal, orgID, tunnelID, requestID, sourceIP, "start")
}

// StopTunnel records a desired_state="stopped" request and sets observed_state="Offline".
func (s *ControlService) StopTunnel(ctx context.Context, principal models.Principal, orgID, tunnelID, requestID, sourceIP string) (*models.Tunnel, error) {
	return s.transitionTunnelLifecycle(ctx, principal, orgID, tunnelID, requestID, sourceIP, "stop")
}

// RestartTunnel records a restart request, updating restarted_at while keeping honest observed_state.
func (s *ControlService) RestartTunnel(ctx context.Context, principal models.Principal, orgID, tunnelID, requestID, sourceIP string) (*models.Tunnel, error) {
	return s.transitionTunnelLifecycle(ctx, principal, orgID, tunnelID, requestID, sourceIP, "restart")
}

func (s *ControlService) transitionTunnelLifecycle(
	ctx context.Context,
	principal models.Principal,
	orgID, tunnelID, requestID, sourceIP, action string,
) (*models.Tunnel, error) {
	if principal.Role == "Viewer" {
		return nil, apperrors.Forbidden("Viewer role cannot change tunnel lifecycle state.")
	}
	existing, err := s.store.GetTunnel(ctx, orgID, tunnelID)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Tunnel not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to load tunnel.", err)
	}

	desiredState := "running"
	enabled := true
	legacyStatus := "Connecting"
	eventType := "tunnel.start_requested"
	auditAction := "tunnel.started"
	actionVerb := "Start requested"

	switch action {
	case "stop":
		desiredState = "stopped"
		enabled = false
		legacyStatus = "Disabled"
		eventType = "tunnel.stop_requested"
		auditAction = "tunnel.stopped"
		actionVerb = "Stop requested"
	case "restart":
		desiredState = "running"
		enabled = true
		legacyStatus = "Connecting"
		eventType = "tunnel.restart_requested"
		auditAction = "tunnel.restarted"
		actionVerb = "Restart requested"
	}

	observedState := models.ComputeObservedState(desiredState, existing.ConnectorID)
	now := time.Now().UTC()
	nowISO := now.Format(time.RFC3339)

	updated, err := s.store.UpdateTunnelLifecycle(ctx, orgID, tunnelID, desiredState, observedState, legacyStatus, enabled, action, now)
	if err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.NotFound("Tunnel not found in this organization.")
		}
		return nil, apperrors.Internal("Failed to update tunnel lifecycle state.", err)
	}

	msg := fmt.Sprintf("%s by %s. Desired state is %s; observed connection state is %s.", actionVerb, principal.Email, updated.DesiredState, updated.ObservedState)
	_ = s.store.CreateTunnelEvent(ctx, models.TunnelEvent{
		ID:             "tev_" + randomHex(6),
		OrganizationID: orgID,
		TunnelID:       updated.ID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		EventType:      eventType,
		DesiredState:   updated.DesiredState,
		ObservedState:  updated.ObservedState,
		Message:        msg,
		Metadata: map[string]any{
			"action":      action,
			"connectorId": updated.ConnectorID,
		},
		CreatedAt: nowISO,
	})

	logEntry := models.SanitizeLogEntry(models.LogEntry{
		ID:             "log_" + randomHex(6),
		OrganizationID: orgID,
		TunnelID:       updated.ID,
		TunnelName:     updated.Name,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		SourceIP:       sourceIP,
		Category:       models.LogCategoryTunnel,
		Action:         auditAction,
		Timestamp:      nowISO,
		Level:          "INFO",
		Component:      "control-api",
		CorrelationID:  requestID,
		Message:        msg,
		Metadata: map[string]any{
			"desiredState":  updated.DesiredState,
			"observedState": updated.ObservedState,
		},
	})
	_ = s.store.CreateLogEntry(ctx, logEntry)
	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         auditAction,
		Target:         updated.ID,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		Metadata: map[string]any{
			"desiredState":  updated.DesiredState,
			"observedState": updated.ObservedState,
		},
		CreatedAt: now,
	})

	s.publish(orgID, models.WSEventTunnelStatus, map[string]any{
		"action": action,
		"tunnel": updated,
	})
	s.publish(orgID, models.WSEventLogEntry, logEntry)
	s.publish(orgID, models.WSEventDashboardRefresh, map[string]any{
		"scope":  "tunnels",
		"action": action,
	})

	return updated, nil
}

// ListTunnelEvents returns paginated lifecycle & configuration events for a tunnel strictly within orgID.
func (s *ControlService) ListTunnelEvents(ctx context.Context, orgID, tunnelID string, page, pageSize int) ([]models.TunnelEvent, apperrors.Pagination, error) {
	if strings.TrimSpace(tunnelID) == "" {
		return nil, apperrors.Pagination{}, apperrors.BadRequest("INVALID_ID", "Tunnel ID is required.", "id")
	}
	// Verify tunnel ownership inside caller's organization before returning events (anti-IDOR)
	if _, err := s.store.GetTunnel(ctx, orgID, tunnelID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return nil, apperrors.Pagination{}, apperrors.NotFound("Tunnel not found in this organization.")
		}
		return nil, apperrors.Pagination{}, apperrors.Internal("Failed to verify tunnel.", err)
	}
	page, pageSize = normalizePagination(page, pageSize)
	events, total, err := s.store.ListTunnelEvents(ctx, orgID, tunnelID, page, pageSize)
	if err != nil {
		return nil, apperrors.Pagination{}, apperrors.Internal("Failed to list tunnel events.", err)
	}
	return events, makePagination(page, pageSize, total), nil
}

// DeleteTunnel removes a tunnel strictly within orgID and broadcasts its removal.
// Only Organization Admin and Super Admin roles may delete tunnels.
func (s *ControlService) DeleteTunnel(ctx context.Context, principal models.Principal, orgID, tunnelID, requestID, sourceIP string) error {
	if principal.Role != "Organization Admin" && principal.Role != "Super Admin" {
		return apperrors.Forbidden("Only Organization Admins can delete tunnels.")
	}
	if err := s.store.DeleteTunnel(ctx, orgID, tunnelID); err != nil {
		if errors.Is(err, repositories.ErrNotFound) {
			return apperrors.NotFound("Tunnel not found in this organization.")
		}
		return apperrors.Internal("Failed to delete tunnel.", err)
	}

	_ = s.store.CreateAuditEvent(ctx, models.AuditEvent{
		ID:             "aud_" + randomHex(6),
		OrganizationID: orgID,
		ActorID:        principal.UserID,
		ActorEmail:     principal.Email,
		ActorRole:      principal.Role,
		Action:         "tunnel.deleted",
		Target:         tunnelID,
		CorrelationID:  requestID,
		SourceIP:       sourceIP,
		CreatedAt:      time.Now().UTC(),
	})

	s.publish(orgID, models.WSEventTunnelStatus, map[string]any{
		"action":   "deleted",
		"tunnelId": tunnelID,
	})
	return nil
}

// ListDomains returns paginated domains belonging to orgID.
func (s *ControlService) ListDomains(ctx context.Context, orgID string, page, pageSize int) ([]models.Domain, apperrors.Pagination, error) {
	page, pageSize = normalizePagination(page, pageSize)
	items, total, err := s.store.ListDomains(ctx, orgID, page, pageSize)
	if err != nil {
		return nil, apperrors.Pagination{}, apperrors.Internal("Failed to list domains.", err)
	}
	return items, makePagination(page, pageSize, total), nil
}

// GetOverviewAnalytics computes aggregate metrics for orgID.
func (s *ControlService) GetOverviewAnalytics(ctx context.Context, orgID string) (*models.OverviewAnalytics, error) {
	stats, err := s.store.GetOverviewAnalytics(ctx, orgID)
	if err != nil {
		return nil, apperrors.Internal("Failed to compute overview analytics.", err)
	}
	stats.ServerUptimeSec = int64(time.Since(s.startedAt).Seconds())
	return stats, nil
}

// ListLogs returns filtered, paginated structured logs belonging to orgID.
func (s *ControlService) ListLogs(ctx context.Context, orgID string, filter models.LogListFilter) ([]models.LogEntry, apperrors.Pagination, error) {
	filter.Page, filter.PageSize = normalizePagination(filter.Page, filter.PageSize)
	items, total, err := s.store.ListLogs(ctx, orgID, filter)
	if err != nil {
		return nil, apperrors.Pagination{}, apperrors.Internal("Failed to load logs.", err)
	}
	return items, makePagination(filter.Page, filter.PageSize, total), nil
}

func (s *ControlService) publish(orgID string, eventType models.WSEventType, payload any) {
	if s.broadcaster == nil {
		return
	}
	s.broadcaster.BroadcastToOrg(orgID, models.WSEvent{
		Version:        "1",
		Type:           eventType,
		OrganizationID: orgID,
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		Payload:        payload,
	})
}

func normalizePagination(page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	if pageSize > 100 {
		pageSize = 100
	}
	return page, pageSize
}

func makePagination(page, pageSize, total int) apperrors.Pagination {
	totalPages := 1
	if total > 0 {
		totalPages = int(math.Ceil(float64(total) / float64(pageSize)))
	}
	return apperrors.Pagination{
		Page:       page,
		PageSize:   pageSize,
		Total:      total,
		TotalPages: totalPages,
	}
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
