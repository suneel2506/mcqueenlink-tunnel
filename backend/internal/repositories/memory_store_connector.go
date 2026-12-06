package repositories

import (
	"context"
	"strings"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

func (m *MemoryStore) hydrateConnectorLocked(c models.Connector) models.Connector {
	count := 0
	for _, t := range m.Tunnels {
		if t.OrganizationID == c.OrganizationID && t.ConnectorID == c.ID {
			count++
		}
	}
	if count > 0 || c.AssignedTunnels == 0 {
		c.AssignedTunnels = count
	}
	if c.OS == "" {
		if strings.HasPrefix(strings.ToLower(c.Platform), "windows") {
			c.OS = "Windows"
		} else {
			c.OS = "Linux"
		}
	}
	if c.Arch == "" {
		if strings.Contains(strings.ToLower(c.Platform), "arm64") {
			c.Arch = "arm64"
		} else {
			c.Arch = "amd64"
		}
	}
	if c.RegisteredAt == "" {
		c.RegisteredAt = c.CreatedAt
	}
	return c
}

func (m *MemoryStore) CreateConnectorWithEnrollment(
	_ context.Context,
	connector models.Connector,
	enrollment models.ConnectorEnrollmentRecord,
) (*models.Connector, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, exists := m.Connectors[connector.ID]; exists {
		return nil, ErrConflict
	}
	for _, existing := range m.Connectors {
		if existing.OrganizationID == connector.OrganizationID && strings.EqualFold(existing.Name, connector.Name) {
			return nil, ErrConflict
		}
	}
	if _, exists := m.ConnectorEnrollments[enrollment.TokenHash]; exists {
		return nil, ErrConflict
	}

	nowISO := time.Now().UTC().Format(time.RFC3339)
	if connector.CreatedAt == "" {
		connector.CreatedAt = nowISO
	}
	if connector.RegisteredAt == "" {
		connector.RegisteredAt = connector.CreatedAt
	}
	if connector.UpdatedAt == "" {
		connector.UpdatedAt = nowISO
	}
	if connector.Status == "" {
		connector.Status = "Pending"
	}

	m.Connectors[connector.ID] = connector
	m.ConnectorEnrollments[enrollment.TokenHash] = enrollment
	cp := m.hydrateConnectorLocked(connector)
	return &cp, nil
}

func (m *MemoryStore) UpdateConnector(
	_ context.Context,
	orgID, connectorID string,
	req models.UpdateConnectorRequest,
) (*models.Connector, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.Connectors[connectorID]
	if !ok || c.OrganizationID != orgID {
		return nil, ErrNotFound
	}

	if req.Name != nil && !strings.EqualFold(*req.Name, c.Name) {
		for _, other := range m.Connectors {
			if other.ID != c.ID && other.OrganizationID == orgID && strings.EqualFold(other.Name, *req.Name) {
				return nil, ErrConflict
			}
		}
		c.Name = *req.Name
		// Update denormalized ConnectorName on bound tunnels in the same organization
		for tid, t := range m.Tunnels {
			if t.OrganizationID == orgID && t.ConnectorID == c.ID {
				t.ConnectorName = c.Name
				m.Tunnels[tid] = t
			}
		}
	}
	if req.Description != nil {
		c.Description = *req.Description
	}
	c.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	m.Connectors[connectorID] = c
	cp := m.hydrateConnectorLocked(c)
	return &cp, nil
}

func (m *MemoryStore) RevokeConnector(
	_ context.Context,
	orgID, connectorID, reason string,
	at time.Time,
) (*models.Connector, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.Connectors[connectorID]
	if !ok || c.OrganizationID != orgID {
		return nil, ErrNotFound
	}

	ts := at.UTC()
	nowISO := ts.Format(time.RFC3339)
	c.Status = "Revoked"
	c.RevokedAt = nowISO
	c.RevokedReason = reason
	c.CredentialHash = ""
	c.Uptime = "Revoked"
	c.UpdatedAt = nowISO
	m.Connectors[connectorID] = c

	// Revoke all pending enrollment tokens for this connector
	for hash, enr := range m.ConnectorEnrollments {
		if enr.OrganizationID == orgID && enr.ConnectorID == connectorID && enr.RevokedAt == nil {
			enr.RevokedAt = &ts
			m.ConnectorEnrollments[hash] = enr
		}
	}

	cp := m.hydrateConnectorLocked(c)
	return &cp, nil
}

func (m *MemoryStore) RotateConnectorToken(
	_ context.Context,
	orgID, connectorID, tokenPrefix, credentialHash string,
	at time.Time,
) (*models.Connector, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.Connectors[connectorID]
	if !ok || c.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	if c.Status == "Revoked" || c.RevokedAt != "" {
		return nil, ErrConnectorRevoked
	}

	nowISO := at.UTC().Format(time.RFC3339)
	c.TokenPrefix = tokenPrefix
	c.CredentialHash = credentialHash
	if c.CredentialIssuedAt == "" {
		c.CredentialIssuedAt = nowISO
	}
	c.CredentialRotatedAt = nowISO
	c.UpdatedAt = nowISO
	m.Connectors[connectorID] = c

	cp := m.hydrateConnectorLocked(c)
	return &cp, nil
}

func (m *MemoryStore) DeleteConnector(_ context.Context, orgID, connectorID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	c, ok := m.Connectors[connectorID]
	if !ok || c.OrganizationID != orgID {
		return ErrNotFound
	}

	// Safely unbind any organization tunnels assigned to this connector
	nowISO := time.Now().UTC().Format(time.RFC3339)
	for tid, t := range m.Tunnels {
		if t.OrganizationID == orgID && t.ConnectorID == connectorID {
			t.ConnectorID = ""
			t.ConnectorName = "No connector assigned"
			t.ObservedState = models.ComputeObservedState(t.DesiredState, "")
			t.UpdatedAt = nowISO
			m.Tunnels[tid] = t
		}
	}

	delete(m.Connectors, connectorID)

	for hash, enr := range m.ConnectorEnrollments {
		if enr.OrganizationID == orgID && enr.ConnectorID == connectorID {
			delete(m.ConnectorEnrollments, hash)
		}
	}

	keptEvents := make([]models.ConnectorEvent, 0, len(m.ConnectorEvents))
	for _, ev := range m.ConnectorEvents {
		if !(ev.OrganizationID == orgID && ev.ConnectorID == connectorID) {
			keptEvents = append(keptEvents, ev)
		}
	}
	m.ConnectorEvents = keptEvents
	return nil
}

func (m *MemoryStore) ConsumeEnrollmentAndIssueCredential(
	_ context.Context,
	enrollmentTokenHash, claimedOrgID, claimedConnectorID, agentTokenPrefix, agentCredentialHash, version, hostname, publicKeyID, sourceIP string,
	now time.Time,
) (*models.Connector, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	enr, ok := m.ConnectorEnrollments[enrollmentTokenHash]
	if !ok {
		return nil, ErrNotFound
	}
	if enr.RevokedAt != nil {
		return nil, ErrTokenRevoked
	}
	if enr.UsedAt != nil {
		return nil, ErrTokenUsed
	}
	if now.UTC().After(enr.ExpiresAt) {
		return nil, ErrTokenExpired
	}
	if strings.TrimSpace(claimedOrgID) != "" && strings.TrimSpace(claimedOrgID) != enr.OrganizationID {
		return nil, ErrCrossOrgAccess
	}
	if strings.TrimSpace(claimedConnectorID) != "" && strings.TrimSpace(claimedConnectorID) != enr.ConnectorID {
		return nil, ErrCrossOrgAccess
	}

	c, ok := m.Connectors[enr.ConnectorID]
	if !ok || c.OrganizationID != enr.OrganizationID {
		return nil, ErrNotFound
	}
	if c.Status == "Revoked" || c.RevokedAt != "" {
		return nil, ErrConnectorRevoked
	}

	ts := now.UTC()
	nowISO := ts.Format(time.RFC3339)
	enr.UsedAt = &ts
	m.ConnectorEnrollments[enrollmentTokenHash] = enr

	c.TokenPrefix = agentTokenPrefix
	c.CredentialHash = agentCredentialHash
	c.CredentialIssuedAt = nowISO
	c.UpdatedAt = nowISO
	if strings.TrimSpace(version) != "" {
		c.Version = strings.TrimSpace(version)
	}
	if strings.TrimSpace(hostname) != "" {
		c.Hostname = strings.TrimSpace(hostname)
	}
	if strings.TrimSpace(publicKeyID) != "" {
		c.PublicKeyID = strings.TrimSpace(publicKeyID)
	}
	if strings.TrimSpace(sourceIP) != "" {
		c.IPAddress = strings.TrimSpace(sourceIP)
	}
	// Do NOT mark Online at enrollment; remains Pending until verified agent heartbeat arrives.
	if c.Status == "" || c.Status == "Connecting" {
		c.Status = "Pending"
	}
	c.Uptime = "Enrolled (awaiting heartbeat)"
	m.Connectors[c.ID] = c

	cp := m.hydrateConnectorLocked(c)
	return &cp, nil
}

func (m *MemoryStore) RecordAgentHeartbeat(
	_ context.Context,
	agentCredentialHash, claimedOrgID, claimedConnectorID, version, hostname, osLabel, archLabel, platformLabel, sourceIP string,
	now time.Time,
) (*models.Connector, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if strings.TrimSpace(agentCredentialHash) == "" {
		return nil, ErrNotFound
	}

	var foundID string
	for id, c := range m.Connectors {
		if c.CredentialHash != "" && c.CredentialHash == agentCredentialHash {
			foundID = id
			break
		}
	}
	if foundID == "" {
		return nil, ErrNotFound
	}

	c := m.Connectors[foundID]
	if c.Status == "Revoked" || c.RevokedAt != "" {
		return nil, ErrConnectorRevoked
	}
	if strings.TrimSpace(claimedOrgID) != "" && strings.TrimSpace(claimedOrgID) != c.OrganizationID {
		return nil, ErrCrossOrgAccess
	}
	if strings.TrimSpace(claimedConnectorID) != "" && strings.TrimSpace(claimedConnectorID) != c.ID {
		return nil, ErrCrossOrgAccess
	}

	nowISO := now.UTC().Format(time.RFC3339)
	c.Status = "Online"
	c.LastHeartbeatAt = nowISO
	c.LastSeenAt = nowISO
	c.LastSeen = nowISO
	c.UpdatedAt = nowISO
	c.Uptime = "Active heartbeat"
	if strings.TrimSpace(version) != "" {
		c.Version = strings.TrimSpace(version)
	}
	if strings.TrimSpace(hostname) != "" {
		c.Hostname = strings.TrimSpace(hostname)
	}
	if strings.TrimSpace(osLabel) != "" {
		c.OS = strings.TrimSpace(osLabel)
	}
	if strings.TrimSpace(archLabel) != "" {
		c.Arch = strings.TrimSpace(archLabel)
	}
	if strings.TrimSpace(platformLabel) != "" {
		c.Platform = strings.TrimSpace(platformLabel)
	}
	if strings.TrimSpace(sourceIP) != "" {
		c.IPAddress = strings.TrimSpace(sourceIP)
	}
	m.Connectors[foundID] = c

	// Update lastHeartbeat timestamp on any bound organization tunnels
	for tid, t := range m.Tunnels {
		if t.OrganizationID == c.OrganizationID && t.ConnectorID == c.ID {
			t.LastHeartbeat = nowISO
			m.Tunnels[tid] = t
		}
	}

	cp := m.hydrateConnectorLocked(c)
	return &cp, nil
}

func (m *MemoryStore) CreateConnectorEvent(_ context.Context, event models.ConnectorEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if event.CreatedAt == "" {
		event.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	m.ConnectorEvents = append([]models.ConnectorEvent{event}, m.ConnectorEvents...)
	return nil
}

func (m *MemoryStore) ListConnectorEvents(_ context.Context, orgID, connectorID string, page, pageSize int) ([]models.ConnectorEvent, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	filtered := make([]models.ConnectorEvent, 0)
	for _, ev := range m.ConnectorEvents {
		if ev.OrganizationID == orgID && ev.ConnectorID == connectorID {
			filtered = append(filtered, ev)
		}
	}
	total := len(filtered)
	start, end := sliceWindow(total, page, pageSize)
	return filtered[start:end], total, nil
}
