package repositories

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

// MemoryStore is an in-memory, thread-safe implementation of Store intended ONLY
// for automated Go unit, HTTP API, tenant-isolation, and WebSocket test suites.
// Production binaries always wire NewPostgresStore.
type MemoryStore struct {
	mu                   sync.RWMutex
	Users                map[string]models.UserRecord                 // userID -> record
	Orgs                 map[string]models.Organization
	Memberships          map[string]map[string]string                 // userID -> orgID -> role
	MemberJoinedAt       map[string]map[string]time.Time              // userID -> orgID -> joinedAt
	Invitations          map[string]models.InvitationRecord           // invitationID -> record
	RefreshSessions      map[string]models.RefreshSession             // tokenHash -> session
	EmailVerifyTokens    map[string]models.OneTimeToken               // tokenHash -> token
	ResetTokens          map[string]models.OneTimeToken               // tokenHash -> token
	Tunnels              map[string]models.Tunnel
	TunnelEvents         []models.TunnelEvent
	Connectors           map[string]models.Connector
	ConnectorEnrollments map[string]models.ConnectorEnrollmentRecord  // tokenHash -> enrollment
	ConnectorEvents      []models.ConnectorEvent
	Domains              map[string]models.Domain
	DomainChallenges     map[string]models.DomainVerificationChallenge // challengeID -> challenge
	DNSRecords           map[string]models.DNSRecord
	TunnelHostnames      map[string]models.TunnelHostname
	Certificates         map[string]models.CertificateMetadata
	DomainEvents         []models.DomainEvent
	Logs                 []models.LogEntry
	TrafficMeasurements  []models.TrafficMeasurementRecord
	ConnectorHeartbeats  []models.ConnectorHeartbeatRecord
	Audits               []models.AuditEvent
	APITokens            map[string]models.APITokenRecord             // sha256 hex -> record
	AccessPolicies       map[string]models.AccessPolicy
	AccessPolicyEvents   []models.AccessPolicyEvent
	IPRules              map[string]models.IPRule
	RateLimitRules       map[string]models.RateLimitRule
	SecurityEvents       []models.SecurityEvent
}

// NewMemoryStore initializes an empty test store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		Users:                make(map[string]models.UserRecord),
		Orgs:                 make(map[string]models.Organization),
		Memberships:          make(map[string]map[string]string),
		MemberJoinedAt:       make(map[string]map[string]time.Time),
		Invitations:          make(map[string]models.InvitationRecord),
		RefreshSessions:      make(map[string]models.RefreshSession),
		EmailVerifyTokens:    make(map[string]models.OneTimeToken),
		ResetTokens:          make(map[string]models.OneTimeToken),
		Tunnels:              make(map[string]models.Tunnel),
		TunnelEvents:         make([]models.TunnelEvent, 0),
		Connectors:           make(map[string]models.Connector),
		ConnectorEnrollments: make(map[string]models.ConnectorEnrollmentRecord),
		ConnectorEvents:      make([]models.ConnectorEvent, 0),
		Domains:              make(map[string]models.Domain),
		DomainChallenges:     make(map[string]models.DomainVerificationChallenge),
		DNSRecords:           make(map[string]models.DNSRecord),
		TunnelHostnames:      make(map[string]models.TunnelHostname),
		Certificates:         make(map[string]models.CertificateMetadata),
		DomainEvents:         make([]models.DomainEvent, 0),
		Logs:                 make([]models.LogEntry, 0),
		TrafficMeasurements:  make([]models.TrafficMeasurementRecord, 0),
		ConnectorHeartbeats:  make([]models.ConnectorHeartbeatRecord, 0),
		Audits:               make([]models.AuditEvent, 0),
		APITokens:            make(map[string]models.APITokenRecord),
		AccessPolicies:       make(map[string]models.AccessPolicy),
		AccessPolicyEvents:   make([]models.AccessPolicyEvent, 0),
		IPRules:              make(map[string]models.IPRule),
		RateLimitRules:       make(map[string]models.RateLimitRule),
		SecurityEvents:       make([]models.SecurityEvent, 0),
	}
}

// AddMembership seeds a user-organization membership for tests.
func (m *MemoryStore) AddMembership(userID, orgID, role string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Memberships[userID] == nil {
		m.Memberships[userID] = make(map[string]string)
	}
	m.Memberships[userID][orgID] = role
	if m.MemberJoinedAt == nil {
		m.MemberJoinedAt = make(map[string]map[string]time.Time)
	}
	if m.MemberJoinedAt[userID] == nil {
		m.MemberJoinedAt[userID] = make(map[string]time.Time)
	}
	if m.MemberJoinedAt[userID][orgID].IsZero() {
		m.MemberJoinedAt[userID][orgID] = time.Now().UTC()
	}
}

func (m *MemoryStore) Ping(_ context.Context) error {
	return nil
}

func (m *MemoryStore) FindAPITokenByHash(_ context.Context, tokenHash string) (*models.APITokenRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	rec, ok := m.APITokens[tokenHash]
	if !ok {
		return nil, ErrNotFound
	}
	cp := rec
	return &cp, nil
}

func (m *MemoryStore) UserBelongsToOrganization(_ context.Context, userID, orgID string) (bool, string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	orgs, ok := m.Memberships[userID]
	if !ok {
		return false, "", nil
	}
	role, ok := orgs[orgID]
	return ok, role, nil
}

func (m *MemoryStore) ListOrganizationsForUser(_ context.Context, userID string, page, pageSize int) ([]models.Organization, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	allowed := m.Memberships[userID]
	list := make([]models.Organization, 0)
	for orgID, role := range allowed {
		if org, ok := m.Orgs[orgID]; ok {
			org.CallerRole = role
			org.MemberCount = m.countMembersLocked(orgID)
			list = append(list, org)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].IsPersonal != list[j].IsPersonal {
			return list[i].IsPersonal
		}
		return list[i].ID < list[j].ID
	})
	total := len(list)
	start, end := sliceWindow(total, page, pageSize)
	return list[start:end], total, nil
}

func (m *MemoryStore) ListTunnels(_ context.Context, orgID string, filter models.TunnelListFilter) ([]models.Tunnel, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	q := strings.ToLower(strings.TrimSpace(filter.Search))
	filtered := make([]models.Tunnel, 0)
	for _, t := range m.Tunnels {
		if t.OrganizationID != orgID {
			continue
		}
		if filter.Status != "" && filter.Status != "All" && t.ObservedState != filter.Status && t.Status != filter.Status {
			continue
		}
		if filter.DesiredState != "" && filter.DesiredState != "All" && t.DesiredState != filter.DesiredState {
			continue
		}
		if filter.ObservedState != "" && filter.ObservedState != "All" && t.ObservedState != filter.ObservedState {
			continue
		}
		if q != "" &&
			!strings.Contains(strings.ToLower(t.Name), q) &&
			!strings.Contains(strings.ToLower(t.Hostname), q) &&
			!strings.Contains(strings.ToLower(t.ID), q) &&
			!strings.Contains(strings.ToLower(t.ServiceAddress), q) &&
			!strings.Contains(strings.ToLower(t.Description), q) {
			continue
		}
		filtered = append(filtered, t)
	}

	asc := strings.EqualFold(filter.SortDir, "asc")
	sort.Slice(filtered, func(i, j int) bool {
		var less bool
		switch filter.SortBy {
		case "name":
			less = strings.ToLower(filtered[i].Name) < strings.ToLower(filtered[j].Name)
		case "requests24h":
			less = filtered[i].Requests24h < filtered[j].Requests24h
		case "latencyMs":
			less = filtered[i].LatencyMs < filtered[j].LatencyMs
		case "status", "observedState":
			less = strings.ToLower(filtered[i].ObservedState) < strings.ToLower(filtered[j].ObservedState)
		default:
			less = filtered[i].CreatedAt < filtered[j].CreatedAt
		}
		if asc {
			return less
		}
		return !less
	})

	total := len(filtered)
	start, end := sliceWindow(total, filter.Page, filter.PageSize)
	return filtered[start:end], total, nil
}

func (m *MemoryStore) GetTunnel(_ context.Context, orgID, tunnelID string) (*models.Tunnel, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.Tunnels[tunnelID]
	if !ok || t.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	cp := t
	return &cp, nil
}

func (m *MemoryStore) CreateTunnel(_ context.Context, tunnel models.Tunnel) (*models.Tunnel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.Tunnels[tunnel.ID]; exists {
		return nil, ErrConflict
	}
	for _, existing := range m.Tunnels {
		if existing.OrganizationID == tunnel.OrganizationID && strings.EqualFold(existing.Hostname, tunnel.Hostname) {
			return nil, ErrConflict
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if tunnel.CreatedAt == "" {
		tunnel.CreatedAt = now
	}
	if tunnel.UpdatedAt == "" {
		tunnel.UpdatedAt = now
	}
	m.Tunnels[tunnel.ID] = tunnel
	cp := tunnel
	return &cp, nil
}

func (m *MemoryStore) UpdateTunnel(_ context.Context, orgID, tunnelID string, req models.UpdateTunnelRequest) (*models.Tunnel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.Tunnels[tunnelID]
	if !ok || t.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	if req.Hostname != nil && !strings.EqualFold(*req.Hostname, t.Hostname) {
		for _, other := range m.Tunnels {
			if other.ID != t.ID && other.OrganizationID == orgID && strings.EqualFold(other.Hostname, *req.Hostname) {
				return nil, ErrConflict
			}
		}
		t.Hostname = *req.Hostname
	}
	if req.Name != nil {
		t.Name = *req.Name
	}
	if req.Description != nil {
		t.Description = *req.Description
	}
	if req.ConnectorID != nil {
		t.ConnectorID = *req.ConnectorID
		if strings.TrimSpace(*req.ConnectorID) == "" {
			t.ConnectorName = "No connector assigned"
		} else if c, ok := m.Connectors[*req.ConnectorID]; ok && c.OrganizationID == orgID {
			t.ConnectorName = c.Name
		}
	}
	if req.DomainID != nil {
		t.DomainID = *req.DomainID
	}
	if req.Subdomain != nil {
		t.Subdomain = *req.Subdomain
	}
	if req.DNSReadinessStatus != nil {
		t.DNSReadinessStatus = *req.DNSReadinessStatus
	}
	if req.LocalOrigin != nil {
		t.LocalOrigin = *req.LocalOrigin
	}
	if req.ServiceAddress != nil {
		t.ServiceAddress = *req.ServiceAddress
	}
	if req.ServicePort != nil {
		t.ServicePort = *req.ServicePort
	}
	if req.ServicePath != nil {
		t.ServicePath = *req.ServicePath
	}
	if req.Protocol != nil {
		t.Protocol = *req.Protocol
	}
	if req.DesiredState != nil {
		t.DesiredState = *req.DesiredState
		t.Enabled = (*req.DesiredState == "running")
	}
	if req.Enabled != nil {
		t.Enabled = *req.Enabled
		if req.DesiredState == nil {
			if *req.Enabled {
				t.DesiredState = "running"
			} else {
				t.DesiredState = "stopped"
			}
		}
	}
	if req.ObservedState != nil {
		t.ObservedState = *req.ObservedState
	}
	if req.Status != nil {
		t.Status = *req.Status
	}
	t.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	m.Tunnels[tunnelID] = t
	cp := t
	return &cp, nil
}

func (m *MemoryStore) UpdateTunnelLifecycle(
	_ context.Context,
	orgID, tunnelID, desiredState, observedState, status string,
	enabled bool,
	action string,
	at time.Time,
) (*models.Tunnel, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.Tunnels[tunnelID]
	if !ok || t.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	iso := at.UTC().Format(time.RFC3339)
	t.DesiredState = desiredState
	t.ObservedState = observedState
	t.Status = status
	t.Enabled = enabled
	t.UpdatedAt = iso
	switch action {
	case "start":
		t.StartedAt = iso
	case "stop":
		t.StoppedAt = iso
	case "restart":
		t.RestartedAt = iso
		t.StartedAt = iso
	}
	m.Tunnels[tunnelID] = t
	cp := t
	return &cp, nil
}

func (m *MemoryStore) DeleteTunnel(_ context.Context, orgID, tunnelID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.Tunnels[tunnelID]
	if !ok || t.OrganizationID != orgID {
		return ErrNotFound
	}
	delete(m.Tunnels, tunnelID)
	kept := make([]models.TunnelEvent, 0, len(m.TunnelEvents))
	for _, ev := range m.TunnelEvents {
		if !(ev.OrganizationID == orgID && ev.TunnelID == tunnelID) {
			kept = append(kept, ev)
		}
	}
	m.TunnelEvents = kept
	return nil
}

func (m *MemoryStore) CreateTunnelEvent(_ context.Context, event models.TunnelEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if event.CreatedAt == "" {
		event.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	m.TunnelEvents = append([]models.TunnelEvent{event}, m.TunnelEvents...)
	return nil
}

func (m *MemoryStore) ListTunnelEvents(_ context.Context, orgID, tunnelID string, page, pageSize int) ([]models.TunnelEvent, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	filtered := make([]models.TunnelEvent, 0)
	for _, ev := range m.TunnelEvents {
		if ev.OrganizationID == orgID && ev.TunnelID == tunnelID {
			filtered = append(filtered, ev)
		}
	}
	total := len(filtered)
	start, end := sliceWindow(total, page, pageSize)
	return filtered[start:end], total, nil
}

func (m *MemoryStore) ListConnectors(_ context.Context, orgID string, filter models.ConnectorListFilter) ([]models.Connector, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	q := strings.ToLower(strings.TrimSpace(filter.Search))
	list := make([]models.Connector, 0)
	for _, c := range m.Connectors {
		if c.OrganizationID != orgID {
			continue
		}
		c = m.hydrateConnectorLocked(c)
		if filter.Status != "" && filter.Status != "All" && !strings.EqualFold(c.Status, filter.Status) {
			continue
		}
		if filter.OS != "" && filter.OS != "All" && !strings.EqualFold(c.OS, filter.OS) && !strings.HasPrefix(strings.ToLower(c.Platform), strings.ToLower(filter.OS)) {
			continue
		}
		if filter.Platform != "" && filter.Platform != "All" && !strings.EqualFold(c.Platform, filter.Platform) {
			continue
		}
		if q != "" &&
			!strings.Contains(strings.ToLower(c.Name), q) &&
			!strings.Contains(strings.ToLower(c.ID), q) &&
			!strings.Contains(strings.ToLower(c.Hostname), q) &&
			!strings.Contains(strings.ToLower(c.Platform), q) &&
			!strings.Contains(strings.ToLower(c.Description), q) {
			continue
		}
		list = append(list, c)
	}

	asc := strings.EqualFold(filter.SortDir, "asc")
	sort.Slice(list, func(i, j int) bool {
		var less bool
		switch filter.SortBy {
		case "name":
			less = strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name)
		case "status":
			less = strings.ToLower(list[i].Status) < strings.ToLower(list[j].Status)
		case "lastSeenAt", "lastSeen", "lastHeartbeatAt":
			less = list[i].LastHeartbeatAt < list[j].LastHeartbeatAt
		case "assignedTunnels":
			less = list[i].AssignedTunnels < list[j].AssignedTunnels
		default:
			if list[i].CreatedAt != list[j].CreatedAt {
				less = list[i].CreatedAt < list[j].CreatedAt
			} else {
				less = list[i].ID < list[j].ID
			}
		}
		if asc {
			return less
		}
		return !less
	})

	total := len(list)
	start, end := sliceWindow(total, filter.Page, filter.PageSize)
	return list[start:end], total, nil
}

func (m *MemoryStore) GetConnector(_ context.Context, orgID, connectorID string) (*models.Connector, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c, ok := m.Connectors[connectorID]
	if !ok || c.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	cp := m.hydrateConnectorLocked(c)
	return &cp, nil
}

// Domain, DNS, Hostname & TLS methods live in memory_store_domain.go.
// Analytics, Logs & Connector Heartbeat History methods live in memory_store_monitoring.go.


func (m *MemoryStore) CreateAuditEvent(_ context.Context, event models.AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Audits = append([]models.AuditEvent{event}, m.Audits...)
	return nil
}

func sliceWindow(total, page, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = 20
	}
	start := (page - 1) * pageSize
	if start >= total {
		return total, total
	}
	end := start + pageSize
	if end > total {
		end = total
	}
	return start, end
}

// ============================================================================
// Phase 2 Customer Auth, Sessions & Token Implementations (MemoryStore)
// ============================================================================

func (m *MemoryStore) RegisterUserWithWorkspace(_ context.Context, user models.UserRecord, org models.Organization, role string, verifyToken *models.OneTimeToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	normEmail := models.NormalizeEmail(user.Email)
	for _, existing := range m.Users {
		if models.NormalizeEmail(existing.Email) == normEmail {
			return ErrConflict
		}
	}
	for _, existingOrg := range m.Orgs {
		if existingOrg.Slug == org.Slug {
			return ErrConflict
		}
	}

	user.Email = normEmail
	m.Users[user.ID] = user
	m.Orgs[org.ID] = org
	if m.Memberships[user.ID] == nil {
		m.Memberships[user.ID] = make(map[string]string)
	}
	m.Memberships[user.ID][org.ID] = role
	if m.MemberJoinedAt[user.ID] == nil {
		m.MemberJoinedAt[user.ID] = make(map[string]time.Time)
	}
	joinedAt := user.CreatedAt.UTC()
	if user.CreatedAt.IsZero() {
		joinedAt = time.Now().UTC()
	}
	m.MemberJoinedAt[user.ID][org.ID] = joinedAt
	if verifyToken != nil {
		m.EmailVerifyTokens[verifyToken.TokenHash] = *verifyToken
	}
	return nil
}

func (m *MemoryStore) FindUserByEmail(_ context.Context, normalizedEmail string) (*models.UserRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	target := models.NormalizeEmail(normalizedEmail)
	for _, u := range m.Users {
		if models.NormalizeEmail(u.Email) == target {
			cp := u
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) FindUserByID(_ context.Context, userID string) (*models.UserRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	u, ok := m.Users[userID]
	if !ok {
		return nil, ErrNotFound
	}
	cp := u
	return &cp, nil
}

func (m *MemoryStore) MarkUserEmailVerified(_ context.Context, userID string, verifiedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.Users[userID]
	if !ok {
		return ErrNotFound
	}
	ts := verifiedAt.UTC()
	u.EmailVerifiedAt = &ts
	m.Users[userID] = u
	return nil
}

func (m *MemoryStore) UpdateUserPasswordHash(_ context.Context, userID, passwordHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.Users[userID]
	if !ok {
		return ErrNotFound
	}
	u.PasswordHash = passwordHash
	m.Users[userID] = u
	return nil
}

func (m *MemoryStore) UpdateUserLastActive(_ context.Context, userID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.Users[userID]
	if !ok {
		return ErrNotFound
	}
	ts := at.UTC()
	u.LastActiveAt = &ts
	m.Users[userID] = u
	return nil
}

func (m *MemoryStore) ListMembershipsForUser(_ context.Context, userID string) ([]models.MembershipSummary, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]models.MembershipSummary, 0)
	for orgID, role := range m.Memberships[userID] {
		if org, ok := m.Orgs[orgID]; ok {
			out = append(out, models.MembershipSummary{
				OrganizationID:   org.ID,
				OrganizationName: org.Name,
				Slug:             org.Slug,
				Role:             role,
				Plan:             org.Plan,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OrganizationID < out[j].OrganizationID })
	return out, nil
}

func (m *MemoryStore) CreateRefreshSession(_ context.Context, session models.RefreshSession) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.RefreshSessions[session.TokenHash]; exists {
		return ErrConflict
	}
	m.RefreshSessions[session.TokenHash] = session
	return nil
}

func (m *MemoryStore) FindRefreshSessionByHash(_ context.Context, tokenHash string) (*models.RefreshSession, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.RefreshSessions[tokenHash]
	if !ok {
		return nil, ErrNotFound
	}
	cp := s
	return &cp, nil
}

func (m *MemoryStore) RotateRefreshSession(_ context.Context, oldSessionID string, newSession models.RefreshSession, rotatedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ts := rotatedAt.UTC()
	found := false
	for hash, s := range m.RefreshSessions {
		if s.ID == oldSessionID {
			s.RotatedAt = &ts
			m.RefreshSessions[hash] = s
			found = true
			break
		}
	}
	if !found {
		return ErrNotFound
	}
	m.RefreshSessions[newSession.TokenHash] = newSession
	return nil
}

func (m *MemoryStore) RevokeRefreshSessionByHash(_ context.Context, tokenHash string, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.RefreshSessions[tokenHash]
	if !ok {
		return nil
	}
	ts := revokedAt.UTC()
	s.RevokedAt = &ts
	m.RefreshSessions[tokenHash] = s
	return nil
}

func (m *MemoryStore) RevokeRefreshFamily(_ context.Context, familyID string, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ts := revokedAt.UTC()
	for hash, s := range m.RefreshSessions {
		if s.FamilyID == familyID && s.RevokedAt == nil {
			s.RevokedAt = &ts
			m.RefreshSessions[hash] = s
		}
	}
	return nil
}

func (m *MemoryStore) RevokeAllUserRefreshSessions(_ context.Context, userID string, revokedAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ts := revokedAt.UTC()
	for hash, s := range m.RefreshSessions {
		if s.UserID == userID && s.RevokedAt == nil {
			s.RevokedAt = &ts
			m.RefreshSessions[hash] = s
		}
	}
	return nil
}

func (m *MemoryStore) CreateEmailVerificationToken(_ context.Context, token models.OneTimeToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.EmailVerifyTokens[token.TokenHash] = token
	return nil
}

func (m *MemoryStore) ConsumeEmailVerificationToken(_ context.Context, tokenHash string, now time.Time) (*models.OneTimeToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.EmailVerifyTokens[tokenHash]
	if !ok {
		return nil, ErrNotFound
	}
	if tok.UsedAt != nil {
		return nil, ErrTokenUsed
	}
	if now.UTC().After(tok.ExpiresAt) {
		return nil, ErrTokenExpired
	}
	ts := now.UTC()
	tok.UsedAt = &ts
	m.EmailVerifyTokens[tokenHash] = tok
	cp := tok
	return &cp, nil
}

func (m *MemoryStore) CreatePasswordResetToken(_ context.Context, token models.OneTimeToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now().UTC()
	// Invalidate previous unused reset tokens for the same user.
	for hash, existing := range m.ResetTokens {
		if existing.UserID == token.UserID && existing.UsedAt == nil {
			existing.UsedAt = &now
			m.ResetTokens[hash] = existing
		}
	}
	m.ResetTokens[token.TokenHash] = token
	return nil
}

func (m *MemoryStore) ConsumePasswordResetToken(_ context.Context, tokenHash string, now time.Time) (*models.OneTimeToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	tok, ok := m.ResetTokens[tokenHash]
	if !ok {
		return nil, ErrNotFound
	}
	if tok.UsedAt != nil {
		return nil, ErrTokenUsed
	}
	if now.UTC().After(tok.ExpiresAt) {
		return nil, ErrTokenExpired
	}
	ts := now.UTC()
	tok.UsedAt = &ts
	m.ResetTokens[tokenHash] = tok
	cp := tok
	return &cp, nil
}
