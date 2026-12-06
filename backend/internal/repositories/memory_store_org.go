package repositories

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

func (m *MemoryStore) countMembersLocked(orgID string) int {
	count := 0
	for _, orgs := range m.Memberships {
		if _, ok := orgs[orgID]; ok {
			count++
		}
	}
	return count
}

func (m *MemoryStore) GetOrganization(_ context.Context, orgID string) (*models.Organization, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	org, ok := m.Orgs[orgID]
	if !ok {
		return nil, ErrNotFound
	}
	org.MemberCount = m.countMembersLocked(orgID)
	cp := org
	return &cp, nil
}

func (m *MemoryStore) CreateOrganization(_ context.Context, org models.Organization, creatorUserID, role string) (*models.Organization, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.Orgs[org.ID]; exists {
		return nil, ErrConflict
	}
	for _, existing := range m.Orgs {
		if strings.EqualFold(existing.Slug, org.Slug) {
			return nil, ErrConflict
		}
	}
	if org.OwnerUserID == "" {
		org.OwnerUserID = creatorUserID
	}
	if org.CreatedAt == "" {
		org.CreatedAt = time.Now().UTC().Format("2006-01-02")
	}
	org.MemberCount = 1
	org.CallerRole = role
	m.Orgs[org.ID] = org

	if m.Memberships[creatorUserID] == nil {
		m.Memberships[creatorUserID] = make(map[string]string)
	}
	m.Memberships[creatorUserID][org.ID] = role

	if m.MemberJoinedAt == nil {
		m.MemberJoinedAt = make(map[string]map[string]time.Time)
	}
	if m.MemberJoinedAt[creatorUserID] == nil {
		m.MemberJoinedAt[creatorUserID] = make(map[string]time.Time)
	}
	m.MemberJoinedAt[creatorUserID][org.ID] = time.Now().UTC()

	cp := org
	return &cp, nil
}

func (m *MemoryStore) UpdateOrganization(_ context.Context, orgID string, req models.UpdateOrganizationRequest) (*models.Organization, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	org, ok := m.Orgs[orgID]
	if !ok {
		return nil, ErrNotFound
	}
	if req.Name != nil {
		org.Name = *req.Name
	}
	if req.Description != nil {
		org.Description = *req.Description
	}
	if req.AvatarURL != nil {
		org.AvatarURL = *req.AvatarURL
	}
	if req.Region != nil {
		org.Region = *req.Region
	}
	org.MemberCount = m.countMembersLocked(orgID)
	m.Orgs[orgID] = org
	cp := org
	return &cp, nil
}

func (m *MemoryStore) DeleteOrganization(_ context.Context, orgID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.Orgs[orgID]; !ok {
		return ErrNotFound
	}
	delete(m.Orgs, orgID)
	for uid, orgMap := range m.Memberships {
		delete(orgMap, orgID)
		m.Memberships[uid] = orgMap
	}
	for id, inv := range m.Invitations {
		if inv.OrganizationID == orgID {
			delete(m.Invitations, id)
		}
	}
	for id, t := range m.Tunnels {
		if t.OrganizationID == orgID {
			delete(m.Tunnels, id)
		}
	}
	for id, c := range m.Connectors {
		if c.OrganizationID == orgID {
			delete(m.Connectors, id)
		}
	}
	for id, d := range m.Domains {
		if d.OrganizationID == orgID {
			delete(m.Domains, id)
		}
	}
	for id, p := range m.AccessPolicies {
		if p.OrganizationID == orgID {
			delete(m.AccessPolicies, id)
		}
	}
	filteredPolicyEvents := m.AccessPolicyEvents[:0]
	for _, ev := range m.AccessPolicyEvents {
		if ev.OrganizationID != orgID {
			filteredPolicyEvents = append(filteredPolicyEvents, ev)
		}
	}
	m.AccessPolicyEvents = filteredPolicyEvents
	for id, r := range m.IPRules {
		if r.OrganizationID == orgID {
			delete(m.IPRules, id)
		}
	}
	for id, rl := range m.RateLimitRules {
		if rl.OrganizationID == orgID {
			delete(m.RateLimitRules, id)
		}
	}
	filteredSecEvents := m.SecurityEvents[:0]
	for _, ev := range m.SecurityEvents {
		if ev.OrganizationID != orgID {
			filteredSecEvents = append(filteredSecEvents, ev)
		}
	}
	m.SecurityEvents = filteredSecEvents
	for hash, tok := range m.APITokens {
		if tok.OrganizationID == orgID {
			delete(m.APITokens, hash)
		}
	}
	return nil
}

func (m *MemoryStore) TransferOrganizationOwnership(_ context.Context, orgID, targetUserID string) (*models.Organization, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	org, ok := m.Orgs[orgID]
	if !ok {
		return nil, ErrNotFound
	}
	userOrgs, ok := m.Memberships[targetUserID]
	if !ok {
		return nil, ErrNotFound
	}
	if _, isMember := userOrgs[orgID]; !isMember {
		return nil, ErrNotFound
	}
	org.OwnerUserID = targetUserID
	// Guarantee the new owner has Organization Admin role (unless already Super Admin).
	if userOrgs[orgID] != "Super Admin" {
		userOrgs[orgID] = "Organization Admin"
	}
	org.MemberCount = m.countMembersLocked(orgID)
	m.Orgs[orgID] = org
	cp := org
	return &cp, nil
}

func (m *MemoryStore) GetOrganizationDetailCounts(_ context.Context, orgID string) (int, int, int, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	tunnels, connectors, domains, pendingInvites := 0, 0, 0, 0
	for _, t := range m.Tunnels {
		if t.OrganizationID == orgID {
			tunnels++
		}
	}
	for _, c := range m.Connectors {
		if c.OrganizationID == orgID {
			connectors++
		}
	}
	for _, d := range m.Domains {
		if d.OrganizationID == orgID {
			domains++
		}
	}
	now := time.Now().UTC()
	for _, inv := range m.Invitations {
		if inv.OrganizationID == orgID && inv.Status == "Pending" && now.Before(inv.ExpiresAt) {
			pendingInvites++
		}
	}
	return tunnels, connectors, domains, pendingInvites, nil
}

func (m *MemoryStore) ListOrganizationMembers(_ context.Context, orgID string) ([]models.OrganizationMember, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	org, ok := m.Orgs[orgID]
	if !ok {
		return nil, ErrNotFound
	}
	members := make([]models.OrganizationMember, 0)
	for userID, orgMap := range m.Memberships {
		role, belongs := orgMap[orgID]
		if !belongs {
			continue
		}
		members = append(members, m.buildMemberLocked(org, userID, role))
	}
	sort.Slice(members, func(i, j int) bool {
		if members[i].IsOwner != members[j].IsOwner {
			return members[i].IsOwner
		}
		return strings.ToLower(members[i].Name) < strings.ToLower(members[j].Name)
	})
	return members, nil
}

func (m *MemoryStore) GetOrganizationMember(_ context.Context, orgID, userID string) (*models.OrganizationMember, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	org, ok := m.Orgs[orgID]
	if !ok {
		return nil, ErrNotFound
	}
	orgMap, ok := m.Memberships[userID]
	if !ok {
		return nil, ErrNotFound
	}
	role, belongs := orgMap[orgID]
	if !belongs {
		return nil, ErrNotFound
	}
	mem := m.buildMemberLocked(org, userID, role)
	return &mem, nil
}

func (m *MemoryStore) buildMemberLocked(org models.Organization, userID, role string) models.OrganizationMember {
	user, exists := m.Users[userID]
	name := userID
	email := ""
	status := "Active"
	mfa := false
	lastActive := "Never"
	if exists {
		name = user.Name
		email = user.Email
		status = user.Status
		mfa = user.MFAEnabled
		if user.LastActiveAt != nil {
			lastActive = user.LastActiveAt.UTC().Format(time.RFC3339)
		}
	}
	joined := time.Now().UTC().Format("2006-01-02")
	if m.MemberJoinedAt != nil && m.MemberJoinedAt[userID] != nil && !m.MemberJoinedAt[userID][org.ID].IsZero() {
		joined = m.MemberJoinedAt[userID][org.ID].UTC().Format("2006-01-02")
	} else if exists && !user.CreatedAt.IsZero() {
		joined = user.CreatedAt.UTC().Format("2006-01-02")
	}

	return models.OrganizationMember{
		ID:             "mem_" + userID + "_" + org.ID,
		UserID:         userID,
		OrganizationID: org.ID,
		Name:           name,
		Email:          email,
		Role:           role,
		Status:         status,
		IsOwner:        org.OwnerUserID != "" && org.OwnerUserID == userID,
		MFAEnabled:     mfa,
		JoinedAt:       joined,
		LastActive:     lastActive,
	}
}

func (m *MemoryStore) CountOrganizationAdmins(_ context.Context, orgID string) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	count := 0
	for _, orgMap := range m.Memberships {
		if role, ok := orgMap[orgID]; ok && (role == "Organization Admin" || role == "Super Admin") {
			count++
		}
	}
	return count, nil
}

func (m *MemoryStore) UpdateOrganizationMemberRole(_ context.Context, orgID, userID, role string) (*models.OrganizationMember, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	org, ok := m.Orgs[orgID]
	if !ok {
		return nil, ErrNotFound
	}
	orgMap, ok := m.Memberships[userID]
	if !ok {
		return nil, ErrNotFound
	}
	if _, belongs := orgMap[orgID]; !belongs {
		return nil, ErrNotFound
	}
	orgMap[orgID] = role
	mem := m.buildMemberLocked(org, userID, role)
	return &mem, nil
}

func (m *MemoryStore) RemoveOrganizationMember(_ context.Context, orgID, userID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	orgMap, ok := m.Memberships[userID]
	if !ok {
		return ErrNotFound
	}
	if _, belongs := orgMap[orgID]; !belongs {
		return ErrNotFound
	}
	delete(orgMap, orgID)
	return nil
}

func (m *MemoryStore) ListOrganizationInvitations(_ context.Context, orgID string) ([]models.InvitationRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	org := m.Orgs[orgID]
	now := time.Now().UTC()
	out := make([]models.InvitationRecord, 0)
	for _, inv := range m.Invitations {
		if inv.OrganizationID != orgID {
			continue
		}
		if inv.Status == "Pending" && now.After(inv.ExpiresAt) {
			inv.Status = "Expired"
		}
		inv.OrganizationName = org.Name
		out = append(out, inv)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) ListPendingInvitationsForEmail(_ context.Context, normalizedEmail string) ([]models.InvitationRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	target := models.NormalizeEmail(normalizedEmail)
	now := time.Now().UTC()
	out := make([]models.InvitationRecord, 0)
	for _, inv := range m.Invitations {
		if models.NormalizeEmail(inv.Email) != target {
			continue
		}
		if inv.Status != "Pending" || now.After(inv.ExpiresAt) {
			continue
		}
		if org, ok := m.Orgs[inv.OrganizationID]; ok {
			inv.OrganizationName = org.Name
		}
		out = append(out, inv)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (m *MemoryStore) GetOrganizationInvitation(_ context.Context, orgID, invitationID string) (*models.InvitationRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	inv, ok := m.Invitations[invitationID]
	if !ok || inv.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	cp := inv
	return &cp, nil
}

func (m *MemoryStore) CreateOrganizationInvitation(_ context.Context, inv models.InvitationRecord) (*models.InvitationRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Invitations == nil {
		m.Invitations = make(map[string]models.InvitationRecord)
	}
	normEmail := models.NormalizeEmail(inv.Email)
	now := time.Now().UTC()
	for _, existing := range m.Invitations {
		if existing.OrganizationID == inv.OrganizationID &&
			models.NormalizeEmail(existing.Email) == normEmail &&
			existing.Status == "Pending" &&
			now.Before(existing.ExpiresAt) {
			return nil, ErrConflict
		}
	}
	inv.Email = normEmail
	if org, ok := m.Orgs[inv.OrganizationID]; ok {
		inv.OrganizationName = org.Name
	}
	m.Invitations[inv.ID] = inv
	cp := inv
	return &cp, nil
}

func (m *MemoryStore) ResendOrganizationInvitation(_ context.Context, orgID, invitationID, newTokenHash string, newExpiresAt, now time.Time) (*models.InvitationRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inv, ok := m.Invitations[invitationID]
	if !ok || inv.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	if inv.Status != "Pending" && inv.Status != "Expired" {
		return nil, ErrInvitationNotPending
	}
	inv.TokenHash = newTokenHash
	inv.Status = "Pending"
	inv.ExpiresAt = newExpiresAt.UTC()
	inv.UpdatedAt = now.UTC()
	m.Invitations[invitationID] = inv
	if org, ok := m.Orgs[orgID]; ok {
		inv.OrganizationName = org.Name
	}
	cp := inv
	return &cp, nil
}

func (m *MemoryStore) RevokeOrganizationInvitation(_ context.Context, orgID, invitationID string, now time.Time) (*models.InvitationRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	inv, ok := m.Invitations[invitationID]
	if !ok || inv.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	if inv.Status != "Pending" {
		return nil, ErrInvitationNotPending
	}
	ts := now.UTC()
	inv.Status = "Revoked"
	inv.RevokedAt = &ts
	inv.UpdatedAt = ts
	m.Invitations[invitationID] = inv
	cp := inv
	return &cp, nil
}

func (m *MemoryStore) ConsumeInvitationForAccept(_ context.Context, tokenHash, userID, normalizedEmail string, now time.Time) (*models.InvitationRecord, *models.Organization, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var foundID string
	var inv models.InvitationRecord
	for id, rec := range m.Invitations {
		if rec.TokenHash == tokenHash {
			foundID = id
			inv = rec
			break
		}
	}
	if foundID == "" {
		return nil, nil, ErrNotFound
	}
	if inv.Status != "Pending" {
		return nil, nil, ErrInvitationNotPending
	}
	if now.UTC().After(inv.ExpiresAt) {
		inv.Status = "Expired"
		inv.UpdatedAt = now.UTC()
		m.Invitations[foundID] = inv
		return nil, nil, ErrTokenExpired
	}
	if models.NormalizeEmail(inv.Email) != models.NormalizeEmail(normalizedEmail) {
		return nil, nil, ErrInvitationEmailMismatch
	}
	org, ok := m.Orgs[inv.OrganizationID]
	if !ok {
		return nil, nil, ErrNotFound
	}

	ts := now.UTC()
	inv.Status = "Accepted"
	inv.AcceptedByUserID = userID
	inv.RespondedAt = &ts
	inv.UpdatedAt = ts
	inv.OrganizationName = org.Name
	m.Invitations[foundID] = inv

	if m.Memberships[userID] == nil {
		m.Memberships[userID] = make(map[string]string)
	}
	if _, already := m.Memberships[userID][org.ID]; !already {
		m.Memberships[userID][org.ID] = inv.Role
	}
	if m.MemberJoinedAt == nil {
		m.MemberJoinedAt = make(map[string]map[string]time.Time)
	}
	if m.MemberJoinedAt[userID] == nil {
		m.MemberJoinedAt[userID] = make(map[string]time.Time)
	}
	m.MemberJoinedAt[userID][org.ID] = ts

	org.MemberCount = m.countMembersLocked(org.ID)
	org.CallerRole = m.Memberships[userID][org.ID]
	invCopy := inv
	orgCopy := org
	return &invCopy, &orgCopy, nil
}

func (m *MemoryStore) ConsumeInvitationForReject(_ context.Context, tokenHash, normalizedEmail string, now time.Time) (*models.InvitationRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var foundID string
	var inv models.InvitationRecord
	for id, rec := range m.Invitations {
		if rec.TokenHash == tokenHash {
			foundID = id
			inv = rec
			break
		}
	}
	if foundID == "" {
		return nil, ErrNotFound
	}
	if inv.Status != "Pending" {
		return nil, ErrInvitationNotPending
	}
	if now.UTC().After(inv.ExpiresAt) {
		inv.Status = "Expired"
		inv.UpdatedAt = now.UTC()
		m.Invitations[foundID] = inv
		return nil, ErrTokenExpired
	}
	if models.NormalizeEmail(inv.Email) != models.NormalizeEmail(normalizedEmail) {
		return nil, ErrInvitationEmailMismatch
	}
	ts := now.UTC()
	inv.Status = "Rejected"
	inv.RespondedAt = &ts
	inv.UpdatedAt = ts
	if org, ok := m.Orgs[inv.OrganizationID]; ok {
		inv.OrganizationName = org.Name
	}
	m.Invitations[foundID] = inv
	invCopy := inv
	return &invCopy, nil
}

func (m *MemoryStore) ListRecentAuditEvents(_ context.Context, orgID string, limit int) ([]models.AuditEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 20
	}
	out := make([]models.AuditEvent, 0)
	for i := len(m.Audits) - 1; i >= 0 && len(out) < limit; i-- {
		if m.Audits[i].OrganizationID == orgID {
			out = append(out, m.Audits[i])
		}
	}
	return out, nil
}
