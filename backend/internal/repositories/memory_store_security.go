package repositories

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

func (m *MemoryStore) TouchAPITokenLastUsed(_ context.Context, tokenID string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ts := at.UTC()
	for hash, rec := range m.APITokens {
		if rec.ID == tokenID {
			rec.LastUsedAt = &ts
			m.APITokens[hash] = rec
			return nil
		}
	}
	return nil
}

func (m *MemoryStore) ListAPITokens(_ context.Context, orgID string, now time.Time) ([]models.APITokenSummary, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]models.APITokenSummary, 0)
	for _, rec := range m.APITokens {
		if rec.OrganizationID != orgID {
			continue
		}
		out = append(out, buildAPITokenSummary(rec, now))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out, nil
}

func (m *MemoryStore) CreateAPIToken(_ context.Context, rec models.APITokenRecord) (*models.APITokenSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.APITokens == nil {
		m.APITokens = make(map[string]models.APITokenRecord)
	}
	if _, exists := m.APITokens[rec.TokenHash]; exists {
		return nil, ErrConflict
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	m.APITokens[rec.TokenHash] = rec
	summary := buildAPITokenSummary(rec, time.Now().UTC())
	return &summary, nil
}

func (m *MemoryStore) RevokeAPIToken(_ context.Context, orgID, tokenID string, revokedAt time.Time) (*models.APITokenSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ts := revokedAt.UTC()
	for hash, rec := range m.APITokens {
		if rec.OrganizationID == orgID && rec.ID == tokenID {
			if rec.RevokedAt == nil {
				rec.RevokedAt = &ts
				m.APITokens[hash] = rec
			}
			summary := buildAPITokenSummary(rec, ts)
			return &summary, nil
		}
	}
	return nil, ErrNotFound
}

func buildAPITokenSummary(rec models.APITokenRecord, now time.Time) models.APITokenSummary {
	status := "Active"
	if rec.RevokedAt != nil {
		status = "Revoked"
	} else if !rec.ExpiresAt.IsZero() && now.UTC().After(rec.ExpiresAt.UTC()) {
		status = "Expired"
	}
	created := rec.CreatedAt
	if created.IsZero() {
		created = now.UTC()
	}
	email := rec.CreatedByEmail
	if email == "" {
		email = rec.UserEmail
	}
	return models.APITokenSummary{
		ID:             rec.ID,
		OrganizationID: rec.OrganizationID,
		UserID:         rec.UserID,
		Name:           rec.Name,
		TokenPrefix:    rec.TokenPrefix,
		Scopes:         append([]string(nil), rec.Scopes...),
		CreatedByEmail: email,
		ExpiresAt:      rec.ExpiresAt.UTC().Format(time.RFC3339),
		LastUsedAt:     formatOptionalISO(rec.LastUsedAt),
		RevokedAt:      formatOptionalISO(rec.RevokedAt),
		Status:         status,
		CreatedAt:      created.UTC().Format(time.RFC3339),
	}
}

func (m *MemoryStore) IsRefreshSessionActive(_ context.Context, sessionID, familyID string, now time.Time) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ts := now.UTC()
	hasMatch := false
	for _, s := range m.RefreshSessions {
		if familyID != "" && s.FamilyID == familyID {
			hasMatch = true
			if s.RevokedAt == nil && s.RotatedAt == nil && ts.Before(s.ExpiresAt) {
				return true, nil
			}
		} else if familyID == "" && sessionID != "" && s.ID == sessionID {
			hasMatch = true
			if s.RevokedAt == nil && s.RotatedAt == nil && ts.Before(s.ExpiresAt) {
				return true, nil
			}
		}
	}
	if !hasMatch {
		return false, nil
	}
	return false, nil
}

func (m *MemoryStore) ListActiveRefreshSessions(_ context.Context, userID, currentSessionID, currentFamilyID string, now time.Time) ([]models.ActiveSessionInfo, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ts := now.UTC()
	out := make([]models.ActiveSessionInfo, 0)
	for _, s := range m.RefreshSessions {
		if s.UserID != userID || s.RevokedAt != nil || s.RotatedAt != nil || !ts.Before(s.ExpiresAt) {
			continue
		}
		isCurrent := (currentSessionID != "" && s.ID == currentSessionID) || (currentFamilyID != "" && s.FamilyID == currentFamilyID)
		lastUsed := formatOptionalISO(s.LastUsedAt)
		if lastUsed == "" {
			lastUsed = s.CreatedAt.UTC().Format(time.RFC3339)
		}
		out = append(out, models.ActiveSessionInfo{
			ID:         s.ID,
			FamilyID:   s.FamilyID,
			IPAddress:  s.IPAddress,
			UserAgent:  s.UserAgent,
			IsCurrent:  isCurrent,
			Status:     "Active",
			CreatedAt:  s.CreatedAt.UTC().Format(time.RFC3339),
			LastUsedAt: lastUsed,
			ExpiresAt:  s.ExpiresAt.UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsCurrent != out[j].IsCurrent {
			return out[i].IsCurrent
		}
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out, nil
}

func (m *MemoryStore) RevokeRefreshSessionByID(_ context.Context, userID, sessionID string, revokedAt time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ts := revokedAt.UTC()
	var targetFamily string
	for _, s := range m.RefreshSessions {
		if s.UserID == userID && s.ID == sessionID {
			targetFamily = s.FamilyID
			break
		}
	}
	if targetFamily == "" {
		return "", ErrNotFound
	}
	for hash, s := range m.RefreshSessions {
		if s.UserID == userID && (s.ID == sessionID || s.FamilyID == targetFamily) && s.RevokedAt == nil {
			s.RevokedAt = &ts
			m.RefreshSessions[hash] = s
		}
	}
	return targetFamily, nil
}

func (m *MemoryStore) RevokeOtherRefreshSessions(_ context.Context, userID, currentSessionID, currentFamilyID string, revokedAt time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ts := revokedAt.UTC()
	count := 0
	for hash, s := range m.RefreshSessions {
		if s.UserID != userID || s.RevokedAt != nil {
			continue
		}
		if (currentFamilyID != "" && s.FamilyID == currentFamilyID) || (currentFamilyID == "" && currentSessionID != "" && s.ID == currentSessionID) {
			continue
		}
		s.RevokedAt = &ts
		m.RefreshSessions[hash] = s
		if s.RotatedAt == nil {
			count++
		}
	}
	return count, nil
}

func (m *MemoryStore) ListAccessPolicies(_ context.Context, orgID string) ([]models.AccessPolicy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]models.AccessPolicy, 0)
	for _, p := range m.AccessPolicies {
		if p.OrganizationID == orgID {
			if p.TunnelID != "" {
				if t, ok := m.Tunnels[p.TunnelID]; ok && t.OrganizationID == orgID {
					p.TunnelName = t.Name
				}
			}
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Priority != out[j].Priority {
			return out[i].Priority < out[j].Priority
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (m *MemoryStore) GetAccessPolicy(_ context.Context, orgID, policyID string) (*models.AccessPolicy, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.AccessPolicies[policyID]
	if !ok || p.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	if p.TunnelID != "" {
		if t, ok := m.Tunnels[p.TunnelID]; ok && t.OrganizationID == orgID {
			p.TunnelName = t.Name
		}
	}
	cp := p
	return &cp, nil
}

func (m *MemoryStore) CreateAccessPolicy(_ context.Context, policy models.AccessPolicy) (*models.AccessPolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.AccessPolicies == nil {
		m.AccessPolicies = make(map[string]models.AccessPolicy)
	}
	for _, existing := range m.AccessPolicies {
		if existing.OrganizationID == policy.OrganizationID && strings.EqualFold(existing.Name, policy.Name) {
			return nil, ErrConflict
		}
	}
	m.AccessPolicies[policy.ID] = policy
	cp := policy
	return &cp, nil
}

func (m *MemoryStore) UpdateAccessPolicy(_ context.Context, orgID, policyID string, req models.UpdateAccessPolicyRequest, tunnelName string) (*models.AccessPolicy, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.AccessPolicies[policyID]
	if !ok || p.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	if req.Name != nil {
		for id, existing := range m.AccessPolicies {
			if id != policyID && existing.OrganizationID == orgID && strings.EqualFold(existing.Name, *req.Name) {
				return nil, ErrConflict
			}
		}
		p.Name = *req.Name
	}
	if req.Description != nil {
		p.Description = *req.Description
	}
	if req.TunnelID != nil {
		p.TunnelID = *req.TunnelID
		p.TunnelName = tunnelName
	}
	if req.TargetHostname != nil {
		p.TargetHostname = *req.TargetHostname
	}
	if req.AuthMode != nil {
		p.AuthMode = *req.AuthMode
		if p.AuthMode == "idp_unavailable" {
			p.EnforcementStatus = "Unavailable"
		} else {
			p.EnforcementStatus = "Configured"
		}
	}
	if req.Action != nil {
		p.Action = *req.Action
	}
	if req.AllowedIdentities != nil {
		p.AllowedIdentities = append([]string(nil), (*req.AllowedIdentities)...)
	}
	if req.RequireOrgMembership != nil {
		p.RequireOrgMembership = *req.RequireOrgMembership
	}
	if req.IPAllowCIDRs != nil {
		p.IPAllowCIDRs = append([]string(nil), (*req.IPAllowCIDRs)...)
	}
	if req.IPDenyCIDRs != nil {
		p.IPDenyCIDRs = append([]string(nil), (*req.IPDenyCIDRs)...)
	}
	if req.Priority != nil {
		p.Priority = *req.Priority
	}
	if req.Enabled != nil {
		p.Enabled = *req.Enabled
	}
	p.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	m.AccessPolicies[policyID] = p
	cp := p
	return &cp, nil
}

func (m *MemoryStore) DeleteAccessPolicy(_ context.Context, orgID, policyID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.AccessPolicies[policyID]
	if !ok || p.OrganizationID != orgID {
		return ErrNotFound
	}
	delete(m.AccessPolicies, policyID)
	return nil
}

func (m *MemoryStore) CreateAccessPolicyEvent(_ context.Context, event models.AccessPolicyEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.AccessPolicyEvents = append([]models.AccessPolicyEvent{event}, m.AccessPolicyEvents...)
	return nil
}

func (m *MemoryStore) ListAccessPolicyEvents(_ context.Context, orgID, policyID string, limit int) ([]models.AccessPolicyEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 {
		limit = 30
	}
	out := make([]models.AccessPolicyEvent, 0)
	for _, ev := range m.AccessPolicyEvents {
		if ev.OrganizationID == orgID && ev.PolicyID == policyID {
			out = append(out, ev)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (m *MemoryStore) ListIPRules(_ context.Context, orgID string) ([]models.IPRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]models.IPRule, 0)
	for _, r := range m.IPRules {
		if r.OrganizationID == orgID {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].SortOrder != out[j].SortOrder {
			return out[i].SortOrder < out[j].SortOrder
		}
		return out[i].CIDR < out[j].CIDR
	})
	return out, nil
}

func (m *MemoryStore) GetIPRule(_ context.Context, orgID, ruleID string) (*models.IPRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.IPRules[ruleID]
	if !ok || r.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	cp := r
	return &cp, nil
}

func (m *MemoryStore) CreateIPRule(_ context.Context, rule models.IPRule) (*models.IPRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.IPRules == nil {
		m.IPRules = make(map[string]models.IPRule)
	}
	for _, existing := range m.IPRules {
		if existing.OrganizationID == rule.OrganizationID && existing.CIDR == rule.CIDR && existing.Mode == rule.Mode {
			return nil, ErrConflict
		}
	}
	m.IPRules[rule.ID] = rule
	cp := rule
	return &cp, nil
}

func (m *MemoryStore) UpdateIPRule(_ context.Context, orgID, ruleID string, req models.UpdateIPRuleRequest, normCIDR *string, ipVersion *int) (*models.IPRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.IPRules[ruleID]
	if !ok || r.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	if normCIDR != nil {
		r.CIDR = *normCIDR
	}
	if ipVersion != nil {
		r.IPVersion = *ipVersion
	}
	if req.Mode != nil {
		r.Mode = *req.Mode
	}
	for id, existing := range m.IPRules {
		if id != ruleID && existing.OrganizationID == orgID && existing.CIDR == r.CIDR && existing.Mode == r.Mode {
			return nil, ErrConflict
		}
	}
	if req.Description != nil {
		r.Description = *req.Description
	}
	if req.SortOrder != nil {
		r.SortOrder = *req.SortOrder
	}
	if req.Enabled != nil {
		r.Enabled = *req.Enabled
	}
	r.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	m.IPRules[ruleID] = r
	cp := r
	return &cp, nil
}

func (m *MemoryStore) DeleteIPRule(_ context.Context, orgID, ruleID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.IPRules[ruleID]
	if !ok || r.OrganizationID != orgID {
		return ErrNotFound
	}
	delete(m.IPRules, ruleID)
	return nil
}

func (m *MemoryStore) ListRateLimitRules(_ context.Context, orgID string) ([]models.RateLimitRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]models.RateLimitRule, 0)
	for _, r := range m.RateLimitRules {
		if r.OrganizationID == orgID {
			if r.TunnelID != "" {
				if t, ok := m.Tunnels[r.TunnelID]; ok && t.OrganizationID == orgID {
					r.TunnelName = t.Name
				}
			}
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func (m *MemoryStore) GetRateLimitRule(_ context.Context, orgID, ruleID string) (*models.RateLimitRule, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	r, ok := m.RateLimitRules[ruleID]
	if !ok || r.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	cp := r
	return &cp, nil
}

func (m *MemoryStore) CreateRateLimitRule(_ context.Context, rule models.RateLimitRule) (*models.RateLimitRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.RateLimitRules == nil {
		m.RateLimitRules = make(map[string]models.RateLimitRule)
	}
	for _, existing := range m.RateLimitRules {
		if existing.OrganizationID == rule.OrganizationID && strings.EqualFold(existing.Name, rule.Name) {
			return nil, ErrConflict
		}
	}
	m.RateLimitRules[rule.ID] = rule
	cp := rule
	return &cp, nil
}

func (m *MemoryStore) UpdateRateLimitRule(_ context.Context, orgID, ruleID string, req models.UpdateRateLimitRuleRequest, tunnelName string) (*models.RateLimitRule, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.RateLimitRules[ruleID]
	if !ok || r.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	if req.Name != nil {
		for id, existing := range m.RateLimitRules {
			if id != ruleID && existing.OrganizationID == orgID && strings.EqualFold(existing.Name, *req.Name) {
				return nil, ErrConflict
			}
		}
		r.Name = *req.Name
	}
	if req.TunnelID != nil {
		r.TunnelID = *req.TunnelID
		r.TunnelName = tunnelName
	}
	if req.Scope != nil {
		r.Scope = *req.Scope
		if r.Scope == "per_ip" && r.TunnelID == "" {
			r.EnforcementStatus = "Control API Enforced"
		} else {
			r.EnforcementStatus = "Edge Data Plane Pending"
		}
	}
	if req.PathPattern != nil {
		r.PathPattern = *req.PathPattern
	}
	if req.RequestsPerMinute != nil {
		r.RequestsPerMinute = *req.RequestsPerMinute
	}
	if req.WindowSec != nil {
		r.WindowSec = *req.WindowSec
	}
	if req.Burst != nil {
		r.Burst = *req.Burst
	}
	if req.Action != nil {
		r.Action = *req.Action
	}
	if req.Enabled != nil {
		r.Enabled = *req.Enabled
	}
	r.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	m.RateLimitRules[ruleID] = r
	cp := r
	return &cp, nil
}

func (m *MemoryStore) DeleteRateLimitRule(_ context.Context, orgID, ruleID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.RateLimitRules[ruleID]
	if !ok || r.OrganizationID != orgID {
		return ErrNotFound
	}
	delete(m.RateLimitRules, ruleID)
	return nil
}

func (m *MemoryStore) CreateSecurityEvent(_ context.Context, event models.SecurityEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.SecurityEvents = append([]models.SecurityEvent{event}, m.SecurityEvents...)
	return nil
}

func (m *MemoryStore) ListSecurityEvents(_ context.Context, orgID string, filter models.SecurityEventFilter) ([]models.SecurityEvent, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	search := strings.ToLower(strings.TrimSpace(filter.Search))
	matched := make([]models.SecurityEvent, 0)
	for _, ev := range m.SecurityEvents {
		if ev.OrganizationID != orgID {
			continue
		}
		if filter.Category != "" && filter.Category != "all" && !strings.EqualFold(ev.Category, filter.Category) {
			continue
		}
		if filter.Severity != "" && filter.Severity != "all" && !strings.EqualFold(ev.Severity, filter.Severity) {
			continue
		}
		if search != "" {
			haystack := strings.ToLower(ev.EventType + " " + ev.ActorEmail + " " + ev.SourceIP + " " + ev.Target + " " + ev.Message)
			if !strings.Contains(haystack, search) {
				continue
			}
		}
		matched = append(matched, ev)
	}
	page, pageSize := normalizePageArgs(filter.Page, filter.PageSize)
	start := (page - 1) * pageSize
	if start >= len(matched) {
		return []models.SecurityEvent{}, len(matched), nil
	}
	end := start + pageSize
	if end > len(matched) {
		end = len(matched)
	}
	return matched[start:end], len(matched), nil
}

func (m *MemoryStore) ListAuditEventsFiltered(_ context.Context, orgID string, filter models.AuditLogFilter) ([]models.AuditEvent, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	search := strings.ToLower(strings.TrimSpace(filter.Search))
	action := strings.ToLower(strings.TrimSpace(filter.Action))
	matched := make([]models.AuditEvent, 0)
	for _, ev := range m.Audits {
		if ev.OrganizationID != orgID {
			continue
		}
		if action != "" && action != "all" && !strings.Contains(strings.ToLower(ev.Action), action) {
			continue
		}
		if search != "" {
			haystack := strings.ToLower(ev.Action + " " + ev.ActorEmail + " " + ev.ActorRole + " " + ev.Target + " " + ev.SourceIP)
			if !strings.Contains(haystack, search) {
				continue
			}
		}
		matched = append(matched, ev)
	}
	page, pageSize := normalizePageArgs(filter.Page, filter.PageSize)
	start := (page - 1) * pageSize
	if start >= len(matched) {
		return []models.AuditEvent{}, len(matched), nil
	}
	end := start + pageSize
	if end > len(matched) {
		end = len(matched)
	}
	return matched[start:end], len(matched), nil
}

func normalizePageArgs(page, pageSize int) (int, int) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 20
	}
	return page, pageSize
}
