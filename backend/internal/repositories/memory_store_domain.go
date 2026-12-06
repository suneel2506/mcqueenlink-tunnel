package repositories

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/mcqueenlink/tunnel/backend/internal/models"
)

func (m *MemoryStore) hydrateDomainLocked(d models.Domain) models.Domain {
	tunnelIDs := make(map[string]struct{})
	lowerDom := strings.ToLower(d.DomainName)
	for _, t := range m.Tunnels {
		if t.OrganizationID != d.OrganizationID {
			continue
		}
		h := strings.ToLower(t.Hostname)
		if t.DomainID == d.ID || h == lowerDom || strings.HasSuffix(h, "."+lowerDom) {
			tunnelIDs[t.ID] = struct{}{}
		}
	}
	for _, th := range m.TunnelHostnames {
		if th.OrganizationID == d.OrganizationID && th.DomainID == d.ID {
			tunnelIDs[th.TunnelID] = struct{}{}
		}
	}
	d.RoutedTunnels = len(tunnelIDs)
	return d
}

func (m *MemoryStore) ListDomains(ctx context.Context, orgID string, page, pageSize int) ([]models.Domain, int, error) {
	return m.ListDomainsFiltered(ctx, orgID, models.DomainListFilter{
		Page:     page,
		PageSize: pageSize,
	})
}

func (m *MemoryStore) ListDomainsFiltered(_ context.Context, orgID string, filter models.DomainListFilter) ([]models.Domain, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	q := strings.ToLower(strings.TrimSpace(filter.Search))
	statusFilter := strings.TrimSpace(filter.Status)
	list := make([]models.Domain, 0)
	for _, d := range m.Domains {
		if d.OrganizationID != orgID {
			continue
		}
		hydrated := m.hydrateDomainLocked(d)
		if statusFilter != "" && !strings.EqualFold(statusFilter, "All") && !strings.EqualFold(hydrated.Status, statusFilter) {
			continue
		}
		if q != "" {
			if !strings.Contains(strings.ToLower(hydrated.DomainName), q) &&
				!strings.Contains(strings.ToLower(hydrated.DNSProvider), q) &&
				!strings.Contains(strings.ToLower(hydrated.Status), q) &&
				!strings.Contains(strings.ToLower(hydrated.ID), q) {
				continue
			}
		}
		list = append(list, hydrated)
	}

	sortBy := strings.TrimSpace(filter.SortBy)
	asc := strings.EqualFold(filter.SortDir, "asc")
	sort.Slice(list, func(i, j int) bool {
		var less bool
		switch sortBy {
		case "name", "domainName":
			less = strings.ToLower(list[i].DomainName) < strings.ToLower(list[j].DomainName)
		case "status":
			less = list[i].Status < list[j].Status
		default:
			if list[i].CreatedAt == list[j].CreatedAt {
				less = list[i].ID < list[j].ID
			} else {
				less = list[i].CreatedAt < list[j].CreatedAt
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

func (m *MemoryStore) GetDomain(_ context.Context, orgID, domainID string) (*models.Domain, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.Domains[domainID]
	if !ok || d.OrganizationID != orgID {
		return nil, ErrNotFound
	}
	cp := m.hydrateDomainLocked(d)
	return &cp, nil
}

func (m *MemoryStore) IsDomainClaimedByOtherOrg(_ context.Context, orgID, domainName string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	target := strings.ToLower(strings.TrimSpace(domainName))
	for _, d := range m.Domains {
		if d.OrganizationID != orgID && strings.EqualFold(d.DomainName, target) {
			switch d.Status {
			case "Verified", "Active", "DNS Misconfigured", "Verified (Demo)":
				return true, nil
			}
		}
	}
	return false, nil
}

func (m *MemoryStore) CreateDomainWithChallenge(
	_ context.Context,
	domain models.Domain,
	challenge models.DomainVerificationChallenge,
	initialCert models.CertificateMetadata,
) (*models.Domain, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.DomainChallenges == nil {
		m.DomainChallenges = make(map[string]models.DomainVerificationChallenge)
	}
	if m.Certificates == nil {
		m.Certificates = make(map[string]models.CertificateMetadata)
	}

	target := strings.ToLower(strings.TrimSpace(domain.DomainName))
	for _, existing := range m.Domains {
		if existing.OrganizationID == domain.OrganizationID && strings.EqualFold(existing.DomainName, target) {
			return nil, ErrConflict
		}
		if existing.OrganizationID != domain.OrganizationID && strings.EqualFold(existing.DomainName, target) {
			switch existing.Status {
			case "Verified", "Active", "DNS Misconfigured", "Verified (Demo)":
				return nil, ErrDomainAlreadyClaimed
			}
		}
	}

	m.Domains[domain.ID] = domain
	if challenge.ID != "" {
		m.DomainChallenges[challenge.ID] = challenge
	}
	if initialCert.ID != "" {
		m.Certificates[initialCert.ID] = initialCert
	}
	cp := m.hydrateDomainLocked(domain)
	return &cp, nil
}

func (m *MemoryStore) GetLatestDomainChallenge(_ context.Context, orgID, domainID string) (*models.DomainVerificationChallenge, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var latest *models.DomainVerificationChallenge
	for _, c := range m.DomainChallenges {
		if c.OrganizationID == orgID && c.DomainID == domainID && c.RevokedAt == "" {
			if latest == nil || c.CreatedAt > latest.CreatedAt || (c.CreatedAt == latest.CreatedAt && c.ID > latest.ID) {
				cp := c
				latest = &cp
			}
		}
	}
	if latest == nil {
		return nil, ErrNotFound
	}
	return latest, nil
}

func (m *MemoryStore) CreateDomainChallenge(_ context.Context, challenge models.DomainVerificationChallenge) (*models.DomainVerificationChallenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.DomainChallenges == nil {
		m.DomainChallenges = make(map[string]models.DomainVerificationChallenge)
	}
	nowISO := time.Now().UTC().Format(time.RFC3339)
	for id, c := range m.DomainChallenges {
		if c.OrganizationID == challenge.OrganizationID && c.DomainID == challenge.DomainID && c.VerifiedAt == "" && c.RevokedAt == "" {
			c.RevokedAt = nowISO
			m.DomainChallenges[id] = c
		}
	}
	m.DomainChallenges[challenge.ID] = challenge
	cp := challenge
	return &cp, nil
}

func (m *MemoryStore) RecordDomainVerificationResult(
	_ context.Context,
	orgID, domainID, challengeID, nextDomainStatus, nextDNSDetail, errMsg string,
	verified bool,
	checkedAt time.Time,
) (*models.Domain, *models.DomainVerificationChallenge, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	d, ok := m.Domains[domainID]
	if !ok || d.OrganizationID != orgID {
		return nil, nil, ErrNotFound
	}
	checkedISO := checkedAt.UTC().Format(time.RFC3339)

	if verified {
		for _, other := range m.Domains {
			if other.ID != d.ID && other.OrganizationID != orgID && strings.EqualFold(other.DomainName, d.DomainName) {
				switch other.Status {
				case "Verified", "Active", "DNS Misconfigured", "Verified (Demo)":
					return nil, nil, ErrDomainAlreadyClaimed
				}
			}
		}
		d.VerifiedAt = checkedISO
		d.OwnershipLockedAt = checkedISO
		d.LastVerificationError = ""
	} else {
		d.LastVerificationError = errMsg
	}

	d.Status = nextDomainStatus
	if nextDNSDetail != "" {
		d.DNSStatusDetail = nextDNSDetail
	}
	d.LastCheckedAt = checkedISO
	m.Domains[domainID] = d

	// Update any tunnel DNS readiness referencing this domain.
	for tid, t := range m.Tunnels {
		if t.OrganizationID == orgID && (t.DomainID == domainID || strings.EqualFold(t.Hostname, d.DomainName) || strings.HasSuffix(strings.ToLower(t.Hostname), "."+strings.ToLower(d.DomainName))) {
			t.DNSReadinessStatus = models.ComputeDNSReadiness(&d, t.Hostname)
			m.Tunnels[tid] = t
		}
	}

	var updatedChallenge *models.DomainVerificationChallenge
	if challengeID != "" {
		if ch, ok := m.DomainChallenges[challengeID]; ok && ch.OrganizationID == orgID && ch.DomainID == domainID {
			ch.AttemptCount++
			ch.LastAttemptAt = checkedISO
			ch.LastError = errMsg
			if verified {
				ch.VerifiedAt = checkedISO
			}
			m.DomainChallenges[challengeID] = ch
			cp := ch
			updatedChallenge = &cp
		}
	}

	domCopy := m.hydrateDomainLocked(d)
	return &domCopy, updatedChallenge, nil
}

func (m *MemoryStore) DeleteDomain(_ context.Context, orgID, domainID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	d, ok := m.Domains[domainID]
	if !ok || d.OrganizationID != orgID {
		return ErrNotFound
	}

	for _, th := range m.TunnelHostnames {
		if th.OrganizationID == orgID && th.DomainID == domainID {
			return ErrDomainInUse
		}
	}
	for _, t := range m.Tunnels {
		if t.OrganizationID == orgID && t.DomainID == domainID {
			return ErrDomainInUse
		}
	}

	delete(m.Domains, domainID)
	for cid, ch := range m.DomainChallenges {
		if ch.OrganizationID == orgID && ch.DomainID == domainID {
			delete(m.DomainChallenges, cid)
		}
	}
	for rid, r := range m.DNSRecords {
		if r.OrganizationID == orgID && r.DomainID == domainID {
			delete(m.DNSRecords, rid)
		}
	}
	for cid, c := range m.Certificates {
		if c.OrganizationID == orgID && c.DomainID == domainID {
			delete(m.Certificates, cid)
		}
	}
	return nil
}

func (m *MemoryStore) ListDNSRecords(_ context.Context, orgID, domainID string) ([]models.DNSRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]models.DNSRecord, 0)
	for _, rec := range m.DNSRecords {
		if rec.OrganizationID == orgID && rec.DomainID == domainID {
			out = append(out, rec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt == out[j].CreatedAt {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt > out[j].CreatedAt
	})
	return out, nil
}

func (m *MemoryStore) GetDNSRecord(_ context.Context, orgID, domainID, recordID string) (*models.DNSRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	rec, ok := m.DNSRecords[recordID]
	if !ok || rec.OrganizationID != orgID || rec.DomainID != domainID {
		return nil, ErrNotFound
	}
	cp := rec
	return &cp, nil
}

func (m *MemoryStore) CreateDNSRecord(_ context.Context, record models.DNSRecord) (*models.DNSRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.DNSRecords == nil {
		m.DNSRecords = make(map[string]models.DNSRecord)
	}
	for _, existing := range m.DNSRecords {
		if existing.DomainID == record.DomainID &&
			existing.Type == record.Type &&
			strings.EqualFold(existing.Name, record.Name) &&
			strings.EqualFold(existing.Content, record.Content) {
			return nil, ErrConflict
		}
	}
	m.DNSRecords[record.ID] = record
	cp := record
	return &cp, nil
}

func (m *MemoryStore) UpdateDNSRecord(_ context.Context, orgID, domainID, recordID string, req models.UpdateDNSRecordRequest) (*models.DNSRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.DNSRecords[recordID]
	if !ok || rec.OrganizationID != orgID || rec.DomainID != domainID {
		return nil, ErrNotFound
	}
	if req.Type != nil {
		rec.Type = *req.Type
	}
	if req.Name != nil {
		rec.Name = *req.Name
	}
	if req.Content != nil {
		rec.Content = *req.Content
	}
	if req.TTL != nil {
		rec.TTL = *req.TTL
	}
	if req.Priority != nil {
		p := *req.Priority
		rec.Priority = &p
	} else if rec.Type != "MX" && rec.Type != "SRV" {
		rec.Priority = nil
	}
	if req.Proxied != nil {
		rec.Proxied = *req.Proxied
	}
	for id, existing := range m.DNSRecords {
		if id != rec.ID &&
			existing.DomainID == rec.DomainID &&
			existing.Type == rec.Type &&
			strings.EqualFold(existing.Name, rec.Name) &&
			strings.EqualFold(existing.Content, rec.Content) {
			return nil, ErrConflict
		}
	}
	rec.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	m.DNSRecords[recordID] = rec
	cp := rec
	return &cp, nil
}

func (m *MemoryStore) DeleteDNSRecord(_ context.Context, orgID, domainID, recordID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	rec, ok := m.DNSRecords[recordID]
	if !ok || rec.OrganizationID != orgID || rec.DomainID != domainID {
		return ErrNotFound
	}
	delete(m.DNSRecords, recordID)
	return nil
}

func (m *MemoryStore) ListTunnelHostnamesByDomain(_ context.Context, orgID, domainID string) ([]models.TunnelHostname, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]models.TunnelHostname, 0)
	for _, th := range m.TunnelHostnames {
		if th.OrganizationID == orgID && th.DomainID == domainID {
			if t, ok := m.Tunnels[th.TunnelID]; ok {
				th.TunnelName = t.Name
			}
			if d, ok := m.Domains[th.DomainID]; ok {
				th.DomainName = d.DomainName
			}
			out = append(out, th)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out, nil
}

func (m *MemoryStore) ListTunnelHostnamesByTunnel(_ context.Context, orgID, tunnelID string) ([]models.TunnelHostname, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]models.TunnelHostname, 0)
	for _, th := range m.TunnelHostnames {
		if th.OrganizationID == orgID && th.TunnelID == tunnelID {
			if t, ok := m.Tunnels[th.TunnelID]; ok {
				th.TunnelName = t.Name
			}
			if d, ok := m.Domains[th.DomainID]; ok {
				th.DomainName = d.DomainName
			}
			out = append(out, th)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Hostname < out[j].Hostname })
	return out, nil
}

func (m *MemoryStore) AssignTunnelHostname(_ context.Context, binding models.TunnelHostname) (*models.TunnelHostname, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.TunnelHostnames == nil {
		m.TunnelHostnames = make(map[string]models.TunnelHostname)
	}
	t, ok := m.Tunnels[binding.TunnelID]
	if !ok || t.OrganizationID != binding.OrganizationID {
		return nil, ErrNotFound
	}
	d, ok := m.Domains[binding.DomainID]
	if !ok || d.OrganizationID != binding.OrganizationID {
		return nil, ErrNotFound
	}

	targetHost := strings.ToLower(strings.TrimSpace(binding.Hostname))
	for _, existing := range m.TunnelHostnames {
		if strings.EqualFold(existing.Hostname, targetHost) {
			return nil, ErrConflict
		}
	}
	for _, otherTunnel := range m.Tunnels {
		if otherTunnel.ID != binding.TunnelID && strings.EqualFold(otherTunnel.Hostname, targetHost) {
			return nil, ErrConflict
		}
	}

	if binding.IsPrimary {
		for id, th := range m.TunnelHostnames {
			if th.OrganizationID == binding.OrganizationID && th.TunnelID == binding.TunnelID && th.IsPrimary {
				th.IsPrimary = false
				m.TunnelHostnames[id] = th
			}
		}
		t.DomainID = d.ID
		t.Subdomain = binding.Subdomain
		t.Hostname = binding.Hostname
		t.DNSReadinessStatus = models.ComputeDNSReadiness(&d, binding.Hostname)
		t.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		m.Tunnels[t.ID] = t
	}

	binding.TunnelName = t.Name
	binding.DomainName = d.DomainName
	m.TunnelHostnames[binding.ID] = binding
	cp := binding
	return &cp, nil
}

func (m *MemoryStore) DeleteTunnelHostname(_ context.Context, orgID, tunnelID, hostnameID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	th, ok := m.TunnelHostnames[hostnameID]
	if !ok || th.OrganizationID != orgID || th.TunnelID != tunnelID {
		return ErrNotFound
	}
	delete(m.TunnelHostnames, hostnameID)
	return nil
}

func (m *MemoryStore) ListDomainCertificates(_ context.Context, orgID, domainID string) ([]models.CertificateMetadata, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	out := make([]models.CertificateMetadata, 0)
	for _, cert := range m.Certificates {
		if cert.OrganizationID == orgID && cert.DomainID == domainID {
			cert.PrivateKeyStored = false
			out = append(out, cert)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	return out, nil
}

func (m *MemoryStore) UpsertCertificateMetadata(_ context.Context, cert models.CertificateMetadata) (*models.CertificateMetadata, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.Certificates == nil {
		m.Certificates = make(map[string]models.CertificateMetadata)
	}
	cert.PrivateKeyStored = false
	for id, existing := range m.Certificates {
		if existing.OrganizationID == cert.OrganizationID && existing.DomainID == cert.DomainID && strings.EqualFold(existing.Hostname, cert.Hostname) {
			cert.ID = id
			cert.CreatedAt = existing.CreatedAt
			m.Certificates[id] = cert
			if d, ok := m.Domains[cert.DomainID]; ok && strings.EqualFold(cert.Hostname, d.DomainName) {
				d.CertificateStatus = cert.Status
				if cert.ExpiresAt != "" {
					d.CertificateExpiry = cert.ExpiresAt
				}
				m.Domains[cert.DomainID] = d
			}
			cp := cert
			return &cp, nil
		}
	}
	m.Certificates[cert.ID] = cert
	if d, ok := m.Domains[cert.DomainID]; ok {
		d.CertificateStatus = cert.Status
		if cert.ExpiresAt != "" {
			d.CertificateExpiry = cert.ExpiresAt
		}
		m.Domains[cert.DomainID] = d
	}
	cp := cert
	return &cp, nil
}

func (m *MemoryStore) CreateDomainEvent(_ context.Context, event models.DomainEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.DomainEvents = append([]models.DomainEvent{event}, m.DomainEvents...)
	return nil
}

func (m *MemoryStore) ListDomainEvents(_ context.Context, orgID, domainID string, page, pageSize int) ([]models.DomainEvent, int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	filtered := make([]models.DomainEvent, 0)
	for _, e := range m.DomainEvents {
		if e.OrganizationID == orgID && e.DomainID == domainID {
			filtered = append(filtered, e)
		}
	}
	total := len(filtered)
	start, end := sliceWindow(total, page, pageSize)
	return filtered[start:end], total, nil
}
