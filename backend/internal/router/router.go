package router

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/protocol"
)

var (
	ErrUnknownHostname          = errors.New("router: no tunnel route configured for hostname")
	ErrTunnelStopped            = errors.New("router: tunnel is stopped or disabled")
	ErrConnectorUnassigned      = errors.New("router: tunnel has no assigned connector")
	ErrConnectorOffline         = errors.New("router: assigned connector has no active authenticated relay session")
	ErrCrossOrgHostnameConflict = errors.New("router: hostname is already bound by another organization")
	ErrInvalidHostname          = errors.New("router: invalid HTTP Host header")
	ErrRouteLimitExceeded       = errors.New("router: maximum concurrent tunnel routes limit exceeded")
)

const (
	DefaultMaxTotalRoutes  = 4096
	DefaultMaxRoutesPerOrg = 128
)

// RouteTarget represents an active, validated hostname -> organization tunnel -> connector routing entry.
type RouteTarget struct {
	Hostname       string `json:"hostname"`
	OrganizationID string `json:"organizationId"`
	TunnelID       string `json:"tunnelId"`
	TunnelName     string `json:"tunnelName"`
	ConnectorID    string `json:"connectorId"`
	Protocol       string `json:"protocol"`
	LocalOrigin    string `json:"localOrigin"`
	ServiceAddress string `json:"serviceAddress"`
	ServicePort    int    `json:"servicePort"`
	ServicePath    string `json:"servicePath"`
	DesiredState   string `json:"desiredState"`
	Enabled        bool   `json:"enabled"`
}

// ToProtocolRoute converts a RouteTarget into a wire protocol.TunnelRouteConfig for connector synchronization.
func (r RouteTarget) ToProtocolRoute() protocol.TunnelRouteConfig {
	return protocol.TunnelRouteConfig{
		TunnelID:       r.TunnelID,
		TunnelName:     r.TunnelName,
		OrganizationID: r.OrganizationID,
		ConnectorID:    r.ConnectorID,
		Hostname:       r.Hostname,
		Protocol:       r.Protocol,
		LocalOrigin:    r.LocalOrigin,
		ServiceAddress: r.ServiceAddress,
		ServicePort:    r.ServicePort,
		ServicePath:    r.ServicePath,
		DesiredState:   r.DesiredState,
		Enabled:        r.Enabled,
	}
}

// NormalizeHostHeader extracts and validates the canonical lowercase hostname from an HTTP Host header.
func NormalizeHostHeader(rawHost string) (string, error) {
	trimmed := strings.TrimSpace(rawHost)
	if trimmed == "" {
		return "", ErrInvalidHostname
	}
	if strings.Contains(trimmed, ":") {
		if h, _, err := net.SplitHostPort(trimmed); err == nil {
			trimmed = h
		} else if strings.Count(trimmed, ":") == 1 {
			parts := strings.SplitN(trimmed, ":", 2)
			trimmed = parts[0]
		}
	}
	trimmed = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(trimmed)), ".")
	if trimmed == "" || len(trimmed) > 253 || strings.ContainsAny(trimmed, " \t\r\n/\\@") {
		return "", ErrInvalidHostname
	}
	return trimmed, nil
}

// Table is a thread-safe hostname routing table with strict organization isolation and bounded capacity limits.
type Table struct {
	mu              sync.RWMutex
	byHostname      map[string]RouteTarget
	maxTotalRoutes  int
	maxRoutesPerOrg int
}

// NewTable initializes an empty hostname routing table with default bounded limits.
func NewTable() *Table {
	return &Table{
		byHostname:      make(map[string]RouteTarget),
		maxTotalRoutes:  DefaultMaxTotalRoutes,
		maxRoutesPerOrg: DefaultMaxRoutesPerOrg,
	}
}

// SetLimits configures maximum global and per-organization tunnel route limits.
func (t *Table) SetLimits(maxTotal, maxPerOrg int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if maxTotal > 0 {
		t.maxTotalRoutes = maxTotal
	}
	if maxPerOrg > 0 {
		t.maxRoutesPerOrg = maxPerOrg
	}
}

// Upsert registers or updates a single hostname route, rejecting cross-organization hostname hijacking and enforcing capacity limits.
func (t *Table) Upsert(target RouteTarget) error {
	host, err := NormalizeHostHeader(target.Hostname)
	if err != nil {
		return err
	}
	if strings.TrimSpace(target.OrganizationID) == "" || strings.TrimSpace(target.TunnelID) == "" {
		return errors.New("router: organizationId and tunnelId are required")
	}
	target.Hostname = host

	t.mu.Lock()
	defer t.mu.Unlock()

	if existing, exists := t.byHostname[host]; exists {
		if existing.OrganizationID != target.OrganizationID {
			return fmt.Errorf("%w: %s", ErrCrossOrgHostnameConflict, host)
		}
		t.byHostname[host] = target
		return nil
	}

	if t.maxTotalRoutes > 0 && len(t.byHostname) >= t.maxTotalRoutes {
		return fmt.Errorf("%w: global limit %d reached", ErrRouteLimitExceeded, t.maxTotalRoutes)
	}
	if t.maxRoutesPerOrg > 0 {
		orgRoutes := 0
		for _, entry := range t.byHostname {
			if entry.OrganizationID == target.OrganizationID {
				orgRoutes++
			}
		}
		if orgRoutes >= t.maxRoutesPerOrg {
			return fmt.Errorf("%w: organization limit %d reached", ErrRouteLimitExceeded, t.maxRoutesPerOrg)
		}
	}

	t.byHostname[host] = target
	return nil
}

// RemoveHostname deletes a hostname route only if it belongs to orgID.
func (t *Table) RemoveHostname(orgID, hostname string) {
	host, err := NormalizeHostHeader(hostname)
	if err != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if existing, ok := t.byHostname[host]; ok && existing.OrganizationID == orgID {
		delete(t.byHostname, host)
	}
}

// RemoveTunnel deletes all hostname routes bound to tunnelID within orgID.
func (t *Table) RemoveTunnel(orgID, tunnelID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for host, entry := range t.byHostname {
		if entry.OrganizationID == orgID && entry.TunnelID == tunnelID {
			delete(t.byHostname, host)
		}
	}
}

// SyncOrganizationTunnels atomically replaces all routes for orgID from the authoritative control-plane tunnel list,
// preserving routes belonging to other organizations and never overwriting another organization's hostname.
func (t *Table) SyncOrganizationTunnels(orgID string, tunnels []models.Tunnel, extraHostnames []models.TunnelHostname) error {
	t.mu.Lock()
	defer t.mu.Unlock()

	for host, entry := range t.byHostname {
		if entry.OrganizationID == orgID {
			delete(t.byHostname, host)
		}
	}

	tunnelByID := make(map[string]models.Tunnel, len(tunnels))
	for _, tun := range tunnels {
		if tun.OrganizationID != orgID {
			continue
		}
		tunnelByID[tun.ID] = tun
		host, err := NormalizeHostHeader(tun.Hostname)
		if err != nil {
			continue
		}
		if existing, clash := t.byHostname[host]; clash && existing.OrganizationID != orgID {
			return fmt.Errorf("%w: %s", ErrCrossOrgHostnameConflict, host)
		}
		t.byHostname[host] = tunnelToRouteTarget(tun, host)
	}

	for _, binding := range extraHostnames {
		if binding.OrganizationID != orgID {
			continue
		}
		tun, ok := tunnelByID[binding.TunnelID]
		if !ok {
			continue
		}
		host, err := NormalizeHostHeader(binding.Hostname)
		if err != nil {
			continue
		}
		if existing, clash := t.byHostname[host]; clash && existing.OrganizationID != orgID {
			continue
		}
		t.byHostname[host] = tunnelToRouteTarget(tun, host)
	}
	return nil
}

func tunnelToRouteTarget(tun models.Tunnel, normalizedHost string) RouteTarget {
	proto := strings.ToUpper(strings.TrimSpace(tun.Protocol))
	if proto == "" {
		proto = "HTTP"
	}
	desired := strings.ToLower(strings.TrimSpace(tun.DesiredState))
	if desired == "" {
		if tun.Enabled {
			desired = "running"
		} else {
			desired = "stopped"
		}
	}
	serviceAddr := strings.TrimSpace(tun.ServiceAddress)
	servicePort := tun.ServicePort
	servicePath := strings.TrimSpace(tun.ServicePath)
	if serviceAddr == "" || servicePort <= 0 {
		if a, p, sp, err := models.ParseLocalOriginParts(tun.LocalOrigin, proto); err == nil {
			serviceAddr = a
			servicePort = p
			if servicePath == "" {
				servicePath = sp
			}
		}
	}
	if servicePath == "" {
		servicePath = "/"
	}
	localOrigin := strings.TrimSpace(tun.LocalOrigin)
	if localOrigin == "" && serviceAddr != "" && servicePort > 0 {
		localOrigin = models.BuildLocalOrigin(proto, serviceAddr, servicePort, servicePath)
	}

	return RouteTarget{
		Hostname:       normalizedHost,
		OrganizationID: tun.OrganizationID,
		TunnelID:       tun.ID,
		TunnelName:     tun.Name,
		ConnectorID:    strings.TrimSpace(tun.ConnectorID),
		Protocol:       proto,
		LocalOrigin:    localOrigin,
		ServiceAddress: serviceAddr,
		ServicePort:    servicePort,
		ServicePath:    servicePath,
		DesiredState:   desired,
		Enabled:        tun.Enabled && desired == "running",
	}
}

// Resolve looks up the route for rawHost, verifies the tunnel is enabled/running, and checks connector session availability.
func (t *Table) Resolve(rawHost string, isConnectorOnline func(orgID, connectorID string) bool) (RouteTarget, error) {
	host, err := NormalizeHostHeader(rawHost)
	if err != nil {
		return RouteTarget{}, err
	}

	t.mu.RLock()
	target, ok := t.byHostname[host]
	t.mu.RUnlock()

	if !ok {
		return RouteTarget{}, ErrUnknownHostname
	}
	if !target.Enabled || target.DesiredState != "running" {
		return target, ErrTunnelStopped
	}
	if target.ConnectorID == "" {
		return target, ErrConnectorUnassigned
	}
	if isConnectorOnline != nil && !isConnectorOnline(target.OrganizationID, target.ConnectorID) {
		return target, ErrConnectorOffline
	}
	return target, nil
}

// RoutesForConnector returns all configured routes assigned to connectorID strictly within orgID.
func (t *Table) RoutesForConnector(orgID, connectorID string) []protocol.TunnelRouteConfig {
	t.mu.RLock()
	defer t.mu.RUnlock()

	routes := make([]protocol.TunnelRouteConfig, 0)
	for _, entry := range t.byHostname {
		if entry.OrganizationID == orgID && entry.ConnectorID == connectorID {
			routes = append(routes, entry.ToProtocolRoute())
		}
	}
	return routes
}

// Snapshot returns a copy of all registered routes for diagnostics.
func (t *Table) Snapshot() []RouteTarget {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]RouteTarget, 0, len(t.byHostname))
	for _, entry := range t.byHostname {
		out = append(out, entry)
	}
	return out
}
