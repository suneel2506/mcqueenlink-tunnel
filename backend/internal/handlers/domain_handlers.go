package handlers

import (
	"net/http"
	"strings"

	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/services"
)

// DomainHandlers exposes Phase 6 Domain, DNS, Tunnel Hostname, and TLS Certificate HTTP endpoints.
type DomainHandlers struct {
	svc  *services.ControlService
	auth *middleware.Authenticator
}

// NewDomainHandlers creates a DomainHandlers instance wired to ControlService and Authenticator.
func NewDomainHandlers(svc *services.ControlService, auth *middleware.Authenticator) *DomainHandlers {
	return &DomainHandlers{svc: svc, auth: auth}
}

// RegisterRoutes mounts all Phase 6 endpoints on a Go 1.22+ ServeMux.
func (h *DomainHandlers) RegisterRoutes(mux *http.ServeMux) {
	mux.Handle("GET /api/v1/domains", h.auth.RequireAuth(true, middleware.RequireScope("dns:read", "domains:read")(http.HandlerFunc(h.handleListDomains))))
	mux.Handle("POST /api/v1/domains", h.auth.RequireAuth(true, middleware.RequireScope("dns:write", "domains:write")(http.HandlerFunc(h.handleCreateDomain))))
	mux.Handle("GET /api/v1/domains/{id}", h.auth.RequireAuth(true, middleware.RequireScope("dns:read", "domains:read")(http.HandlerFunc(h.handleGetDomain))))
	mux.Handle("DELETE /api/v1/domains/{id}", h.auth.RequireAuth(true, middleware.RequireScope("dns:write", "domains:write")(http.HandlerFunc(h.handleDeleteDomain))))
	mux.Handle("POST /api/v1/domains/{id}/verify", h.auth.RequireAuth(true, middleware.RequireScope("dns:write", "domains:write")(http.HandlerFunc(h.handleVerifyDomain))))

	mux.Handle("GET /api/v1/domains/{id}/dns-records", h.auth.RequireAuth(true, middleware.RequireScope("dns:read", "domains:read")(http.HandlerFunc(h.handleListDNSRecords))))
	mux.Handle("POST /api/v1/domains/{id}/dns-records", h.auth.RequireAuth(true, middleware.RequireScope("dns:write", "domains:write")(http.HandlerFunc(h.handleCreateDNSRecord))))
	mux.Handle("PATCH /api/v1/domains/{id}/dns-records/{recordId}", h.auth.RequireAuth(true, middleware.RequireScope("dns:write", "domains:write")(http.HandlerFunc(h.handleUpdateDNSRecord))))
	mux.Handle("DELETE /api/v1/domains/{id}/dns-records/{recordId}", h.auth.RequireAuth(true, middleware.RequireScope("dns:write", "domains:write")(http.HandlerFunc(h.handleDeleteDNSRecord))))

	mux.Handle("GET /api/v1/domains/{id}/certificates", h.auth.RequireAuth(true, middleware.RequireScope("dns:read", "domains:read")(http.HandlerFunc(h.handleListDomainCertificates))))
	mux.Handle("POST /api/v1/domains/{id}/certificates", h.auth.RequireAuth(true, middleware.RequireScope("dns:write", "domains:write")(http.HandlerFunc(h.handleRequestDomainCertificate))))

	mux.Handle("POST /api/v1/tunnels/{id}/hostnames", h.auth.RequireAuth(true, middleware.RequireScope("tunnels:write", "dns:write")(http.HandlerFunc(h.handleAssignTunnelHostname))))
	mux.Handle("DELETE /api/v1/tunnels/{id}/hostnames/{hostnameId}", h.auth.RequireAuth(true, middleware.RequireScope("tunnels:write", "dns:write")(http.HandlerFunc(h.handleDeleteTunnelHostname))))
}

func (h *DomainHandlers) handleListDomains(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	page, pageSize := parsePaginationParams(r)

	filter := models.DomainListFilter{
		Search:   r.URL.Query().Get("search"),
		Status:   r.URL.Query().Get("status"),
		SortBy:   r.URL.Query().Get("sortBy"),
		SortDir:  r.URL.Query().Get("sortDir"),
		Page:     page,
		PageSize: pageSize,
	}
	domains, pagination, err := h.svc.ListDomainsFiltered(r.Context(), orgID, filter)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, domains, &pagination, h.svc.DomainProviderDiagnostics().Notice)
}

func (h *DomainHandlers) handleCreateDomain(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	var req models.CreateDomainRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}

	detail, err := h.svc.CreateDomain(r.Context(), principal, orgID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusCreated, reqID, detail, nil, "Domain staged. Add the TXT challenge at your DNS provider and run verification.")
}

func (h *DomainHandlers) handleGetDomain(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	domainID := r.PathValue("id")

	detail, err := h.svc.GetDomainDetails(r.Context(), orgID, domainID)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, detail, nil, "")
}

func (h *DomainHandlers) handleDeleteDomain(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	domainID := r.PathValue("id")

	if err := h.svc.DeleteDomain(r.Context(), principal, orgID, domainID, reqID, h.auth.ClientIP(r)); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, map[string]any{
		"deleted":  true,
		"domainId": domainID,
	}, nil, "")
}

type verifyDomainRequest struct {
	Regenerate bool `json:"regenerate,omitempty"`
}

func (h *DomainHandlers) handleVerifyDomain(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	domainID := r.PathValue("id")

	var req verifyDomainRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeOptionalJSON(r, &req); err != nil {
			apperrors.WriteError(w, reqID, err)
			return
		}
	}
	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("regenerate")), "true") {
		req.Regenerate = true
	}

	res, err := h.svc.VerifyDomain(r.Context(), principal, orgID, domainID, reqID, h.auth.ClientIP(r), req.Regenerate)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, res, nil, res.Message)
}

func (h *DomainHandlers) handleListDNSRecords(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	domainID := r.PathValue("id")

	records, err := h.svc.ListDNSRecords(r.Context(), orgID, domainID)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, records, nil, h.svc.DomainProviderDiagnostics().Notice)
}

func (h *DomainHandlers) handleCreateDNSRecord(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	domainID := r.PathValue("id")

	var req models.CreateDNSRecordRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}

	rec, err := h.svc.CreateDNSRecord(r.Context(), principal, orgID, domainID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusCreated, reqID, rec, nil, rec.ValidationDetail)
}

func (h *DomainHandlers) handleUpdateDNSRecord(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	domainID := r.PathValue("id")
	recordID := r.PathValue("recordId")

	var req models.UpdateDNSRecordRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}

	rec, err := h.svc.UpdateDNSRecord(r.Context(), principal, orgID, domainID, recordID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, rec, nil, "")
}

func (h *DomainHandlers) handleDeleteDNSRecord(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	domainID := r.PathValue("id")
	recordID := r.PathValue("recordId")

	if err := h.svc.DeleteDNSRecord(r.Context(), principal, orgID, domainID, recordID, reqID, h.auth.ClientIP(r)); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, map[string]any{
		"deleted":  true,
		"recordId": recordID,
	}, nil, "")
}

func (h *DomainHandlers) handleListDomainCertificates(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	domainID := r.PathValue("id")

	certs, diag, err := h.svc.ListDomainCertificates(r.Context(), orgID, domainID)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, certs, nil, diag.Notice)
}

func (h *DomainHandlers) handleRequestDomainCertificate(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	domainID := r.PathValue("id")

	var req models.RequestCertificateRequest
	if r.Body != nil && r.ContentLength != 0 {
		if err := decodeOptionalJSON(r, &req); err != nil {
			apperrors.WriteError(w, reqID, err)
			return
		}
	}

	cert, err := h.svc.RequestDomainCertificate(r.Context(), principal, orgID, domainID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, cert, nil, cert.RenewalStatus)
}

func (h *DomainHandlers) handleAssignTunnelHostname(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	tunnelID := r.PathValue("id")

	var req models.AssignTunnelHostnameRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}

	binding, err := h.svc.AssignTunnelHostname(r.Context(), principal, orgID, tunnelID, reqID, h.auth.ClientIP(r), req)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusCreated, reqID, binding, nil, "Hostname assigned. Publish CNAME routing instructions at your DNS provider.")
}

func (h *DomainHandlers) handleDeleteTunnelHostname(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	tunnelID := r.PathValue("id")
	hostnameID := r.PathValue("hostnameId")

	if err := h.svc.DeleteTunnelHostname(r.Context(), principal, orgID, tunnelID, hostnameID, reqID, h.auth.ClientIP(r)); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, map[string]any{
		"deleted":    true,
		"hostnameId": hostnameID,
	}, nil, "")
}
