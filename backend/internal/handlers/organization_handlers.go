package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
	"github.com/mcqueenlink/tunnel/backend/internal/models"
	"github.com/mcqueenlink/tunnel/backend/internal/services"
)

// OrganizationHandlers wires all Phase 3 multi-tenant organization, team member,
// ownership transfer, and invitation REST endpoints.
type OrganizationHandlers struct {
	orgSvc      *services.OrganizationService
	auth        *middleware.Authenticator
	rateLimiter *middleware.RateLimiter
}

// NewOrganizationHandlers constructs OrganizationHandlers bound to OrganizationService and Authenticator.
func NewOrganizationHandlers(orgSvc *services.OrganizationService, auth *middleware.Authenticator, rateLimiter *middleware.RateLimiter) *OrganizationHandlers {
	return &OrganizationHandlers{
		orgSvc:      orgSvc,
		auth:        auth,
		rateLimiter: rateLimiter,
	}
}

// RegisterRoutes mounts Phase 3 organization, member, and invitation endpoints on mux.
// Note: GET /api/v1/organizations is already registered in APIHandlers to avoid duplicate ServeMux patterns.
func (h *OrganizationHandlers) RegisterRoutes(mux *http.ServeMux) {
	// Organizations CRUD & Ownership
	mux.Handle("POST /api/v1/organizations", h.auth.RequireAuth(false, http.HandlerFunc(h.handleCreateOrganization)))
	mux.Handle("GET /api/v1/organizations/{id}", h.auth.RequireAuth(false, http.HandlerFunc(h.handleGetOrganization)))
	mux.Handle("PATCH /api/v1/organizations/{id}", h.auth.RequireAuth(false, http.HandlerFunc(h.handleUpdateOrganization)))
	mux.Handle("DELETE /api/v1/organizations/{id}", h.auth.RequireAuth(false, http.HandlerFunc(h.handleDeleteOrganization)))
	mux.Handle("POST /api/v1/organizations/{id}/transfer-ownership", h.auth.RequireAuth(false, http.HandlerFunc(h.handleTransferOwnership)))

	// Team Members & Role Management
	mux.Handle("GET /api/v1/organizations/{id}/members", h.auth.RequireAuth(false, http.HandlerFunc(h.handleListMembers)))
	mux.Handle("PATCH /api/v1/organizations/{id}/members/{userId}", h.auth.RequireAuth(false, http.HandlerFunc(h.handleUpdateMemberRole)))
	mux.Handle("DELETE /api/v1/organizations/{id}/members/{userId}", h.auth.RequireAuth(false, http.HandlerFunc(h.handleRemoveMember)))

	// Organization Invitations (Admin)
	mux.Handle("GET /api/v1/organizations/{id}/invitations", h.auth.RequireAuth(false, http.HandlerFunc(h.handleListInvitations)))
	mux.Handle("POST /api/v1/organizations/{id}/invitations",
		h.rateLimiter.LimitByIP("org_invite_create",
			h.auth.RequireAuth(false, http.HandlerFunc(h.handleCreateInvitation)),
		),
	)
	mux.Handle("POST /api/v1/organizations/{id}/invitations/{invitationId}/resend",
		h.rateLimiter.LimitByIP("org_invite_resend",
			h.auth.RequireAuth(false, http.HandlerFunc(h.handleResendInvitation)),
		),
	)
	mux.Handle("DELETE /api/v1/organizations/{id}/invitations/{invitationId}", h.auth.RequireAuth(false, http.HandlerFunc(h.handleRevokeInvitation)))

	// Recipient Invitations (Authenticated User)
	mux.Handle("GET /api/v1/invitations/mine", h.auth.RequireAuth(false, http.HandlerFunc(h.handleListMyInvitations)))
	mux.Handle("POST /api/v1/invitations/{token}/accept",
		h.rateLimiter.LimitByIP("org_invite_accept",
			h.auth.RequireAuth(false, http.HandlerFunc(h.handleAcceptInvitation)),
		),
	)
	mux.Handle("POST /api/v1/invitations/{token}/reject",
		h.rateLimiter.LimitByIP("org_invite_reject",
			h.auth.RequireAuth(false, http.HandlerFunc(h.handleRejectInvitation)),
		),
	)
}

func (h *OrganizationHandlers) handleCreateOrganization(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	var req models.CreateOrganizationRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}

	created, appErr := h.orgSvc.CreateOrganization(r.Context(), principal, req, reqID, h.auth.ClientIP(r))
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusCreated, reqID, created, nil, "Organization created.")
}

func (h *OrganizationHandlers) handleGetOrganization(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	orgID := r.PathValue("id")

	detail, appErr := h.orgSvc.GetOrganizationDetail(r.Context(), principal, orgID)
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, detail, nil, "")
}

func (h *OrganizationHandlers) handleUpdateOrganization(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	orgID := r.PathValue("id")

	var req models.UpdateOrganizationRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}

	updated, appErr := h.orgSvc.UpdateOrganization(r.Context(), principal, orgID, req, reqID, h.auth.ClientIP(r))
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, updated, nil, "Organization settings saved.")
}

func (h *OrganizationHandlers) handleDeleteOrganization(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	orgID := r.PathValue("id")

	var req models.DeleteOrganizationRequest
	if r.Body != nil && r.ContentLength != 0 {
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
			apperrors.WriteError(w, reqID, apperrors.BadRequest("INVALID_JSON", "Request body must be valid JSON matching the API schema.", ""))
			return
		}
	}

	if appErr := h.orgSvc.DeleteOrganization(r.Context(), principal, orgID, req, reqID, h.auth.ClientIP(r)); appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, map[string]any{
		"deleted":        true,
		"organizationId": orgID,
	}, nil, "Organization permanently deleted.")
}

func (h *OrganizationHandlers) handleTransferOwnership(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	orgID := r.PathValue("id")

	var req models.TransferOwnershipRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}

	updated, appErr := h.orgSvc.TransferOwnership(r.Context(), principal, orgID, req, reqID, h.auth.ClientIP(r))
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, updated, nil, "Organization ownership transferred.")
}

func (h *OrganizationHandlers) handleListMembers(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	orgID := r.PathValue("id")

	members, appErr := h.orgSvc.ListMembers(r.Context(), principal, orgID)
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, members, nil, "")
}

func (h *OrganizationHandlers) handleUpdateMemberRole(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	orgID := r.PathValue("id")
	targetUserID := r.PathValue("userId")

	var req models.UpdateMemberRoleRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}

	updated, appErr := h.orgSvc.UpdateMemberRole(r.Context(), principal, orgID, targetUserID, req, reqID, h.auth.ClientIP(r))
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, updated, nil, "Member role updated.")
}

func (h *OrganizationHandlers) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	orgID := r.PathValue("id")
	targetUserID := r.PathValue("userId")

	if appErr := h.orgSvc.RemoveMember(r.Context(), principal, orgID, targetUserID, reqID, h.auth.ClientIP(r)); appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, map[string]any{
		"removed":        true,
		"organizationId": orgID,
		"userId":         targetUserID,
	}, nil, "Member removed from organization.")
}

func (h *OrganizationHandlers) handleListInvitations(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	orgID := r.PathValue("id")

	invitations, appErr := h.orgSvc.ListInvitations(r.Context(), principal, orgID)
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, invitations, nil, "")
}

func (h *OrganizationHandlers) handleCreateInvitation(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	orgID := r.PathValue("id")

	var req models.CreateInvitationRequest
	if err := decodeStrictJSON(r, &req); err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}

	created, appErr := h.orgSvc.CreateInvitation(r.Context(), principal, orgID, req, reqID, h.auth.ClientIP(r))
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusCreated, reqID, created, nil, "Invitation created.")
}

func (h *OrganizationHandlers) handleResendInvitation(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	orgID := r.PathValue("id")
	invitationID := r.PathValue("invitationId")

	updated, appErr := h.orgSvc.ResendInvitation(r.Context(), principal, orgID, invitationID, reqID, h.auth.ClientIP(r))
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, updated, nil, "Invitation token rotated and resent.")
}

func (h *OrganizationHandlers) handleRevokeInvitation(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	orgID := r.PathValue("id")
	invitationID := r.PathValue("invitationId")

	revoked, appErr := h.orgSvc.RevokeInvitation(r.Context(), principal, orgID, invitationID, reqID, h.auth.ClientIP(r))
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, revoked, nil, "Invitation revoked.")
}

func (h *OrganizationHandlers) handleListMyInvitations(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())

	invitations, appErr := h.orgSvc.ListMyPendingInvitations(r.Context(), principal)
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, invitations, nil, "")
}

func (h *OrganizationHandlers) handleAcceptInvitation(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	rawToken := r.PathValue("token")

	resp, appErr := h.orgSvc.AcceptInvitation(r.Context(), principal, rawToken, reqID, h.auth.ClientIP(r))
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, resp, nil, resp.Message)
}

func (h *OrganizationHandlers) handleRejectInvitation(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w)
	reqID := middleware.RequestIDFromContext(r.Context())
	principal, _ := middleware.PrincipalFromContext(r.Context())
	rawToken := r.PathValue("token")

	resp, appErr := h.orgSvc.RejectInvitation(r.Context(), principal, rawToken, reqID, h.auth.ClientIP(r))
	if appErr != nil {
		apperrors.WriteError(w, reqID, appErr)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, resp, nil, resp.Message)
}
