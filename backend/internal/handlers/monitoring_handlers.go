package handlers

import (
	"net/http"

	apperrors "github.com/mcqueenlink/tunnel/backend/internal/errors"
	"github.com/mcqueenlink/tunnel/backend/internal/middleware"
)

func (h *APIHandlers) handleHealthComponents(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := ""
	if extractBearerHeader(r) != "" {
		if _, resolvedOrg, appErr := h.auth.AuthenticateRequest(r, true, true); appErr == nil {
			orgID = resolvedOrg
		}
	}

	components := h.svc.GetSystemHealthComponents(r.Context(), orgID)
	statusCode := http.StatusOK
	if components.OverallStatus == "Offline" {
		statusCode = http.StatusServiceUnavailable
	}
	apperrors.WriteJSON(w, statusCode, reqID, components, nil, "")
}

func (h *APIHandlers) handleOverviewAnalytics(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())

	rangeParam := r.URL.Query().Get("range")
	fromRaw := r.URL.Query().Get("from")
	toRaw := r.URL.Query().Get("to")

	stats, err := h.svc.GetPhase8AnalyticsOverview(r.Context(), orgID, rangeParam, fromRaw, toRaw)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, stats, nil, "")
}

func (h *APIHandlers) handleTrafficAnalytics(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())

	q := r.URL.Query()
	stats, err := h.svc.GetTrafficAnalytics(
		r.Context(),
		orgID,
		q.Get("tunnelId"),
		q.Get("range"),
		q.Get("from"),
		q.Get("to"),
	)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, stats, nil, "")
}

func (h *APIHandlers) handleTunnelAnalytics(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())

	q := r.URL.Query()
	stats, err := h.svc.GetTunnelAnalytics(
		r.Context(),
		orgID,
		q.Get("range"),
		q.Get("from"),
		q.Get("to"),
	)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, stats, nil, "")
}

func (h *APIHandlers) handleConnectorMonitoring(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())

	q := r.URL.Query()
	stats, err := h.svc.GetConnectorMonitoring(
		r.Context(),
		orgID,
		q.Get("range"),
		q.Get("from"),
		q.Get("to"),
	)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, stats, nil, "")
}

func (h *APIHandlers) handleListLogs(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	page, pageSize := parsePaginationParams(r)

	q := r.URL.Query()
	logs, pagination, err := h.svc.ListLogsExtended(
		r.Context(),
		orgID,
		q.Get("level"),
		q.Get("category"),
		q.Get("tunnelId"),
		q.Get("connectorId"),
		q.Get("search"),
		q.Get("from"),
		q.Get("to"),
		page,
		pageSize,
	)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, logs, &pagination, "")
}

func (h *APIHandlers) handleGetLogEntry(w http.ResponseWriter, r *http.Request) {
	reqID := middleware.RequestIDFromContext(r.Context())
	orgID := middleware.OrgIDFromContext(r.Context())
	logID := r.PathValue("id")

	entry, err := h.svc.GetLogEntry(r.Context(), orgID, logID)
	if err != nil {
		apperrors.WriteError(w, reqID, err)
		return
	}
	apperrors.WriteJSON(w, http.StatusOK, reqID, entry, nil, "")
}
