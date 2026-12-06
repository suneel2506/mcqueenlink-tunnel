package apperrors

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"
)

// AppError represents a structured, client-safe API error.
type AppError struct {
	Status  int    `json:"-"`
	Code    string `json:"code"`
	Message string `json:"message"`
	Field   string `json:"field,omitempty"`
	Cause   error  `json:"-"`
}

func (e *AppError) Error() string {
	if e.Cause != nil {
		return e.Code + ": " + e.Message + " (" + e.Cause.Error() + ")"
	}
	return e.Code + ": " + e.Message
}

func (e *AppError) Unwrap() error {
	return e.Cause
}

func BadRequest(code, message, field string) *AppError {
	return &AppError{Status: http.StatusBadRequest, Code: code, Message: message, Field: field}
}

func Validation(message, field string) *AppError {
	return &AppError{Status: http.StatusUnprocessableEntity, Code: "VALIDATION_ERROR", Message: message, Field: field}
}

func Unauthorized(message string) *AppError {
	return &AppError{Status: http.StatusUnauthorized, Code: "UNAUTHORIZED", Message: message}
}

func Forbidden(message string) *AppError {
	return &AppError{Status: http.StatusForbidden, Code: "FORBIDDEN", Message: message}
}

func EmailNotVerified(message string) *AppError {
	return &AppError{Status: http.StatusForbidden, Code: "EMAIL_NOT_VERIFIED", Message: message}
}

func NotFound(message string) *AppError {
	return &AppError{Status: http.StatusNotFound, Code: "NOT_FOUND", Message: message}
}

func Conflict(message, field string) *AppError {
	return &AppError{Status: http.StatusConflict, Code: "CONFLICT", Message: message, Field: field}
}

func TooManyRequests(message string) *AppError {
	return &AppError{Status: http.StatusTooManyRequests, Code: "RATE_LIMITED", Message: message}
}

func Internal(message string, cause error) *AppError {
	return &AppError{Status: http.StatusInternalServerError, Code: "INTERNAL_ERROR", Message: message, Cause: cause}
}

func ServiceUnavailable(message string, cause error) *AppError {
	return &AppError{Status: http.StatusServiceUnavailable, Code: "SERVICE_UNAVAILABLE", Message: message, Cause: cause}
}

// ResponseMeta attaches consistent request metadata to all API responses.
type ResponseMeta struct {
	Mode      string `json:"mode"`
	Timestamp string `json:"timestamp"`
	RequestID string `json:"requestId"`
	Notice    string `json:"notice,omitempty"`
}

// Pagination holds standard pagination metadata for list endpoints.
type Pagination struct {
	Page       int `json:"page"`
	PageSize   int `json:"pageSize"`
	Total      int `json:"total"`
	TotalPages int `json:"totalPages"`
}

// Envelope is the canonical JSON response structure shared with the React frontend.
type Envelope struct {
	OK         bool          `json:"ok"`
	Data       any           `json:"data,omitempty"`
	Pagination *Pagination   `json:"pagination,omitempty"`
	Meta       ResponseMeta  `json:"meta"`
	Error      *AppError     `json:"error,omitempty"`
}

// WriteJSON emits a standardized successful JSON response.
func WriteJSON(w http.ResponseWriter, status int, requestID string, data any, pagination *Pagination, notice string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Envelope{
		OK:         true,
		Data:       data,
		Pagination: pagination,
		Meta: ResponseMeta{
			Mode:      "live-backend",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			RequestID: requestID,
			Notice:    notice,
		},
	})
}

// WriteError emits a standardized error JSON response without leaking internal stack traces.
func WriteError(w http.ResponseWriter, requestID string, err error) {
	var appErr *AppError
	if !errors.As(err, &appErr) {
		appErr = Internal("An unexpected server error occurred.", err)
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(appErr.Status)
	_ = json.NewEncoder(w).Encode(Envelope{
		OK: false,
		Meta: ResponseMeta{
			Mode:      "live-backend",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			RequestID: requestID,
		},
		Error: appErr,
	})
}
