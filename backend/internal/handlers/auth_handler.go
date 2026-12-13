package handlers

import (
	"encoding/json"
	"net/http"

	"github.com/rolledback/pwsafe-service/backend/internal/auth"
	"github.com/rolledback/pwsafe-service/backend/internal/middleware"
	"github.com/rolledback/pwsafe-service/backend/internal/problem"
)

// AuthHandler handles authentication endpoints
type AuthHandler struct {
	authService    *auth.AuthService
	trustedProxies []string
}

// NewAuthHandler creates a new AuthHandler
func NewAuthHandler(authService *auth.AuthService, trustedProxies []string) *AuthHandler {
	return &AuthHandler{authService: authService, trustedProxies: trustedProxies}
}

type authStatusResponse struct {
	Mode          string `json:"mode"`
	Authenticated bool   `json:"authenticated"`
}

type setupRequest struct {
	Mode     string `json:"mode"`
	Password string `json:"password,omitempty"`
}

type loginRequest struct {
	Password string `json:"password"`
}

// Status returns the current auth mode and whether the caller is authenticated
func (h *AuthHandler) Status(w http.ResponseWriter, r *http.Request) {
	ip := middleware.GetClientIP(r, h.trustedProxies)
	mode := h.authService.GetMode()
	authenticated := false

	if mode == "enabled" {
		sessionID := auth.GetSessionIDFromRequest(r)
		if sessionID != "" {
			authenticated = h.authService.IsAuthenticated(sessionID, ip)
		}
	} else if mode == "disabled" {
		authenticated = true
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(authStatusResponse{
		Mode:          mode,
		Authenticated: authenticated,
	})
}

// Setup handles first-time auth configuration
func (h *AuthHandler) Setup(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024) // 1KB limit for auth JSON
	var req setupRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		problem.WriteStatus(w, http.StatusBadRequest, "The request body must be valid JSON.")
		return
	}

	if err := h.authService.Setup(req.Mode, req.Password); err != nil {
		if err.Error() == "auth mode already configured" {
			problem.WriteStatus(w, http.StatusForbidden, err.Error())
			return
		}
		problem.WriteStatus(w, http.StatusBadRequest, err.Error())
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// Login handles password authentication and session creation
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1024) // 1KB limit for auth JSON
	ip := middleware.GetClientIP(r, h.trustedProxies)

	var req loginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		problem.WriteStatus(w, http.StatusBadRequest, "The request body must be valid JSON.")
		return
	}

	sessionID, err := h.authService.Login(req.Password, ip)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `PWSafe realm="pwsafe-service"`)
		problem.Write(w, http.StatusUnauthorized, problem.TypeInvalidCredentials, "Invalid credentials", "The supplied service password is invalid.")
		return
	}

	auth.SetSessionCookie(w, sessionID, middleware.IsHTTPSRequest(r, h.trustedProxies), h.authService.GetSessionTimeout())

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

// Logout clears the session
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	sessionID := auth.GetSessionIDFromRequest(r)
	if sessionID != "" {
		h.authService.Logout(sessionID)
	}

	auth.ClearSessionCookie(w)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}
