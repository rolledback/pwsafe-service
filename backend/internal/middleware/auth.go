package middleware

import (
	"net/http"

	"github.com/rolledback/pwsafe-service/backend/internal/auth"
	"github.com/rolledback/pwsafe-service/backend/internal/problem"
)

// RequireAuth middleware checks authentication based on the current mode
func RequireAuth(authService *auth.AuthService, trustedProxies []string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		mode := authService.GetMode()
		switch mode {
		case "unset":
			problem.Write(w, http.StatusServiceUnavailable, problem.TypeServiceNotConfigured, "Service not configured", "Authentication must be configured before this endpoint can be used.")
			return
		case "disabled":
			next(w, r)
			return
		case "enabled":
			// Skip auth for OPTIONS preflight
			if r.Method == "OPTIONS" {
				next(w, r)
				return
			}

			ip := GetClientIP(r, trustedProxies)
			sessionID := auth.GetSessionIDFromRequest(r)
			if sessionID == "" || !authService.ValidateSession(sessionID, ip) {
				w.Header().Set("WWW-Authenticate", `PWSafe realm="pwsafe-service"`)
				problem.Write(w, http.StatusUnauthorized, problem.TypeAuthenticationRequired, "Authentication required", "A valid service session is required.")
				return
			}
			auth.SetSessionCookie(w, sessionID, IsHTTPSRequest(r, trustedProxies), authService.GetSessionTimeout())
			next(w, r)
		default:
			problem.Write(w, http.StatusServiceUnavailable, problem.TypeServiceNotConfigured, "Service not configured", "Authentication must be configured before this endpoint can be used.")
		}
	}
}
