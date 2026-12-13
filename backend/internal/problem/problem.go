package problem

import (
	"encoding/json"
	"net/http"
)

const (
	TypeAuthenticationRequired = "urn:pwsafe-service:problem:authentication-required"
	TypeInvalidCredentials     = "urn:pwsafe-service:problem:invalid-credentials"
	TypeRequestVerification    = "urn:pwsafe-service:problem:request-verification-failed"
	TypeSafeUnlockFailed       = "urn:pwsafe-service:problem:safe-unlock-failed"
	TypeSafeNotFound           = "urn:pwsafe-service:problem:safe-not-found"
	TypeEntryNotFound          = "urn:pwsafe-service:problem:entry-not-found"
	TypeInvalidSafePath        = "urn:pwsafe-service:problem:invalid-safe-path"
	TypePayloadTooLarge        = "urn:pwsafe-service:problem:payload-too-large"
	TypeRateLimitExceeded      = "urn:pwsafe-service:problem:rate-limit-exceeded"
	TypeServiceNotConfigured   = "urn:pwsafe-service:problem:service-not-configured"
)

type Details struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
}

func Write(w http.ResponseWriter, status int, problemType, title, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(Details{
		Type:   problemType,
		Title:  title,
		Status: status,
		Detail: detail,
	})
}

func WriteStatus(w http.ResponseWriter, status int, detail string) {
	Write(w, status, "about:blank", http.StatusText(status), detail)
}
