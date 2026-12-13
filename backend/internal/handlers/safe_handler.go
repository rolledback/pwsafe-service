package handlers

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/rolledback/pwsafe-service/backend/internal/models"
	"github.com/rolledback/pwsafe-service/backend/internal/problem"
	"github.com/rolledback/pwsafe-service/backend/internal/service"
)

type SafeHandler struct {
	safeService *service.SafeService
}

func NewSafeHandler(safeService *service.SafeService) *SafeHandler {
	return &SafeHandler{
		safeService: safeService,
	}
}

func (h *SafeHandler) ListSafes(w http.ResponseWriter, r *http.Request) {
	safes, err := h.safeService.ListSafes()
	if err != nil {
		log.Printf("Error listing safes: %v", err)
		problem.WriteStatus(w, http.StatusInternalServerError, "Failed to list safes.")
		return
	}

	h.respondJSON(w, safes, http.StatusOK)
}

func (h *SafeHandler) UnlockSafe(w http.ResponseWriter, r *http.Request) {
	ref, ok := h.resolveSafeFromURL(w, r, "/unlock")
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var req models.UnlockRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			problem.Write(w, http.StatusRequestEntityTooLarge, problem.TypePayloadTooLarge, "Request body too large", "The request body exceeds the allowed size.")
			return
		}
		problem.WriteStatus(w, http.StatusBadRequest, "The request body must be valid JSON.")
		return
	}

	if req.Password == "" {
		problem.WriteStatus(w, http.StatusBadRequest, "Password is required.")
		return
	}

	structure, err := h.safeService.UnlockSafe(ref.Path, req.Password)
	if err != nil {
		h.handleSafeError(w, err, "Error unlocking safe "+ref.Path)
		return
	}

	h.respondJSON(w, structure, http.StatusOK)
}

func (h *SafeHandler) GetEntryPassword(w http.ResponseWriter, r *http.Request) {
	ref, ok := h.resolveSafeFromURL(w, r, "/entry")
	if !ok {
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var req models.EntryPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			problem.Write(w, http.StatusRequestEntityTooLarge, problem.TypePayloadTooLarge, "Request body too large", "The request body exceeds the allowed size.")
			return
		}
		problem.WriteStatus(w, http.StatusBadRequest, "The request body must be valid JSON.")
		return
	}

	if req.Password == "" || req.EntryUUID == "" {
		problem.WriteStatus(w, http.StatusBadRequest, "Password and entryUuid are required.")
		return
	}

	password, err := h.safeService.GetEntryPassword(ref.Path, req.Password, req.EntryUUID)
	if err != nil {
		h.handleSafeError(w, err, "Error getting entry password for "+req.EntryUUID+" in "+ref.Path)
		return
	}

	response := models.EntryPasswordResponse{
		Password: password,
	}
	h.respondJSON(w, response, http.StatusOK)
}

func (h *SafeHandler) respondJSON(w http.ResponseWriter, data interface{}, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

// resolveSafeFromURL extracts the safe ID from URL and resolves it to a SafeRef.
// Returns nil and false if an error occurred (error response already written).
func (h *SafeHandler) resolveSafeFromURL(w http.ResponseWriter, r *http.Request, suffix string) (service.SafeRef, bool) {
	id := extractSafeID(r.URL.Path, "/api/safes/", suffix)
	if id == "" {
		problem.WriteStatus(w, http.StatusBadRequest, "A valid safe identifier is required.")
		return service.SafeRef{}, false
	}

	ref, err := h.safeService.ResolvePath(id)
	if err != nil {
		log.Printf("Error resolving safe ID %s: %v", id, err)
		problem.Write(w, http.StatusNotFound, problem.TypeSafeNotFound, "Safe not found", "The requested safe does not exist.")
		return service.SafeRef{}, false
	}

	return ref, true
}

// handleSafeError classifies and responds to safe operation errors.
func (h *SafeHandler) handleSafeError(w http.ResponseWriter, err error, context string) {
	log.Printf("%s: %v", context, err)
	switch {
	case errors.Is(err, service.ErrSafeNotFound):
		problem.Write(w, http.StatusNotFound, problem.TypeSafeNotFound, "Safe not found", "The requested safe does not exist.")
	case errors.Is(err, service.ErrEntryNotFound):
		problem.Write(w, http.StatusNotFound, problem.TypeEntryNotFound, "Entry not found", "The requested safe entry does not exist.")
	case errors.Is(err, service.ErrInvalidSafePath):
		problem.Write(w, http.StatusBadRequest, problem.TypeInvalidSafePath, "Invalid safe path", "The safe path is invalid.")
	case errors.Is(err, service.ErrSafeTooLarge):
		problem.Write(w, http.StatusRequestEntityTooLarge, problem.TypePayloadTooLarge, "Safe file too large", "The safe exceeds the configured maximum file size.")
	case errors.Is(err, service.ErrSafeUnlock):
		problem.Write(w, http.StatusUnprocessableEntity, problem.TypeSafeUnlockFailed, "Safe could not be unlocked", "Invalid password or corrupted file.")
	default:
		problem.WriteStatus(w, http.StatusInternalServerError, "The safe operation failed.")
	}
}

// extractSafeID extracts the safe ID from URL path
// URL format: {prefix}{id}{suffix}
func extractSafeID(urlPath, prefix, suffix string) string {
	path := strings.TrimPrefix(urlPath, prefix)
	path = strings.TrimSuffix(path, suffix)
	return path
}
