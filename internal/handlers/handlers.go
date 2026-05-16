// Package handlers contains all HTTP handler functions.
package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/intern/go-auth-service/internal/auth"
	"github.com/intern/go-auth-service/internal/database"
	"github.com/intern/go-auth-service/internal/middleware"
	"github.com/intern/go-auth-service/internal/models"
)

// Handler bundles dependencies shared across all HTTP handlers.
type Handler struct {
	store     *database.Store
	jwtSecret string
	jwtTTL    time.Duration
}

// New constructs a Handler with its dependencies.
func New(store *database.Store, jwtSecret string, jwtTTL time.Duration) *Handler {
	return &Handler{store: store, jwtSecret: jwtSecret, jwtTTL: jwtTTL}
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /signup
// ─────────────────────────────────────────────────────────────────────────────

type signupRequest struct {
	Name     string      `json:"name"`
	Email    string      `json:"email"`
	Password string      `json:"password"`
	Role     models.Role `json:"role"` // optional; defaults to "user"
}

type signupResponse struct {
	Message string          `json:"message"`
	User    models.SafeUser `json:"user"`
}

func (h *Handler) Signup(w http.ResponseWriter, r *http.Request) {
	var req signupRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	// Validate required fields
	if err := validateSignup(req); err != nil {
		respondError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Default role
	if req.Role == "" {
		req.Role = models.RoleUser
	}
	// Sanitise role — only "user" or "admin" accepted
	if req.Role != models.RoleUser && req.Role != models.RoleAdmin {
		respondError(w, http.StatusBadRequest, `role must be "user" or "admin"`)
		return
	}

	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not hash password")
		return
	}

	user := &models.User{
		ID:           generateID(),
		Email:        strings.ToLower(strings.TrimSpace(req.Email)),
		Name:         strings.TrimSpace(req.Name),
		Role:         req.Role,
		PasswordHash: hash,
		CreatedAt:    time.Now().UTC(),
	}

	if err := h.store.CreateUser(user); err != nil {
		if errors.Is(err, database.ErrAlreadyExists) {
			respondError(w, http.StatusConflict, "email already registered")
			return
		}
		respondError(w, http.StatusInternalServerError, "could not create user")
		return
	}

	respondJSON(w, http.StatusCreated, signupResponse{
		Message: "account created successfully",
		User:    user.Safe(),
	})
}

// ─────────────────────────────────────────────────────────────────────────────
// POST /login
// ─────────────────────────────────────────────────────────────────────────────

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type loginResponse struct {
	Token     string          `json:"token"`
	ExpiresIn int64           `json:"expires_in"` // seconds
	User      models.SafeUser `json:"user"`
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		respondError(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	if req.Email == "" || req.Password == "" {
		respondError(w, http.StatusBadRequest, "email and password are required")
		return
	}

	user, err := h.store.GetUserByEmail(strings.ToLower(strings.TrimSpace(req.Email)))
	if err != nil {
		// Return the same message for "not found" and "wrong password"
		// to avoid user enumeration.
		respondError(w, http.StatusUnauthorized, "invalid email or password")
		return
	}

	if !auth.CheckPassword(req.Password, user.PasswordHash) {
		respondError(w, http.StatusUnauthorized, "invalid email or password")
		return
	}

	token, err := auth.GenerateToken(h.jwtSecret, auth.Claims{
		UserID: user.ID,
		Email:  user.Email,
		Role:   string(user.Role),
	}, h.jwtTTL)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not generate token")
		return
	}

	respondJSON(w, http.StatusOK, loginResponse{
		Token:     token,
		ExpiresIn: int64(h.jwtTTL.Seconds()),
		User:      user.Safe(),
	})
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /profile  (authenticated: any role)
// ─────────────────────────────────────────────────────────────────────────────

func (h *Handler) Profile(w http.ResponseWriter, r *http.Request) {
	claims, ok := middleware.ClaimsFromContext(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, "not authenticated")
		return
	}

	user, err := h.store.GetUserByID(claims.UserID)
	if err != nil {
		respondError(w, http.StatusNotFound, "user not found")
		return
	}

	respondJSON(w, http.StatusOK, user.Safe())
}

// ─────────────────────────────────────────────────────────────────────────────
// GET /users  (authenticated: admin only)
// ─────────────────────────────────────────────────────────────────────────────

type usersResponse struct {
	Total int               `json:"total"`
	Users []models.SafeUser `json:"users"`
}

func (h *Handler) ListUsers(w http.ResponseWriter, r *http.Request) {
	all, err := h.store.ListUsers()
	if err != nil {
		respondError(w, http.StatusInternalServerError, "could not fetch users")
		return
	}

	safe := make([]models.SafeUser, len(all))
	for i, u := range all {
		safe[i] = u.Safe()
	}

	respondJSON(w, http.StatusOK, usersResponse{Total: len(safe), Users: safe})
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

func respondJSON(w http.ResponseWriter, code int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(body) //nolint:errcheck
}

func respondError(w http.ResponseWriter, code int, msg string) {
	respondJSON(w, code, map[string]string{"error": msg})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func validateSignup(req signupRequest) error {
	req.Email = strings.TrimSpace(req.Email)
	req.Name = strings.TrimSpace(req.Name)

	if req.Name == "" {
		return fmt.Errorf("name is required")
	}
	if req.Email == "" || !strings.Contains(req.Email, "@") {
		return fmt.Errorf("a valid email is required")
	}
	if len(req.Password) < 8 {
		return fmt.Errorf("password must be at least 8 characters")
	}
	return nil
}

// generateID creates a short random hex ID without external packages.
func generateID() string {
	b := make([]byte, 8)
	// crypto/rand not available in loop – use time-based fallback + counter
	// In production replace with uuid.New() or crypto/rand-based generator.
	now := time.Now().UnixNano()
	for i := range b {
		b[i] = byte(now >> (i * 8))
	}
	return fmt.Sprintf("%x", b)
}
