package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/intern/go-auth-service/internal/database"
	"github.com/intern/go-auth-service/internal/handlers"
	"github.com/intern/go-auth-service/internal/middleware"
)

func main() {
	// ── Config (environment variables with sensible defaults) ──────────────────
	port := getenv("PORT", "8080")
	jwtSecret := getenv("JWT_SECRET", "change-me-in-production-use-a-long-random-string")
	jwtTTL := 24 * time.Hour

	// ── Dependencies ───────────────────────────────────────────────────────────
	store := database.New()
	h := handlers.New(store, jwtSecret, jwtTTL)

	// ── Router ─────────────────────────────────────────────────────────────────
	mux := http.NewServeMux()

	// Public routes
	mux.HandleFunc("POST /signup", h.Signup)
	mux.HandleFunc("POST /login", h.Login)

	// Protected routes — wrap individual handlers with middleware chains
	authMW := middleware.Authenticate(jwtSecret)
	adminMW := middleware.RequireRole("admin")

	// GET /profile — any authenticated user
	mux.Handle("GET /profile", authMW(http.HandlerFunc(h.Profile)))

	// GET /users — admin only
	mux.Handle("GET /users", authMW(adminMW(http.HandlerFunc(h.ListUsers))))

	// ── Global middleware (applied to all routes) ──────────────────────────────
	handler := loggingMiddleware(jsonContentType(mux))

	// ── Start ──────────────────────────────────────────────────────────────────
	addr := ":" + port
	log.Printf("🚀  Server listening on http://localhost%s", addr)
	log.Printf("📋  JWT TTL: %s", jwtTTL)
	if err := http.ListenAndServe(addr, handler); err != nil {
		log.Fatalf("server error: %v", err)
	}
}

// loggingMiddleware logs method, path, and duration for every request.
func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rw := &responseWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)
		log.Printf("%s %s → %d (%s)", r.Method, r.URL.Path, rw.status, time.Since(start))
	})
}

// jsonContentType sets Content-Type: application/json for all responses that
// haven't already set their own content-type header.
func jsonContentType(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json")
		}
		next.ServeHTTP(w, r)
	})
}

// responseWriter wraps http.ResponseWriter to capture the status code.
type responseWriter struct {
	http.ResponseWriter
	status int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// Ensure fmt is used (imported for handlers indirectly via build).
var _ = fmt.Sprintf
