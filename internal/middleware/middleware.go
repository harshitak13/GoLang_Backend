// Package middleware provides HTTP middleware for JWT authentication and RBAC.
package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/intern/go-auth-service/internal/auth"
)

// contextKey is an unexported type to avoid collisions in context values.
type contextKey string

const ClaimsKey contextKey = "claims"

// Authenticate validates the Bearer token in the Authorization header.
// On success it stores the parsed claims in the request context.
// On failure it responds with 401 and halts the chain.
func Authenticate(jwtSecret string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				respondError(w, http.StatusUnauthorized, "missing Authorization header")
				return
			}

			// Expect: "Bearer <token>"
			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
				respondError(w, http.StatusUnauthorized, "Authorization header must be: Bearer <token>")
				return
			}

			claims, err := auth.ParseToken(jwtSecret, parts[1])
			if err != nil {
				switch err {
				case auth.ErrTokenExpired:
					respondError(w, http.StatusUnauthorized, "token has expired")
				default:
					respondError(w, http.StatusUnauthorized, "invalid token")
				}
				return
			}

			// Attach claims to context so handlers can read them
			ctx := context.WithValue(r.Context(), ClaimsKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireRole ensures the authenticated user has one of the allowed roles.
// Must be chained AFTER Authenticate.
func RequireRole(roles ...string) func(http.Handler) http.Handler {
	allowed := make(map[string]struct{}, len(roles))
	for _, r := range roles {
		allowed[r] = struct{}{}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := r.Context().Value(ClaimsKey).(*auth.Claims)
			if !ok || claims == nil {
				respondError(w, http.StatusUnauthorized, "not authenticated")
				return
			}
			if _, permitted := allowed[claims.Role]; !permitted {
				respondError(w, http.StatusForbidden, "insufficient permissions")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// ClaimsFromContext is a helper used by handlers to read the current user's claims.
func ClaimsFromContext(ctx context.Context) (*auth.Claims, bool) {
	c, ok := ctx.Value(ClaimsKey).(*auth.Claims)
	return c, ok
}

// respondError writes a JSON error body. Kept here to avoid an import cycle
// with the handlers package.
func respondError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write([]byte(`{"error":"` + msg + `"}`)) //nolint:errcheck
}
