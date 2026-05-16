package handlers_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/intern/go-auth-service/internal/database"
	"github.com/intern/go-auth-service/internal/handlers"
	"github.com/intern/go-auth-service/internal/middleware"
	"github.com/intern/go-auth-service/internal/models"
)

const testSecret = "test-secret-key"

// newTestRouter builds the same routing as main.go but backed by a fresh store.
func newTestRouter(t *testing.T) http.Handler {
	t.Helper()
	store := database.New()
	h := handlers.New(store, testSecret, time.Hour)

	mux := http.NewServeMux()
	mux.HandleFunc("POST /signup", h.Signup)
	mux.HandleFunc("POST /login", h.Login)

	authMW := middleware.Authenticate(testSecret)
	adminMW := middleware.RequireRole("admin")

	mux.Handle("GET /profile", authMW(http.HandlerFunc(h.Profile)))
	mux.Handle("GET /users", authMW(adminMW(http.HandlerFunc(h.ListUsers))))

	return mux
}

// ── helpers ───────────────────────────────────────────────────────────────────

func post(t *testing.T, router http.Handler, path string, body any, token string) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	return rr
}

func get(t *testing.T, router http.Handler, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	router.ServeHTTP(rr, req)
	return rr
}

func parseBody(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.NewDecoder(rr.Body).Decode(&out); err != nil {
		t.Fatalf("failed to decode response body: %v", err)
	}
	return out
}

// ── tests ─────────────────────────────────────────────────────────────────────

func TestSignup_Success(t *testing.T) {
	router := newTestRouter(t)
	rr := post(t, router, "/signup", map[string]string{
		"name": "Alice", "email": "alice@example.com", "password": "secret123",
	}, "")
	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", rr.Code, rr.Body)
	}
	body := parseBody(t, rr)
	if body["message"] != "account created successfully" {
		t.Errorf("unexpected message: %v", body["message"])
	}
}

func TestSignup_DuplicateEmail(t *testing.T) {
	router := newTestRouter(t)
	payload := map[string]string{"name": "Bob", "email": "bob@x.com", "password": "password1"}
	post(t, router, "/signup", payload, "")
	rr := post(t, router, "/signup", payload, "")
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409, got %d", rr.Code)
	}
}

func TestSignup_WeakPassword(t *testing.T) {
	router := newTestRouter(t)
	rr := post(t, router, "/signup", map[string]string{
		"name": "Eve", "email": "eve@x.com", "password": "short",
	}, "")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rr.Code)
	}
}

func loginAs(t *testing.T, router http.Handler, email, password string) string {
	t.Helper()
	rr := post(t, router, "/login", map[string]string{"email": email, "password": password}, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("login failed (%d): %s", rr.Code, rr.Body)
	}
	body := parseBody(t, rr)
	tok, _ := body["token"].(string)
	return tok
}

func signupAndLogin(t *testing.T, router http.Handler, name, email, password string, role models.Role) string {
	t.Helper()
	payload := map[string]string{"name": name, "email": email, "password": password, "role": string(role)}
	rr := post(t, router, "/signup", payload, "")
	if rr.Code != http.StatusCreated {
		t.Fatalf("signup failed (%d): %s", rr.Code, rr.Body)
	}
	return loginAs(t, router, email, password)
}

func TestLogin_WrongPassword(t *testing.T) {
	router := newTestRouter(t)
	post(t, router, "/signup", map[string]string{
		"name": "Carol", "email": "carol@x.com", "password": "rightpass",
	}, "")
	rr := post(t, router, "/login", map[string]string{"email": "carol@x.com", "password": "wrongpass"}, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
}

func TestProfile_AuthenticatedUser(t *testing.T) {
	router := newTestRouter(t)
	token := signupAndLogin(t, router, "Dan", "dan@x.com", "password1", models.RoleUser)
	rr := get(t, router, "/profile", token)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body)
	}
	body := parseBody(t, rr)
	if body["email"] != "dan@x.com" {
		t.Errorf("unexpected email: %v", body["email"])
	}
}

func TestProfile_NoToken(t *testing.T) {
	router := newTestRouter(t)
	rr := get(t, router, "/profile", "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rr.Code)
	}
}

func TestListUsers_AdminAccess(t *testing.T) {
	router := newTestRouter(t)
	adminToken := signupAndLogin(t, router, "Admin", "admin@x.com", "adminpass", models.RoleAdmin)
	signupAndLogin(t, router, "User1", "u1@x.com", "userpass1", models.RoleUser)

	rr := get(t, router, "/users", adminToken)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body)
	}
	body := parseBody(t, rr)
	if total, _ := body["total"].(float64); total < 2 {
		t.Errorf("expected at least 2 users, got %v", total)
	}
}

func TestListUsers_UserForbidden(t *testing.T) {
	router := newTestRouter(t)
	userToken := signupAndLogin(t, router, "Norm", "norm@x.com", "password1", models.RoleUser)
	rr := get(t, router, "/users", userToken)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d: %s", rr.Code, rr.Body)
	}
}
