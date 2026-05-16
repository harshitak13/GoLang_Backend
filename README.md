# Go Auth Service

A minimal, production-structured Golang backend with JWT authentication and role-based access control (RBAC). Built with **zero external dependencies** — only the Go standard library.

---

## Features

| Feature | Detail |
|---|---|
| Authentication | Signup + Login with PBKDF2-SHA256 password hashing |
| JWT | HS256 signed tokens, configurable TTL |
| Roles | `admin` / `user` |
| Protected routes | `GET /profile` (any auth user), `GET /users` (admin only) |
| Middleware | JWT validation + role enforcement, request logging |
| Tests | Integration test suite covering all happy + error paths |

---

## Prerequisites

- Go 1.22+

```bash
go version   # should print go1.22 or later
```

---

## Setup & Run

```bash
# 1. Clone / unzip the repository
cd go-auth-service

# 2. (Optional) set environment variables
export PORT=8080
export JWT_SECRET="replace-with-a-long-random-string-in-production"

# 3. Run the server
go run ./cmd/server

# Output:
# 🚀  Server listening on http://localhost:8080
# 📋  JWT TTL: 24h0m0s
```

---

## Running Tests

```bash
go test ./... -v
```

All 8 integration tests should pass in < 1 second.

---

## API Reference

### POST /signup

Create a new user account.

**Request body:**
```json
{
  "name": "Alice",
  "email": "alice@example.com",
  "password": "secret123",
  "role": "user"   // optional — defaults to "user"; accepts "user" or "admin"
}
```

**Response `201 Created`:**
```json
{
  "message": "account created successfully",
  "user": {
    "id": "...",
    "email": "alice@example.com",
    "name": "Alice",
    "role": "user",
    "created_at": "2025-01-01T00:00:00Z"
  }
}
```

**Errors:** `400` (validation), `409` (email taken)

---

### POST /login

Authenticate and receive a JWT.

**Request body:**
```json
{
  "email": "alice@example.com",
  "password": "secret123"
}
```

**Response `200 OK`:**
```json
{
  "token": "eyJ...",
  "expires_in": 86400,
  "user": { ... }
}
```

**Errors:** `401` (wrong credentials)

---

### GET /profile

Returns the currently authenticated user's profile.

**Headers:** `Authorization: Bearer <token>`

**Response `200 OK`:**
```json
{
  "id": "...",
  "email": "alice@example.com",
  "name": "Alice",
  "role": "user",
  "created_at": "..."
}
```

**Errors:** `401` (missing/expired/invalid token)

---

### GET /users

Returns all users. **Admin only.**

**Headers:** `Authorization: Bearer <admin-token>`

**Response `200 OK`:**
```json
{
  "total": 2,
  "users": [ { ... }, { ... } ]
}
```

**Errors:** `401` (not authenticated), `403` (not admin)

---

## Quick cURL walkthrough

```bash
BASE=http://localhost:8080

# 1. Create an admin account
curl -s -X POST $BASE/signup \
  -H "Content-Type: application/json" \
  -d '{"name":"Admin","email":"admin@x.com","password":"adminpass","role":"admin"}' | jq .

# 2. Create a regular user
curl -s -X POST $BASE/signup \
  -H "Content-Type: application/json" \
  -d '{"name":"Alice","email":"alice@x.com","password":"alicepass"}' | jq .

# 3. Login as the regular user — save the token
TOKEN=$(curl -s -X POST $BASE/login \
  -H "Content-Type: application/json" \
  -d '{"email":"alice@x.com","password":"alicepass"}' | jq -r .token)

# 4. Fetch own profile (should succeed)
curl -s $BASE/profile -H "Authorization: Bearer $TOKEN" | jq .

# 5. Try to list all users (should fail — 403 Forbidden)
curl -s $BASE/users -H "Authorization: Bearer $TOKEN" | jq .

# 6. Login as admin — get admin token
ADMIN_TOKEN=$(curl -s -X POST $BASE/login \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@x.com","password":"adminpass"}' | jq -r .token)

# 7. List all users as admin (should succeed)
curl -s $BASE/users -H "Authorization: Bearer $ADMIN_TOKEN" | jq .
```

---

## Project Structure

```
go-auth-service/
├── cmd/
│   └── server/
│       └── main.go          # Entry point, router wiring
├── internal/
│   ├── auth/
│   │   └── auth.go          # Password hashing (PBKDF2) + JWT (HS256)
│   ├── database/
│   │   └── store.go         # Thread-safe in-memory store (swap for SQL here)
│   ├── handlers/
│   │   ├── handlers.go      # HTTP handlers for all four endpoints
│   │   └── handlers_test.go # Integration tests
│   ├── middleware/
│   │   └── middleware.go    # JWT auth middleware + RBAC middleware
│   └── models/
│       └── user.go          # User struct, Role constants, SafeUser projection
└── go.mod
```

---

## Technical Decisions

### Why no external packages?
The Go proxy was not available in the build environment, so the service uses only the standard library. This is actually a good constraint — it forces explicit understanding of each component:

- **PBKDF2-SHA256** (hand-rolled using `crypto/hmac` + `crypto/sha256`): industry-standard key derivation with a random 16-byte salt and 20 000 iterations.
- **HS256 JWT** (hand-rolled): base64url-encoded header + payload, HMAC-SHA256 signature. The same algorithm used by popular libraries.
- **`net/http` ServeMux** (Go 1.22+): Go 1.22 added method-prefixed routing (`POST /signup`), eliminating the need for chi/gorilla.

### Authentication flow
1. **Signup** → hash password (PBKDF2 + salt) → persist user.
2. **Login** → look up user by email → constant-time compare hashes → issue JWT containing `uid`, `email`, `role`.
3. **Protected route** → `Authenticate` middleware extracts `Authorization: Bearer …` header → verifies HMAC signature and expiry → stores `Claims` in `context.Context` → handler reads claims from context.
4. **Admin route** → after `Authenticate`, `RequireRole("admin")` checks `claims.Role`.

### Why not store the password hash in JWT?
Tokens are stateless — the server trusts the signature. Storing the hash would expose it unnecessarily. Instead we store only `uid + email + role`.

### User enumeration protection
Login always returns `"invalid email or password"` regardless of whether the email exists or the password is wrong, preventing account enumeration.

### Swap to a real DB
Replace `database.Store` with a struct wrapping `*sql.DB`. The `CreateUser`, `GetUserByEmail`, `GetUserByID`, and `ListUsers` method signatures stay the same — none of the handler or middleware code changes.
