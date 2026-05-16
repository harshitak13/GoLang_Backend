// Package database provides an in-memory data store that mirrors a real DB schema.
// Replace Store with a sql.DB-backed implementation to swap in PostgreSQL/SQLite.
package database

import (
	"errors"
	"sync"

	"github.com/intern/go-auth-service/internal/models"
)

var (
	ErrNotFound      = errors.New("record not found")
	ErrAlreadyExists = errors.New("record already exists")
)

// Store is a thread-safe in-memory data store.
// It satisfies the same interface a SQL-backed store would expose.
type Store struct {
	mu      sync.RWMutex
	users   map[string]*models.User // keyed by email
	byID    map[string]*models.User // keyed by ID
	counter int
}

func New() *Store {
	return &Store{
		users: make(map[string]*models.User),
		byID:  make(map[string]*models.User),
	}
}

// CreateUser persists a new user. Returns ErrAlreadyExists if the email is taken.
func (s *Store) CreateUser(u *models.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.users[u.Email]; exists {
		return ErrAlreadyExists
	}
	s.counter++
	s.users[u.Email] = u
	s.byID[u.ID] = u
	return nil
}

// GetUserByEmail retrieves a user by email address.
func (s *Store) GetUserByEmail(email string) (*models.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	u, ok := s.users[email]
	if !ok {
		return nil, ErrNotFound
	}
	return u, nil
}

// GetUserByID retrieves a user by their unique ID.
func (s *Store) GetUserByID(id string) (*models.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	u, ok := s.byID[id]
	if !ok {
		return nil, ErrNotFound
	}
	return u, nil
}

// ListUsers returns all users (admin-only operation).
func (s *Store) ListUsers() ([]*models.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]*models.User, 0, len(s.byID))
	for _, u := range s.byID {
		out = append(out, u)
	}
	return out, nil
}
