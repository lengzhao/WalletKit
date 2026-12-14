package passkey

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// ErrNotFound is returned by MemStore for unknown users, credentials or ceremonies.
var ErrNotFound = errors.New("passkey: not found")

// MemStore is an in-memory Store for tests, examples and single-process use.
// Production deployments should persist the same data transactionally.
type MemStore struct {
	mu      sync.Mutex
	users   map[string]*memUser
	pending map[string]Pending
}

type memUser struct {
	user    User
	revoked [][]byte
}

func NewMemStore() *MemStore {
	return &MemStore{users: map[string]*memUser{}, pending: map[string]Pending{}}
}

// PutUser creates or replaces the profile of a user, keeping credentials.
func (m *MemStore) PutUser(u User) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if old, ok := m.users[string(u.ID)]; ok {
		old.user.Name, old.user.DisplayName = u.Name, u.DisplayName
		return
	}
	u.Credentials = nil
	m.users[string(u.ID)] = &memUser{user: u}
}

func (m *MemStore) User(_ context.Context, id []byte) (*User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[string(id)]
	if !ok {
		return nil, ErrNotFound
	}
	c := u.user
	c.Credentials = append([]webauthn.Credential(nil), u.user.Credentials...)
	return &c, nil
}

func (m *MemStore) AddCredential(_ context.Context, id []byte, c webauthn.Credential, approver []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[string(id)]
	if !ok {
		return ErrNotFound
	}
	if approver == nil && len(u.user.Credentials) > 0 {
		return fmt.Errorf("%w: account already has a passkey", ErrConflict)
	}
	if approver != nil && !slices.ContainsFunc(u.user.Credentials, func(e webauthn.Credential) bool { return bytes.Equal(e.ID, approver) }) {
		return fmt.Errorf("%w: approving passkey is no longer active", ErrConflict)
	}
	for _, r := range u.revoked {
		if bytes.Equal(r, c.ID) {
			return errors.New("passkey: credential was revoked")
		}
	}
	for _, e := range u.user.Credentials {
		if bytes.Equal(e.ID, c.ID) {
			return errors.New("passkey: credential already registered")
		}
	}
	u.user.Credentials = append(u.user.Credentials, c)
	return nil
}

func (m *MemStore) UpdateCredential(_ context.Context, id []byte, c webauthn.Credential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[string(id)]; ok {
		for i, e := range u.user.Credentials {
			if bytes.Equal(e.ID, c.ID) {
				if c.Authenticator.SignCount < e.Authenticator.SignCount {
					return errors.New("passkey: signature counter went backwards")
				}
				u.user.Credentials[i] = c
				return nil
			}
		}
	}
	return ErrNotFound
}

func (m *MemStore) RevokeCredential(_ context.Context, id, credentialID []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if u, ok := m.users[string(id)]; ok {
		for i, e := range u.user.Credentials {
			if bytes.Equal(e.ID, credentialID) {
				u.user.Credentials = append(u.user.Credentials[:i:i], u.user.Credentials[i+1:]...)
				u.revoked = append(u.revoked, append([]byte(nil), credentialID...))
				return nil
			}
		}
	}
	return ErrNotFound
}

func (m *MemStore) PutPending(_ context.Context, id string, p Pending) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.pending[id]; ok {
		return errors.New("passkey: duplicate ceremony id")
	}
	now := time.Now()
	for k, v := range m.pending { // drop abandoned ceremonies
		if now.After(v.Expires.Add(time.Hour)) {
			delete(m.pending, k)
		}
	}
	m.pending[id] = p
	return nil
}

func (m *MemStore) TakePending(_ context.Context, id string) (Pending, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.pending[id]
	if !ok {
		return Pending{}, ErrNotFound
	}
	delete(m.pending, id)
	return p, nil
}
