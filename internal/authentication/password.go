package authentication

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"

	"auth_service/internal/config"
	"auth_service/internal/identity"

	"golang.org/x/crypto/argon2"
)

var (
	ErrWeakPassword = errors.New("password must be at least 8 characters")
	ErrTooManyAuths = errors.New("password verification concurrency limit reached")
)

// PasswordHasher hashes and verifies passwords using Argon2id with bounded concurrency.
type PasswordHasher struct {
	cfg config.Argon2Config
	sem chan struct{}
}

// NewPasswordHasher creates a PasswordHasher with a concurrency semaphore.
func NewPasswordHasher(cfg config.Argon2Config) *PasswordHasher {
	maxConc := cfg.MaxConcurrentVerifications
	if maxConc <= 0 {
		maxConc = 4
	}
	return &PasswordHasher{
		cfg: cfg,
		sem: make(chan struct{}, maxConc),
	}
}

// Hash generates a unique random salt and hashes the password with Argon2id.
func (h *PasswordHasher) Hash(ctx context.Context, password string) (*identity.LocalCredential, error) {
	if len(password) < 8 {
		return nil, ErrWeakPassword
	}
	if err := h.acquire(ctx); err != nil {
		return nil, err
	}
	defer h.release()

	salt := make([]byte, h.cfg.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate argon2 salt: %w", err)
	}

	hash := argon2.IDKey(
		[]byte(password),
		salt,
		h.cfg.Iterations,
		h.cfg.MemoryKiB,
		h.cfg.Parallelism,
		h.cfg.KeyLength,
	)

	return &identity.LocalCredential{
		PasswordHash: hash,
		Salt:         salt,
		MemoryCost:   h.cfg.MemoryKiB,
		Iterations:   h.cfg.Iterations,
		Parallelism:  h.cfg.Parallelism,
	}, nil
}

// Verify checks a candidate password against a stored LocalCredential using constant-time comparison.
func (h *PasswordHasher) Verify(ctx context.Context, password string, cred *identity.LocalCredential) (bool, error) {
	if err := h.acquire(ctx); err != nil {
		return false, err
	}
	defer h.release()

	keyLen := uint32(len(cred.PasswordHash))
	if keyLen == 0 {
		return false, nil
	}
	derived := argon2.IDKey(
		[]byte(password),
		cred.Salt,
		cred.Iterations,
		cred.MemoryCost,
		cred.Parallelism,
		keyLen,
	)
	return subtle.ConstantTimeCompare(derived, cred.PasswordHash) == 1, nil
}

func (h *PasswordHasher) acquire(ctx context.Context) error {
	select {
	case h.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *PasswordHasher) release() {
	<-h.sem
}
