package authentication

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"auth_service/internal/audit"
	"auth_service/internal/database"
	"auth_service/internal/identity"

	"github.com/google/uuid"
)

var (
	ErrInvalidRefreshToken = errors.New("invalid or expired refresh token")
	ErrRefreshTokenReused  = errors.New("refresh token reuse detected; token family revoked")
)

// RefreshManager manages opaque refresh token creation, rotation, reuse detection, and revocation.
type RefreshManager struct {
	store      *database.Store
	refreshTTL time.Duration
	nowFunc    func() time.Time
}

func NewRefreshManager(store *database.Store, refreshTTL time.Duration) *RefreshManager {
	return &RefreshManager{
		store:      store,
		refreshTTL: refreshTTL,
		nowFunc:    time.Now,
	}
}

func generateOpaqueToken() (raw string, hash string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", fmt.Errorf("generate refresh token bytes: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(b)
	return raw, hashRefreshToken(raw), nil
}

func hashRefreshToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// IssueNewFamily creates the initial refresh token in a new token family (on login).
func (rm *RefreshManager) IssueNewFamily(ctx context.Context, userID uuid.UUID) (string, time.Time, error) {
	raw, hash, err := generateOpaqueToken()
	if err != nil {
		return "", time.Time{}, err
	}
	now := rm.nowFunc().UTC()
	exp := now.Add(rm.refreshTTL)

	rt := &identity.RefreshToken{
		ID:        uuid.New(),
		UserID:    userID,
		TokenHash: hash,
		FamilyID:  uuid.New(),
		ExpiresAt: exp,
		CreatedAt: now,
	}
	err = rm.store.WithTx(ctx, func(tx *sql.Tx) error {
		return rm.store.CreateRefreshTokenTx(ctx, tx, rt)
	})
	if err != nil {
		return "", time.Time{}, err
	}
	return raw, exp, nil
}

// Rotate validates and rotates a refresh token.
// If a previously revoked/rotated token is presented, the entire token family is revoked immediately.
func (rm *RefreshManager) Rotate(ctx context.Context, rawToken string) (uuid.UUID, string, time.Time, error) {
	if rawToken == "" {
		return uuid.Nil, "", time.Time{}, ErrInvalidRefreshToken
	}

	tokenHash := hashRefreshToken(rawToken)
	now := rm.nowFunc().UTC()

	var (
		userID      uuid.UUID
		newRaw      string
		newExp      time.Time
		reuseErr    error
	)

	err := rm.store.WithTx(ctx, func(tx *sql.Tx) error {
		existing, err := rm.store.GetRefreshTokenByHashForUpdateTx(ctx, tx, tokenHash)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return ErrInvalidRefreshToken
			}
			return err
		}

		// Reuse detection: token was already revoked or rotated -> revoke entire family and commit!
		if existing.RevokedAt != nil || existing.ReplacedBy != nil {
			if err := rm.store.RevokeRefreshTokenFamilyTx(ctx, tx, existing.FamilyID); err != nil {
				return err
			}
			uid := existing.UserID
			_ = audit.Record(ctx, tx, audit.Event{
				ActorID:    &uid,
				Action:     "auth.refresh_token_reuse_detected",
				TargetType: "refresh_token_family",
				TargetID:   existing.FamilyID.String(),
				Metadata:   map[string]any{"token_id": existing.ID.String()},
			})
			reuseErr = ErrRefreshTokenReused
			return nil // commit the family revocation!
		}

		if now.After(existing.ExpiresAt) {
			return ErrInvalidRefreshToken
		}

		// Verify user is still ACTIVE.
		u, err := rm.store.GetUserByID(ctx, existing.UserID)
		if err != nil {
			return ErrInvalidRefreshToken
		}
		if u.Status != identity.UserStatusActive {
			if err := rm.store.RevokeRefreshTokenFamilyTx(ctx, tx, existing.FamilyID); err != nil {
				return err
			}
			reuseErr = ErrInvalidRefreshToken
			return nil
		}

		raw, hash, err := generateOpaqueToken()
		if err != nil {
			return err
		}
		exp := now.Add(rm.refreshTTL)
		replacement := &identity.RefreshToken{
			ID:        uuid.New(),
			UserID:    existing.UserID,
			TokenHash: hash,
			FamilyID:  existing.FamilyID,
			ExpiresAt: exp,
			CreatedAt: now,
		}
		if err := rm.store.CreateRefreshTokenTx(ctx, tx, replacement); err != nil {
			return err
		}
		if err := rm.store.MarkRefreshTokenRotatedTx(ctx, tx, existing.ID, replacement.ID); err != nil {
			return err
		}

		userID = existing.UserID
		newRaw = raw
		newExp = exp
		return nil
	})
	if err != nil {
		return uuid.Nil, "", time.Time{}, err
	}
	if reuseErr != nil {
		return uuid.Nil, "", time.Time{}, reuseErr
	}
	return userID, newRaw, newExp, nil
}

// RevokeByToken revokes the refresh token family associated with rawToken (used on logout).
// If rawToken is empty, revokes all refresh tokens belonging to userID.
func (rm *RefreshManager) RevokeOnLogout(ctx context.Context, userID uuid.UUID, rawToken string) error {
	return rm.store.WithTx(ctx, func(tx *sql.Tx) error {
		if rawToken == "" {
			return rm.store.RevokeAllUserRefreshTokensTx(ctx, tx, userID)
		}
		existing, err := rm.store.GetRefreshTokenByHashForUpdateTx(ctx, tx, hashRefreshToken(rawToken))
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				return nil
			}
			return err
		}
		if existing.UserID != userID {
			return nil
		}
		return rm.store.RevokeRefreshTokenFamilyTx(ctx, tx, existing.FamilyID)
	})
}
