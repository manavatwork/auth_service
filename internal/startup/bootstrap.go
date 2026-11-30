package startup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"auth_service/internal/audit"
	"auth_service/internal/authentication"
	"auth_service/internal/database"
	"auth_service/internal/identity"

	"github.com/google/uuid"
)

// BootstrapAdmin creates the single reserved administrator account and system admin role.
// Refuses to run if a system administrator already exists.
func BootstrapAdmin(
	ctx context.Context,
	store *database.Store,
	hasher *authentication.PasswordHasher,
	username, password string,
) (*identity.User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, fmt.Errorf("admin username is required")
	}

	if existing, err := store.GetSystemAdmin(ctx); err == nil && existing != nil {
		return nil, database.ErrAdminExists
	} else if err != nil && !errors.Is(err, database.ErrNotFound) {
		return nil, fmt.Errorf("check existing admin: %w", err)
	}

	cred, err := hasher.Hash(ctx, password)
	if err != nil {
		return nil, err
	}

	var adminUser *identity.User
	err = store.WithTx(ctx, func(tx *sql.Tx) error {
		role, err := store.EnsureSystemAdminRoleTx(ctx, tx)
		if err != nil {
			return fmt.Errorf("ensure system admin role: %w", err)
		}

		roleID := role.ID
		u := &identity.User{
			ID:       uuid.New(),
			Username: username,
			Status:   identity.UserStatusActive,
			RoleID:   &roleID,
			RoleName: &role.Name,
			IsAdmin:  true,
		}
		if err := store.CreateUserWithCredentialTx(ctx, tx, u, cred); err != nil {
			return fmt.Errorf("create admin user: %w", err)
		}
		adminUser = u

		return audit.Record(ctx, tx, audit.Event{
			ActorID:    &u.ID,
			Action:     "cli.bootstrap_admin",
			TargetType: "user",
			TargetID:   u.ID.String(),
			NewValue:   map[string]any{"username": u.Username, "role": role.Name},
		})
	})
	if err != nil {
		return nil, err
	}
	return adminUser, nil
}

// ResetAdminPassword resets the reserved administrator's password and revokes all their refresh tokens.
func ResetAdminPassword(
	ctx context.Context,
	store *database.Store,
	hasher *authentication.PasswordHasher,
	newPassword string,
) (*identity.User, error) {
	adminUser, err := store.GetSystemAdmin(ctx)
	if err != nil {
		return nil, fmt.Errorf("find system administrator: %w", err)
	}

	cred, err := hasher.Hash(ctx, newPassword)
	if err != nil {
		return nil, err
	}
	cred.UserID = adminUser.ID

	err = store.WithTx(ctx, func(tx *sql.Tx) error {
		if err := store.UpdateLocalCredentialTx(ctx, tx, cred); err != nil {
			return err
		}
		if err := store.RevokeAllUserRefreshTokensTx(ctx, tx, adminUser.ID); err != nil {
			return err
		}
		return audit.Record(ctx, tx, audit.Event{
			ActorID:    &adminUser.ID,
			Action:     "cli.reset_admin_password",
			TargetType: "user",
			TargetID:   adminUser.ID.String(),
		})
	})
	if err != nil {
		return nil, err
	}
	return adminUser, nil
}
