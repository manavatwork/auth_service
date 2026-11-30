package database

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"auth_service/internal/identity"

	"github.com/google/uuid"
)

// MatrixUserRow is a compact projection used to construct the in-memory 2D matrix.
type MatrixUserRow struct {
	UserID  uuid.UUID
	Status  identity.UserStatus
	RoleID  *uuid.UUID
	IsAdmin bool
}

// RolePermissionEdge maps a role to a permission.
type RolePermissionEdge struct {
	RoleID       uuid.UUID
	PermissionID uuid.UUID
}

// AuthMatrixSnapshot holds a consistent read of all data needed to build the 2D matrix.
type AuthMatrixSnapshot struct {
	Users           []MatrixUserRow
	Permissions     []identity.Permission
	RolePermissions []RolePermissionEdge
}

// LoadAuthMatrixSnapshot loads users, permissions, and role-permission edges inside a read-only transaction.
func (s *Store) LoadAuthMatrixSnapshot(ctx context.Context) (*AuthMatrixSnapshot, error) {
	tx, err := s.DB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, fmt.Errorf("begin matrix snapshot tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	snap := &AuthMatrixSnapshot{}

	// 1. Load users with admin flag derived from their assigned role's is_system flag.
	userRows, err := tx.QueryContext(ctx, `
		SELECT u.id, u.status, u.role_id, COALESCE(r.is_system, FALSE)
		FROM users u
		LEFT JOIN roles r ON r.id = u.role_id
		ORDER BY u.created_at, u.id
	`)
	if err != nil {
		return nil, fmt.Errorf("load matrix users: %w", err)
	}
	for userRows.Next() {
		var row MatrixUserRow
		var roleID uuid.NullUUID
		if err := userRows.Scan(&row.UserID, &row.Status, &roleID, &row.IsAdmin); err != nil {
			userRows.Close()
			return nil, fmt.Errorf("scan matrix user: %w", err)
		}
		if roleID.Valid {
			id := roleID.UUID
			row.RoleID = &id
		}
		snap.Users = append(snap.Users, row)
	}
	if err := userRows.Err(); err != nil {
		userRows.Close()
		return nil, err
	}
	userRows.Close()

	// 2. Load permissions.
	permRows, err := tx.QueryContext(ctx, `
		SELECT id, method, route_pattern, created_at
		FROM permissions
		ORDER BY route_pattern, method
	`)
	if err != nil {
		return nil, fmt.Errorf("load matrix permissions: %w", err)
	}
	for permRows.Next() {
		var p identity.Permission
		if err := permRows.Scan(&p.ID, &p.Method, &p.RoutePattern, &p.CreatedAt); err != nil {
			permRows.Close()
			return nil, fmt.Errorf("scan matrix permission: %w", err)
		}
		snap.Permissions = append(snap.Permissions, p)
	}
	if err := permRows.Err(); err != nil {
		permRows.Close()
		return nil, err
	}
	permRows.Close()

	// 3. Load role-permission edges.
	rpRows, err := tx.QueryContext(ctx, `SELECT role_id, permission_id FROM role_permissions`)
	if err != nil {
		return nil, fmt.Errorf("load matrix role_permissions: %w", err)
	}
	for rpRows.Next() {
		var edge RolePermissionEdge
		if err := rpRows.Scan(&edge.RoleID, &edge.PermissionID); err != nil {
			rpRows.Close()
			return nil, fmt.Errorf("scan matrix role_permission: %w", err)
		}
		snap.RolePermissions = append(snap.RolePermissions, edge)
	}
	if err := rpRows.Err(); err != nil {
		rpRows.Close()
		return nil, err
	}
	rpRows.Close()

	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit matrix snapshot tx: %w", err)
	}
	return snap, nil
}

// --- Users & Credentials ---

func (s *Store) CreateUserWithCredentialTx(
	ctx context.Context,
	tx *sql.Tx,
	user *identity.User,
	cred *identity.LocalCredential,
) error {
	now := time.Now().UTC()
	if user.ID == uuid.Nil {
		user.ID = uuid.New()
	}
	if user.Status == "" {
		user.Status = identity.UserStatusActive
	}
	user.CreatedAt = now
	user.UpdatedAt = now

	_, err := tx.ExecContext(ctx, `
		INSERT INTO users (id, username, status, role_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6)
	`, user.ID, user.Username, user.Status, user.RoleID, user.CreatedAt, user.UpdatedAt)
	if err != nil {
		return mapPgError(err)
	}

	cred.UserID = user.ID
	cred.CreatedAt = now
	cred.UpdatedAt = now
	_, err = tx.ExecContext(ctx, `
		INSERT INTO local_credentials (user_id, password_hash, salt, memory_cost, iterations, parallelism, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, cred.UserID, cred.PasswordHash, cred.Salt, cred.MemoryCost, cred.Iterations, cred.Parallelism, cred.CreatedAt, cred.UpdatedAt)
	return mapPgError(err)
}

func (s *Store) GetUserByID(ctx context.Context, id uuid.UUID) (*identity.User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `
		SELECT u.id, u.username, u.status, u.role_id, r.name, COALESCE(r.is_system, FALSE), u.created_at, u.updated_at
		FROM users u
		LEFT JOIN roles r ON r.id = u.role_id
		WHERE u.id = $1
	`, id))
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (*identity.User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `
		SELECT u.id, u.username, u.status, u.role_id, r.name, COALESCE(r.is_system, FALSE), u.created_at, u.updated_at
		FROM users u
		LEFT JOIN roles r ON r.id = u.role_id
		WHERE u.username = $1
	`, username))
}

func (s *Store) GetSystemAdmin(ctx context.Context) (*identity.User, error) {
	return scanUser(s.DB.QueryRowContext(ctx, `
		SELECT u.id, u.username, u.status, u.role_id, r.name, r.is_system, u.created_at, u.updated_at
		FROM users u
		JOIN roles r ON r.id = u.role_id
		WHERE r.is_system = TRUE
		LIMIT 1
	`))
}

func (s *Store) ListUsers(ctx context.Context) ([]identity.User, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT u.id, u.username, u.status, u.role_id, r.name, COALESCE(r.is_system, FALSE), u.created_at, u.updated_at
		FROM users u
		LEFT JOIN roles r ON r.id = u.role_id
		ORDER BY u.created_at, u.username
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []identity.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, *u)
	}
	return users, rows.Err()
}

func (s *Store) UpdateUserTx(ctx context.Context, tx *sql.Tx, id uuid.UUID, username *string, status *identity.UserStatus) (*identity.User, error) {
	now := time.Now().UTC()
	if username != nil {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET username = $1, updated_at = $2 WHERE id = $3`, *username, now, id); err != nil {
			return nil, mapPgError(err)
		}
	}
	if status != nil {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET status = $1, updated_at = $2 WHERE id = $3`, *status, now, id); err != nil {
			return nil, mapPgError(err)
		}
	}
	return scanUser(tx.QueryRowContext(ctx, `
		SELECT u.id, u.username, u.status, u.role_id, r.name, COALESCE(r.is_system, FALSE), u.created_at, u.updated_at
		FROM users u
		LEFT JOIN roles r ON r.id = u.role_id
		WHERE u.id = $1
	`, id))
}

func (s *Store) SetUserRoleTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID, roleID *uuid.UUID) (*identity.User, error) {
	now := time.Now().UTC()
	res, err := tx.ExecContext(ctx, `UPDATE users SET role_id = $1, updated_at = $2 WHERE id = $3`, roleID, now, userID)
	if err != nil {
		return nil, mapPgError(err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return nil, ErrNotFound
	}
	return scanUser(tx.QueryRowContext(ctx, `
		SELECT u.id, u.username, u.status, u.role_id, r.name, COALESCE(r.is_system, FALSE), u.created_at, u.updated_at
		FROM users u
		LEFT JOIN roles r ON r.id = u.role_id
		WHERE u.id = $1
	`, userID))
}

func (s *Store) GetLocalCredentialByUserID(ctx context.Context, userID uuid.UUID) (*identity.LocalCredential, error) {
	var c identity.LocalCredential
	err := s.DB.QueryRowContext(ctx, `
		SELECT user_id, password_hash, salt, memory_cost, iterations, parallelism, created_at, updated_at
		FROM local_credentials
		WHERE user_id = $1
	`, userID).Scan(&c.UserID, &c.PasswordHash, &c.Salt, &c.MemoryCost, &c.Iterations, &c.Parallelism, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		return nil, mapPgError(err)
	}
	return &c, nil
}

func (s *Store) UpdateLocalCredentialTx(ctx context.Context, tx *sql.Tx, cred *identity.LocalCredential) error {
	now := time.Now().UTC()
	res, err := tx.ExecContext(ctx, `
		UPDATE local_credentials
		SET password_hash = $1, salt = $2, memory_cost = $3, iterations = $4, parallelism = $5, updated_at = $6
		WHERE user_id = $7
	`, cred.PasswordHash, cred.Salt, cred.MemoryCost, cred.Iterations, cred.Parallelism, now, cred.UserID)
	if err != nil {
		return mapPgError(err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanUser(rs rowScanner) (*identity.User, error) {
	var u identity.User
	var roleID uuid.NullUUID
	var roleName sql.NullString
	err := rs.Scan(&u.ID, &u.Username, &u.Status, &roleID, &roleName, &u.IsAdmin, &u.CreatedAt, &u.UpdatedAt)
	if err != nil {
		return nil, mapPgError(err)
	}
	if roleID.Valid {
		id := roleID.UUID
		u.RoleID = &id
	}
	if roleName.Valid {
		name := roleName.String
		u.RoleName = &name
	}
	return &u, nil
}

// --- Roles & Permissions ---

func (s *Store) EnsureSystemAdminRoleTx(ctx context.Context, tx *sql.Tx) (*identity.Role, error) {
	var r identity.Role
	err := tx.QueryRowContext(ctx, `
		SELECT id, name, is_system, created_at, updated_at
		FROM roles
		WHERE is_system = TRUE
		LIMIT 1
	`).Scan(&r.ID, &r.Name, &r.IsSystem, &r.CreatedAt, &r.UpdatedAt)
	if err == nil {
		return &r, nil
	}
	if err != sql.ErrNoRows {
		return nil, err
	}

	now := time.Now().UTC()
	r = identity.Role{
		ID:        uuid.New(),
		Name:      identity.ReservedAdminRoleName,
		IsSystem:  true,
		CreatedAt: now,
		UpdatedAt: now,
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO roles (id, name, is_system, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5)
	`, r.ID, r.Name, r.IsSystem, r.CreatedAt, r.UpdatedAt)
	if err != nil {
		return nil, mapPgError(err)
	}
	return &r, nil
}

func (s *Store) CreateRoleTx(ctx context.Context, tx *sql.Tx, name string) (*identity.Role, error) {
	now := time.Now().UTC()
	r := &identity.Role{
		ID:        uuid.New(),
		Name:      name,
		IsSystem:  false,
		CreatedAt: now,
		UpdatedAt: now,
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO roles (id, name, is_system, created_at, updated_at)
		VALUES ($1, $2, FALSE, $3, $4)
	`, r.ID, r.Name, r.CreatedAt, r.UpdatedAt)
	if err != nil {
		return nil, mapPgError(err)
	}
	return r, nil
}

func (s *Store) UpsertRoleTx(ctx context.Context, tx *sql.Tx, name string) (*identity.Role, error) {
	var r identity.Role
	err := tx.QueryRowContext(ctx, `
		SELECT id, name, is_system, created_at, updated_at
		FROM roles
		WHERE name = $1
	`, name).Scan(&r.ID, &r.Name, &r.IsSystem, &r.CreatedAt, &r.UpdatedAt)
	if err == nil {
		if r.IsSystem {
			return nil, ErrSystemRole
		}
		return &r, nil
	}
	if err != sql.ErrNoRows {
		return nil, err
	}
	return s.CreateRoleTx(ctx, tx, name)
}

func (s *Store) GetRoleByID(ctx context.Context, id uuid.UUID) (*identity.Role, error) {
	var r identity.Role
	err := s.DB.QueryRowContext(ctx, `
		SELECT id, name, is_system, created_at, updated_at
		FROM roles
		WHERE id = $1
	`, id).Scan(&r.ID, &r.Name, &r.IsSystem, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, mapPgError(err)
	}
	perms, err := s.GetPermissionsByRoleID(ctx, r.ID)
	if err != nil {
		return nil, err
	}
	r.Permissions = perms
	return &r, nil
}

func (s *Store) ListRoles(ctx context.Context) ([]identity.Role, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, name, is_system, created_at, updated_at
		FROM roles
		ORDER BY is_system DESC, name
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roles []identity.Role
	for rows.Next() {
		var r identity.Role
		if err := rows.Scan(&r.ID, &r.Name, &r.IsSystem, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		roles = append(roles, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range roles {
		perms, err := s.GetPermissionsByRoleID(ctx, roles[i].ID)
		if err != nil {
			return nil, err
		}
		roles[i].Permissions = perms
	}
	return roles, nil
}

func (s *Store) RenameRoleTx(ctx context.Context, tx *sql.Tx, id uuid.UUID, newName string) (*identity.Role, error) {
	now := time.Now().UTC()
	var r identity.Role
	err := tx.QueryRowContext(ctx, `
		UPDATE roles SET name = $1, updated_at = $2
		WHERE id = $3 AND is_system = FALSE
		RETURNING id, name, is_system, created_at, updated_at
	`, newName, now, id).Scan(&r.ID, &r.Name, &r.IsSystem, &r.CreatedAt, &r.UpdatedAt)
	if err != nil {
		return nil, mapPgError(err)
	}
	return &r, nil
}

func (s *Store) UpsertPermissionTx(ctx context.Context, tx *sql.Tx, method, routePattern string) (*identity.Permission, error) {
	now := time.Now().UTC()
	var p identity.Permission
	err := tx.QueryRowContext(ctx, `
		INSERT INTO permissions (id, method, route_pattern, created_at)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (method, route_pattern)
		DO UPDATE SET method = EXCLUDED.method
		RETURNING id, method, route_pattern, created_at
	`, uuid.New(), method, routePattern, now).Scan(&p.ID, &p.Method, &p.RoutePattern, &p.CreatedAt)
	if err != nil {
		return nil, mapPgError(err)
	}
	return &p, nil
}

func (s *Store) ListPermissions(ctx context.Context) ([]identity.Permission, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT id, method, route_pattern, created_at
		FROM permissions
		ORDER BY route_pattern, method
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var perms []identity.Permission
	for rows.Next() {
		var p identity.Permission
		if err := rows.Scan(&p.ID, &p.Method, &p.RoutePattern, &p.CreatedAt); err != nil {
			return nil, err
		}
		perms = append(perms, p)
	}
	return perms, rows.Err()
}

func (s *Store) GetPermissionsByRoleID(ctx context.Context, roleID uuid.UUID) ([]identity.Permission, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT p.id, p.method, p.route_pattern, p.created_at
		FROM permissions p
		JOIN role_permissions rp ON rp.permission_id = p.id
		WHERE rp.role_id = $1
		ORDER BY p.route_pattern, p.method
	`, roleID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var perms []identity.Permission
	for rows.Next() {
		var p identity.Permission
		if err := rows.Scan(&p.ID, &p.Method, &p.RoutePattern, &p.CreatedAt); err != nil {
			return nil, err
		}
		perms = append(perms, p)
	}
	return perms, rows.Err()
}

func (s *Store) ReplaceRolePermissionsTx(ctx context.Context, tx *sql.Tx, roleID uuid.UUID, permissionIDs []uuid.UUID) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id = $1`, roleID); err != nil {
		return err
	}
	seen := make(map[uuid.UUID]struct{}, len(permissionIDs))
	for _, pid := range permissionIDs {
		if _, dup := seen[pid]; dup {
			continue
		}
		seen[pid] = struct{}{}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO role_permissions (role_id, permission_id)
			VALUES ($1, $2)
		`, roleID, pid); err != nil {
			return mapPgError(err)
		}
	}
	return nil
}

// --- Refresh Tokens ---

func (s *Store) CreateRefreshTokenTx(ctx context.Context, tx *sql.Tx, rt *identity.RefreshToken) error {
	if rt.ID == uuid.Nil {
		rt.ID = uuid.New()
	}
	if rt.CreatedAt.IsZero() {
		rt.CreatedAt = time.Now().UTC()
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO refresh_tokens (id, user_id, token_hash, family_id, expires_at, revoked_at, replaced_by, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
	`, rt.ID, rt.UserID, rt.TokenHash, rt.FamilyID, rt.ExpiresAt, rt.RevokedAt, rt.ReplacedBy, rt.CreatedAt)
	return mapPgError(err)
}

func (s *Store) GetRefreshTokenByHashForUpdateTx(ctx context.Context, tx *sql.Tx, tokenHash string) (*identity.RefreshToken, error) {
	var rt identity.RefreshToken
	var revokedAt sql.NullTime
	var replacedBy uuid.NullUUID
	err := tx.QueryRowContext(ctx, `
		SELECT id, user_id, token_hash, family_id, expires_at, revoked_at, replaced_by, created_at
		FROM refresh_tokens
		WHERE token_hash = $1
		FOR UPDATE
	`, tokenHash).Scan(&rt.ID, &rt.UserID, &rt.TokenHash, &rt.FamilyID, &rt.ExpiresAt, &revokedAt, &replacedBy, &rt.CreatedAt)
	if err != nil {
		return nil, mapPgError(err)
	}
	if revokedAt.Valid {
		t := revokedAt.Time
		rt.RevokedAt = &t
	}
	if replacedBy.Valid {
		id := replacedBy.UUID
		rt.ReplacedBy = &id
	}
	return &rt, nil
}

func (s *Store) MarkRefreshTokenRotatedTx(ctx context.Context, tx *sql.Tx, oldID, newID uuid.UUID) error {
	now := time.Now().UTC()
	_, err := tx.ExecContext(ctx, `
		UPDATE refresh_tokens
		SET revoked_at = $1, replaced_by = $2
		WHERE id = $3
	`, now, newID, oldID)
	return err
}

func (s *Store) RevokeRefreshTokenFamilyTx(ctx context.Context, tx *sql.Tx, familyID uuid.UUID) error {
	now := time.Now().UTC()
	_, err := tx.ExecContext(ctx, `
		UPDATE refresh_tokens
		SET revoked_at = COALESCE(revoked_at, $1)
		WHERE family_id = $2
	`, now, familyID)
	return err
}

func (s *Store) RevokeAllUserRefreshTokensTx(ctx context.Context, tx *sql.Tx, userID uuid.UUID) error {
	now := time.Now().UTC()
	_, err := tx.ExecContext(ctx, `
		UPDATE refresh_tokens
		SET revoked_at = COALESCE(revoked_at, $1)
		WHERE user_id = $2
	`, now, userID)
	return err
}
