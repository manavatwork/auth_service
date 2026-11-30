package identity

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ReservedAdminRoleName is the single system-reserved administrator role name.
const ReservedAdminRoleName = "admin"

// UserStatus represents the lifecycle state of a user.
type UserStatus string

const (
	UserStatusActive   UserStatus = "ACTIVE"
	UserStatusDisabled UserStatus = "DISABLED"
)

func (s UserStatus) Valid() bool {
	return s == UserStatusActive || s == UserStatusDisabled
}

// PermissionKey uniquely identifies a route permission as "METHOD:/route/pattern".
type PermissionKey string

// NewPermissionKey constructs a canonical PermissionKey.
func NewPermissionKey(method, routePattern string) PermissionKey {
	return PermissionKey(strings.ToUpper(strings.TrimSpace(method)) + ":" + strings.TrimSpace(routePattern))
}

// ParsePermissionKey splits "METHOD:/route/pattern" into method and route pattern.
func ParsePermissionKey(key string) (string, string, error) {
	parts := strings.SplitN(strings.TrimSpace(key), ":", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || !strings.HasPrefix(parts[1], "/") {
		return "", "", fmt.Errorf("invalid permission key %q: expected METHOD:/path", key)
	}
	return strings.ToUpper(strings.TrimSpace(parts[0])), strings.TrimSpace(parts[1]), nil
}

// User represents an internal user identity.
type User struct {
	ID        uuid.UUID  `json:"id"`
	Username  string     `json:"username"`
	Status    UserStatus `json:"status"`
	RoleID    *uuid.UUID `json:"role_id"`
	RoleName  *string    `json:"role_name,omitempty"`
	IsAdmin   bool       `json:"is_admin"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// LocalCredential stores Argon2id parameters and hash for local password auth.
type LocalCredential struct {
	UserID       uuid.UUID
	PasswordHash []byte
	Salt         []byte
	MemoryCost   uint32
	Iterations   uint32
	Parallelism  uint8
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// Role represents a named role that holds a set of permissions.
type Role struct {
	ID          uuid.UUID    `json:"id"`
	Name        string       `json:"name"`
	IsSystem    bool         `json:"is_system"`
	Permissions []Permission `json:"permissions,omitempty"`
	CreatedAt   time.Time    `json:"created_at"`
	UpdatedAt   time.Time    `json:"updated_at"`
}

// Permission represents a unique (method, route_pattern) business endpoint permission.
type Permission struct {
	ID           uuid.UUID `json:"id"`
	Method       string    `json:"method"`
	RoutePattern string    `json:"route_pattern"`
	CreatedAt    time.Time `json:"created_at"`
}

func (p Permission) Key() PermissionKey {
	return NewPermissionKey(p.Method, p.RoutePattern)
}

// RefreshToken represents a persisted, rotatable opaque refresh token record.
type RefreshToken struct {
	ID         uuid.UUID
	UserID     uuid.UUID
	TokenHash  string
	FamilyID   uuid.UUID
	ExpiresAt  time.Time
	RevokedAt  *time.Time
	ReplacedBy *uuid.UUID
	CreatedAt  time.Time
}

// AuthProvider is the extension boundary allowing future OIDC/SSO providers
// (Google, Microsoft Entra) to resolve into the same internal User model.
type AuthProvider interface {
	Name() string
	Authenticate(ctx context.Context, payload any) (*User, error)
}
