package authorization

import (
	"context"
	"database/sql"
	"fmt"
	"sync"

	"auth_service/internal/database"
	"auth_service/internal/identity"

	"github.com/google/uuid"
)

// Decision represents the fine-grained outcome of a matrix lookup.
type Decision int

const (
	DecisionAllowed Decision = iota
	DecisionCacheUnavailable
	DecisionUnknownUser
	DecisionDisabledUser
	DecisionNoRole
	DecisionForbidden
)

// AuthCache holds the in-memory 2D user-permission boolean matrix protected by an RWMutex.
type AuthCache struct {
	mu sync.RWMutex

	ready           bool
	matrix          [][]bool
	userIndex       map[uuid.UUID]int
	permissionIndex map[identity.PermissionKey]int
	userStatus      []bool
	userHasRole     []bool
	userIsAdmin     []bool
}

// NewAuthCache creates an initially unready AuthCache.
func NewAuthCache() *AuthCache {
	return &AuthCache{
		userIndex:       make(map[uuid.UUID]int),
		permissionIndex: make(map[identity.PermissionKey]int),
	}
}

// LoadFromStore fetches a consistent database snapshot and builds the 2D matrix.
func (c *AuthCache) LoadFromStore(ctx context.Context, store *database.Store) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reloadLocked(ctx, store)
}

// MutateAndReload acquires the exclusive cache lock, commits mutateFn in a DB transaction,
// and rebuilds the entire 2D matrix before releasing the lock.
// If rebuilding fails after DB commit, the cache is marked unavailable (fail-closed).
func (c *AuthCache) MutateAndReload(
	ctx context.Context,
	store *database.Store,
	mutateFn func(tx *sql.Tx) error,
) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := store.WithTx(ctx, mutateFn); err != nil {
		return err
	}

	if err := c.reloadLocked(ctx, store); err != nil {
		c.ready = false
		return fmt.Errorf("reload authorization matrix after commit (cache marked unavailable): %w", err)
	}
	return nil
}

func (c *AuthCache) reloadLocked(ctx context.Context, store *database.Store) error {
	snap, err := store.LoadAuthMatrixSnapshot(ctx)
	if err != nil {
		return err
	}
	c.buildFromSnapshotLocked(snap)
	return nil
}

func (c *AuthCache) buildFromSnapshotLocked(snap *database.AuthMatrixSnapshot) {
	numUsers := len(snap.Users)
	numPerms := len(snap.Permissions)

	permIdx := make(map[identity.PermissionKey]int, numPerms)
	permIDToCol := make(map[uuid.UUID]int, numPerms)
	for col, p := range snap.Permissions {
		permIdx[p.Key()] = col
		permIDToCol[p.ID] = col
	}

	roleCols := make(map[uuid.UUID][]int)
	for _, edge := range snap.RolePermissions {
		if col, ok := permIDToCol[edge.PermissionID]; ok {
			roleCols[edge.RoleID] = append(roleCols[edge.RoleID], col)
		}
	}

	userIdx := make(map[uuid.UUID]int, numUsers)
	userStatus := make([]bool, numUsers)
	userHasRole := make([]bool, numUsers)
	userIsAdmin := make([]bool, numUsers)
	matrix := make([][]bool, numUsers)

	for row, u := range snap.Users {
		userIdx[u.UserID] = row
		userStatus[row] = (u.Status == identity.UserStatusActive)
		userHasRole[row] = (u.RoleID != nil)
		userIsAdmin[row] = u.IsAdmin

		rowSlice := make([]bool, numPerms)
		if u.RoleID != nil {
			for _, col := range roleCols[*u.RoleID] {
				rowSlice[col] = true
			}
		}
		matrix[row] = rowSlice
	}

	c.matrix = matrix
	c.userIndex = userIdx
	c.permissionIndex = permIdx
	c.userStatus = userStatus
	c.userHasRole = userHasRole
	c.userIsAdmin = userIsAdmin
	c.ready = true
}

// IsReady reports whether the authorization cache is loaded and available.
func (c *AuthCache) IsReady() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ready
}

// MarkUnavailable forces the cache into fail-closed state (primarily for testing).
func (c *AuthCache) MarkUnavailable() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ready = false
}

// PermissionIndex resolves a PermissionKey to its column index in the matrix.
func (c *AuthCache) PermissionIndex(key identity.PermissionKey) (int, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	idx, ok := c.permissionIndex[key]
	return idx, ok
}

// CheckPermission performs an O(1) authorization lookup for (userID, permKey).
// Uses permKey rather than raw index so reloads that change column order stay 100% consistent.
func (c *AuthCache) CheckPermissionByKey(userID uuid.UUID, key identity.PermissionKey) Decision {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if !c.ready {
		return DecisionCacheUnavailable
	}
	row, exists := c.userIndex[userID]
	if !exists {
		return DecisionUnknownUser
	}
	if !c.userStatus[row] {
		return DecisionDisabledUser
	}
	if !c.userHasRole[row] {
		return DecisionNoRole
	}
	col, ok := c.permissionIndex[key]
	if !ok || col < 0 || col >= len(c.matrix[row]) {
		return DecisionForbidden
	}
	if !c.matrix[row][col] {
		return DecisionForbidden
	}
	return DecisionAllowed
}

// HasPermission performs a direct O(1) lookup by pre-resolved column index.
func (c *AuthCache) HasPermission(userID uuid.UUID, permissionIdx int) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if !c.ready {
		return false
	}
	row, exists := c.userIndex[userID]
	if !exists || !c.userStatus[row] || !c.userHasRole[row] {
		return false
	}
	if permissionIdx < 0 || permissionIdx >= len(c.matrix[row]) {
		return false
	}
	return c.matrix[row][permissionIdx]
}

// CheckSystemAdmin verifies that userID exists, is ACTIVE, and holds the reserved system admin role.
func (c *AuthCache) CheckSystemAdmin(userID uuid.UUID) Decision {
	c.mu.RLock()
	defer c.mu.RUnlock()

	if !c.ready {
		return DecisionCacheUnavailable
	}
	row, exists := c.userIndex[userID]
	if !exists {
		return DecisionUnknownUser
	}
	if !c.userStatus[row] {
		return DecisionDisabledUser
	}
	if !c.userIsAdmin[row] {
		return DecisionForbidden
	}
	return DecisionAllowed
}

// Stats returns the current matrix dimensions (users, permissions) for startup logging.
func (c *AuthCache) Stats() (users int, permissions int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.userIndex), len(c.permissionIndex)
}
