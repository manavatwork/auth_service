package populate

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"auth_service/internal/audit"
	"auth_service/internal/config"
	"auth_service/internal/database"
	"auth_service/internal/identity"
	"auth_service/internal/routing"

	"github.com/google/uuid"
)

// SeedResult summarizes the changes applied by SeedFromConfig.
type SeedResult struct {
	PermissionsUpserted int
	RolesUpserted       int
}

// SeedFromConfig idempotently upserts permissions and roles/role-permissions from seed.json.
// If syncCatalog is true, all developer-registered routing.BusinessRoutes are also ensured in permissions.
func SeedFromConfig(
	ctx context.Context,
	store *database.Store,
	seedCfg *config.SeedConfig,
	syncCatalog bool,
) (*SeedResult, error) {
	result := &SeedResult{}

	// Validate permissions from seedCfg against route rules (no catch-all, valid method, etc.)
	seedRoutes := make([]routing.RouteDefinition, 0, len(seedCfg.Permissions))
	for _, p := range seedCfg.Permissions {
		seedRoutes = append(seedRoutes, routing.RouteDefinition{
			Method:  p.Method,
			Pattern: p.RoutePattern,
		})
	}
	if err := routing.ValidateCatalog(seedRoutes); err != nil {
		return nil, fmt.Errorf("invalid seed permissions: %w", err)
	}

	err := store.WithTx(ctx, func(tx *sql.Tx) error {
		permByKey := make(map[identity.PermissionKey]uuid.UUID)

		if syncCatalog {
			for _, rt := range routing.BusinessRoutes {
				p, err := store.UpsertPermissionTx(ctx, tx, rt.Method, rt.Pattern)
				if err != nil {
					return fmt.Errorf("upsert catalog permission %s: %w", rt.PermissionKey(), err)
				}
				permByKey[p.Key()] = p.ID
				result.PermissionsUpserted++
			}
		}

		for _, sp := range seedCfg.Permissions {
			p, err := store.UpsertPermissionTx(ctx, tx, sp.Method, sp.RoutePattern)
			if err != nil {
				return fmt.Errorf("upsert seed permission %s:%s: %w", sp.Method, sp.RoutePattern, err)
			}
			if _, existed := permByKey[p.Key()]; !existed {
				result.PermissionsUpserted++
			}
			permByKey[p.Key()] = p.ID
		}

		// Also load any pre-existing DB permissions so seed roles can reference them.
		rows, err := tx.QueryContext(ctx, `SELECT id, method, route_pattern FROM permissions`)
		if err != nil {
			return fmt.Errorf("query existing permissions: %w", err)
		}
		for rows.Next() {
			var id uuid.UUID
			var method, pattern string
			if err := rows.Scan(&id, &method, &pattern); err != nil {
				rows.Close()
				return err
			}
			permByKey[identity.NewPermissionKey(method, pattern)] = id
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return err
		}
		rows.Close()

		for _, sr := range seedCfg.Roles {
			if strings.EqualFold(sr.Name, identity.ReservedAdminRoleName) {
				return fmt.Errorf("seed role %q: %w", sr.Name, database.ErrSystemRole)
			}
			role, err := store.UpsertRoleTx(ctx, tx, sr.Name)
			if err != nil {
				return fmt.Errorf("upsert role %q: %w", sr.Name, err)
			}

			permIDs := make([]uuid.UUID, 0, len(sr.Permissions))
			for _, keyStr := range sr.Permissions {
				method, pattern, err := identity.ParsePermissionKey(keyStr)
				if err != nil {
					return fmt.Errorf("role %q: %w", sr.Name, err)
				}
				key := identity.NewPermissionKey(method, pattern)
				pid, ok := permByKey[key]
				if !ok {
					return fmt.Errorf("role %q references unknown permission %q", sr.Name, key)
				}
				permIDs = append(permIDs, pid)
			}

			if err := store.ReplaceRolePermissionsTx(ctx, tx, role.ID, permIDs); err != nil {
				return fmt.Errorf("assign permissions to role %q: %w", sr.Name, err)
			}
			result.RolesUpserted++
		}

		return audit.Record(ctx, tx, audit.Event{
			Action:     "cli.seed",
			TargetType: "system",
			TargetID:   "seed",
			NewValue: map[string]any{
				"permissions_upserted": result.PermissionsUpserted,
				"roles_upserted":       result.RolesUpserted,
			},
		})
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}
