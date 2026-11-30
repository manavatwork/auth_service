package admin

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"auth_service/internal/audit"
	"auth_service/internal/authentication"
	"auth_service/internal/database"
	"auth_service/internal/identity"

	"github.com/google/uuid"
)

type createRoleRequest struct {
	Name string `json:"name"`
}

type updateRoleRequest struct {
	Name string `json:"name"`
}

type setRolePermissionsRequest struct {
	PermissionIDs []uuid.UUID `json:"permission_ids"`
}

// HandleCreateRole handles POST /auth_service/v1/admin/roles.
func (h *Handler) HandleCreateRole(w http.ResponseWriter, r *http.Request) {
	actorID, _ := authentication.UserIDFromContext(r.Context())

	var req createRoleRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeJSONError(w, http.StatusBadRequest, "role name is required")
		return
	}
	if strings.EqualFold(req.Name, identity.ReservedAdminRoleName) {
		writeJSONError(w, http.StatusForbidden, "cannot create role with reserved administrator name")
		return
	}

	var created *identity.Role
	err := h.cache.MutateAndReload(r.Context(), h.store, func(tx *sql.Tx) error {
		role, err := h.store.CreateRoleTx(r.Context(), tx, req.Name)
		if err != nil {
			return err
		}
		created = role
		return audit.Record(r.Context(), tx, audit.Event{
			ActorID:    &actorID,
			Action:     "admin.role.create",
			TargetType: "role",
			TargetID:   role.ID.String(),
			NewValue:   map[string]any{"name": role.Name},
		})
	})
	if err != nil {
		if errors.Is(err, database.ErrConflict) {
			writeJSONError(w, http.StatusConflict, "role name already exists")
			return
		}
		h.log.Error("create role failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusCreated, created)
}

// HandleListRoles handles GET /auth_service/v1/admin/roles.
func (h *Handler) HandleListRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := h.store.ListRoles(r.Context())
	if err != nil {
		h.log.Error("list roles failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if roles == nil {
		roles = []identity.Role{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"roles": roles})
}

// HandleUpdateRole handles PATCH /auth_service/v1/admin/roles/{id}.
func (h *Handler) HandleUpdateRole(w http.ResponseWriter, r *http.Request) {
	actorID, _ := authentication.UserIDFromContext(r.Context())

	roleID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid role id")
		return
	}

	var req updateRoleRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		writeJSONError(w, http.StatusBadRequest, "role name is required")
		return
	}
	if strings.EqualFold(req.Name, identity.ReservedAdminRoleName) {
		writeJSONError(w, http.StatusForbidden, "cannot rename role to reserved administrator name")
		return
	}

	existing, err := h.store.GetRoleByID(r.Context(), roleID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "role not found")
			return
		}
		h.log.Error("get role for update failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if existing.IsSystem {
		writeJSONError(w, http.StatusForbidden, "cannot modify reserved system role")
		return
	}

	var updated *identity.Role
	err = h.cache.MutateAndReload(r.Context(), h.store, func(tx *sql.Tx) error {
		role, err := h.store.RenameRoleTx(r.Context(), tx, roleID, req.Name)
		if err != nil {
			return err
		}
		updated = role
		return audit.Record(r.Context(), tx, audit.Event{
			ActorID:    &actorID,
			Action:     "admin.role.update",
			TargetType: "role",
			TargetID:   roleID.String(),
			OldValue:   map[string]any{"name": existing.Name},
			NewValue:   map[string]any{"name": role.Name},
		})
	})
	if err != nil {
		if errors.Is(err, database.ErrConflict) {
			writeJSONError(w, http.StatusConflict, "role name already exists")
			return
		}
		h.log.Error("update role failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusOK, updated)
}

// HandleSetRolePermissions handles PUT /auth_service/v1/admin/roles/{id}/permissions.
func (h *Handler) HandleSetRolePermissions(w http.ResponseWriter, r *http.Request) {
	actorID, _ := authentication.UserIDFromContext(r.Context())

	roleID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid role id")
		return
	}

	var req setRolePermissionsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<18)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	existing, err := h.store.GetRoleByID(r.Context(), roleID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "role not found")
			return
		}
		h.log.Error("get role for permissions update failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if existing.IsSystem {
		writeJSONError(w, http.StatusForbidden, "cannot modify permissions of reserved system role")
		return
	}

	// Validate all requested permission IDs exist in the developer-registered permissions table.
	allPerms, err := h.store.ListPermissions(r.Context())
	if err != nil {
		h.log.Error("list permissions failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	validPermSet := make(map[uuid.UUID]struct{}, len(allPerms))
	for _, p := range allPerms {
		validPermSet[p.ID] = struct{}{}
	}
	for _, pid := range req.PermissionIDs {
		if _, ok := validPermSet[pid]; !ok {
			writeJSONError(w, http.StatusBadRequest, "unknown permission_id: "+pid.String())
			return
		}
	}

	oldIDs := make([]uuid.UUID, 0, len(existing.Permissions))
	for _, p := range existing.Permissions {
		oldIDs = append(oldIDs, p.ID)
	}

	err = h.cache.MutateAndReload(r.Context(), h.store, func(tx *sql.Tx) error {
		if err := h.store.ReplaceRolePermissionsTx(r.Context(), tx, roleID, req.PermissionIDs); err != nil {
			return err
		}
		return audit.Record(r.Context(), tx, audit.Event{
			ActorID:    &actorID,
			Action:     "admin.role.set_permissions",
			TargetType: "role",
			TargetID:   roleID.String(),
			OldValue:   map[string]any{"permission_ids": oldIDs},
			NewValue:   map[string]any{"permission_ids": req.PermissionIDs},
		})
	})
	if err != nil {
		h.log.Error("set role permissions failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	updated, err := h.store.GetRoleByID(r.Context(), roleID)
	if err != nil {
		h.log.Error("reload role after permissions update failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, updated)
}
