package admin

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"auth_service/internal/audit"
	"auth_service/internal/authentication"
	"auth_service/internal/authorization"
	"auth_service/internal/database"
	"auth_service/internal/identity"
	"auth_service/internal/logger"

	"github.com/google/uuid"
)

// Handler serves /auth_service/v1/admin/* endpoints for the reserved administrator.
type Handler struct {
	store  *database.Store
	cache  *authorization.AuthCache
	hasher *authentication.PasswordHasher
	log    *logger.Logger
}

func NewHandler(
	store *database.Store,
	cache *authorization.AuthCache,
	hasher *authentication.PasswordHasher,
	log *logger.Logger,
) *Handler {
	return &Handler{
		store:  store,
		cache:  cache,
		hasher: hasher,
		log:    log,
	}
}

type createUserRequest struct {
	Username string     `json:"username"`
	Password string     `json:"password"`
	RoleID   *uuid.UUID `json:"role_id,omitempty"`
}

type updateUserRequest struct {
	Username *string              `json:"username,omitempty"`
	Status   *identity.UserStatus `json:"status,omitempty"`
}

type setUserRoleRequest struct {
	RoleID *uuid.UUID `json:"role_id"`
}

// HandleCreateUser handles POST /auth_service/v1/admin/users.
func (h *Handler) HandleCreateUser(w http.ResponseWriter, r *http.Request) {
	actorID, _ := authentication.UserIDFromContext(r.Context())

	var req createUserRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeJSONError(w, http.StatusBadRequest, "username and password are required")
		return
	}

	// Prevent assigning the reserved system admin role via HTTP.
	if req.RoleID != nil {
		role, err := h.store.GetRoleByID(r.Context(), *req.RoleID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeJSONError(w, http.StatusBadRequest, "role not found")
				return
			}
			h.log.Error("lookup role for user creation failed", "error", err)
			writeJSONError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if role.IsSystem {
			writeJSONError(w, http.StatusForbidden, "cannot assign reserved administrator role via HTTP")
			return
		}
	}

	cred, err := h.hasher.Hash(r.Context(), req.Password)
	if err != nil {
		if errors.Is(err, authentication.ErrWeakPassword) {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		h.log.Error("hash password failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	user := &identity.User{
		ID:       uuid.New(),
		Username: req.Username,
		Status:   identity.UserStatusActive,
		RoleID:   req.RoleID,
	}

	err = h.cache.MutateAndReload(r.Context(), h.store, func(tx *sql.Tx) error {
		if err := h.store.CreateUserWithCredentialTx(r.Context(), tx, user, cred); err != nil {
			return err
		}
		return audit.Record(r.Context(), tx, audit.Event{
			ActorID:    &actorID,
			Action:     "admin.user.create",
			TargetType: "user",
			TargetID:   user.ID.String(),
			NewValue:   map[string]any{"username": user.Username, "status": user.Status, "role_id": user.RoleID},
		})
	})
	if err != nil {
		if errors.Is(err, database.ErrConflict) {
			writeJSONError(w, http.StatusConflict, "username already exists")
			return
		}
		h.log.Error("create user failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusCreated, user)
}

// HandleListUsers handles GET /auth_service/v1/admin/users.
func (h *Handler) HandleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.store.ListUsers(r.Context())
	if err != nil {
		h.log.Error("list users failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if users == nil {
		users = []identity.User{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

// HandleGetUser handles GET /auth_service/v1/admin/users/{id}.
func (h *Handler) HandleGetUser(w http.ResponseWriter, r *http.Request) {
	userID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid user id")
		return
	}
	user, err := h.store.GetUserByID(r.Context(), userID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "user not found")
			return
		}
		h.log.Error("get user failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	writeJSON(w, http.StatusOK, user)
}

// HandleUpdateUser handles PATCH /auth_service/v1/admin/users/{id}.
func (h *Handler) HandleUpdateUser(w http.ResponseWriter, r *http.Request) {
	actorID, _ := authentication.UserIDFromContext(r.Context())

	userID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid user id")
		return
	}

	var req updateUserRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Username == nil && req.Status == nil {
		writeJSONError(w, http.StatusBadRequest, "nothing to update")
		return
	}
	if req.Username != nil {
		trimmed := strings.TrimSpace(*req.Username)
		if trimmed == "" {
			writeJSONError(w, http.StatusBadRequest, "username cannot be empty")
			return
		}
		req.Username = &trimmed
	}
	if req.Status != nil && !req.Status.Valid() {
		writeJSONError(w, http.StatusBadRequest, "status must be ACTIVE or DISABLED")
		return
	}

	existing, err := h.store.GetUserByID(r.Context(), userID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "user not found")
			return
		}
		h.log.Error("lookup user for update failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if existing.IsAdmin && req.Status != nil && *req.Status == identity.UserStatusDisabled {
		writeJSONError(w, http.StatusForbidden, "cannot disable the reserved administrator account")
		return
	}

	var updated *identity.User
	err = h.cache.MutateAndReload(r.Context(), h.store, func(tx *sql.Tx) error {
		u, err := h.store.UpdateUserTx(r.Context(), tx, userID, req.Username, req.Status)
		if err != nil {
			return err
		}
		if req.Status != nil && *req.Status == identity.UserStatusDisabled {
			if err := h.store.RevokeAllUserRefreshTokensTx(r.Context(), tx, userID); err != nil {
				return err
			}
		}
		updated = u
		return audit.Record(r.Context(), tx, audit.Event{
			ActorID:    &actorID,
			Action:     "admin.user.update",
			TargetType: "user",
			TargetID:   userID.String(),
			OldValue:   map[string]any{"username": existing.Username, "status": existing.Status},
			NewValue:   map[string]any{"username": u.Username, "status": u.Status},
		})
	})
	if err != nil {
		if errors.Is(err, database.ErrConflict) {
			writeJSONError(w, http.StatusConflict, "username already exists")
			return
		}
		h.log.Error("update user failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusOK, updated)
}

// HandleSetUserRole handles PUT /auth_service/v1/admin/users/{id}/role.
func (h *Handler) HandleSetUserRole(w http.ResponseWriter, r *http.Request) {
	actorID, _ := authentication.UserIDFromContext(r.Context())

	userID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid user id")
		return
	}

	var req setUserRoleRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	existing, err := h.store.GetUserByID(r.Context(), userID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeJSONError(w, http.StatusNotFound, "user not found")
			return
		}
		h.log.Error("lookup user for role assignment failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if existing.IsAdmin {
		writeJSONError(w, http.StatusForbidden, "cannot modify role of the reserved administrator")
		return
	}

	if req.RoleID != nil {
		role, err := h.store.GetRoleByID(r.Context(), *req.RoleID)
		if err != nil {
			if errors.Is(err, database.ErrNotFound) {
				writeJSONError(w, http.StatusBadRequest, "role not found")
				return
			}
			h.log.Error("lookup role for assignment failed", "error", err)
			writeJSONError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if role.IsSystem {
			writeJSONError(w, http.StatusForbidden, "cannot assign reserved administrator role via HTTP")
			return
		}
	}

	var updated *identity.User
	err = h.cache.MutateAndReload(r.Context(), h.store, func(tx *sql.Tx) error {
		u, err := h.store.SetUserRoleTx(r.Context(), tx, userID, req.RoleID)
		if err != nil {
			return err
		}
		updated = u
		return audit.Record(r.Context(), tx, audit.Event{
			ActorID:    &actorID,
			Action:     "admin.user.set_role",
			TargetType: "user",
			TargetID:   userID.String(),
			OldValue:   map[string]any{"role_id": existing.RoleID},
			NewValue:   map[string]any{"role_id": req.RoleID},
		})
	})
	if err != nil {
		h.log.Error("set user role failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusOK, updated)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
