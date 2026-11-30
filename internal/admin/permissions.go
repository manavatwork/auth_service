package admin

import (
	"net/http"

	"auth_service/internal/identity"
)

// HandleListPermissions handles GET /auth_service/v1/admin/permissions.
func (h *Handler) HandleListPermissions(w http.ResponseWriter, r *http.Request) {
	perms, err := h.store.ListPermissions(r.Context())
	if err != nil {
		h.log.Error("list permissions failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if perms == nil {
		perms = []identity.Permission{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": perms})
}
