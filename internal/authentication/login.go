package authentication

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"auth_service/internal/audit"
	"auth_service/internal/database"
	"auth_service/internal/identity"
	"auth_service/internal/logger"

	"github.com/google/uuid"
)

type ctxKey string

const authenticatedUserIDKey ctxKey = "authenticated_user_id"

// ContextWithUserID attaches the verified user UUID to the request context.
func ContextWithUserID(ctx context.Context, userID uuid.UUID) context.Context {
	return context.WithValue(ctx, authenticatedUserIDKey, userID)
}

// UserIDFromContext extracts the verified user UUID from the request context.
func UserIDFromContext(ctx context.Context) (uuid.UUID, bool) {
	id, ok := ctx.Value(authenticatedUserIDKey).(uuid.UUID)
	return id, ok && id != uuid.Nil
}

// Handler serves /auth_service/v1/auth/* endpoints.
type Handler struct {
	store   *database.Store
	hasher  *PasswordHasher
	tokens  *TokenManager
	refresh *RefreshManager
	log     *logger.Logger
}

func NewHandler(
	store *database.Store,
	hasher *PasswordHasher,
	tokens *TokenManager,
	refresh *RefreshManager,
	log *logger.Logger,
) *Handler {
	return &Handler{
		store:   store,
		hasher:  hasher,
		tokens:  tokens,
		refresh: refresh,
		log:     log,
	}
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type tokenResponse struct {
	AccessToken      string    `json:"access_token"`
	TokenType        string    `json:"token_type"`
	ExpiresAt        time.Time `json:"expires_at"`
	RefreshToken     string    `json:"refresh_token"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type logoutRequest struct {
	RefreshToken string `json:"refresh_token,omitempty"`
}

// HandleLogin handles POST /auth_service/v1/auth/login.
func (h *Handler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req loginRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeJSONError(w, http.StatusBadRequest, "username and password are required")
		return
	}

	user, err := h.store.GetUserByUsername(r.Context(), req.Username)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeJSONError(w, http.StatusUnauthorized, "invalid credentials")
			return
		}
		h.log.Error("login user lookup failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	if user.Status != identity.UserStatusActive {
		writeJSONError(w, http.StatusUnauthorized, "account is disabled")
		return
	}

	cred, err := h.store.GetLocalCredentialByUserID(r.Context(), user.ID)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	ok, err := h.hasher.Verify(r.Context(), req.Password, cred)
	if err != nil {
		h.log.Error("password verification failed", "error", err)
		writeJSONError(w, http.StatusServiceUnavailable, "authentication temporarily unavailable")
		return
	}
	if !ok {
		uid := user.ID
		_ = audit.Record(r.Context(), h.store.DB, audit.Event{
			ActorID:    &uid,
			Action:     "auth.login_failed",
			TargetType: "user",
			TargetID:   user.ID.String(),
		})
		writeJSONError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	accessTok, accessExp, err := h.tokens.IssueAccessToken(user.ID)
	if err != nil {
		h.log.Error("issue access token failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	refreshTok, refreshExp, err := h.refresh.IssueNewFamily(r.Context(), user.ID)
	if err != nil {
		h.log.Error("issue refresh token failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	uid := user.ID
	_ = audit.Record(r.Context(), h.store.DB, audit.Event{
		ActorID:    &uid,
		Action:     "auth.login_success",
		TargetType: "user",
		TargetID:   user.ID.String(),
	})

	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken:      accessTok,
		TokenType:        "Bearer",
		ExpiresAt:        accessExp,
		RefreshToken:     refreshTok,
		RefreshExpiresAt: refreshExp,
	})
}

// HandleRefresh handles POST /auth_service/v1/auth/refresh.
func (h *Handler) HandleRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req refreshRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	userID, newRefresh, refreshExp, err := h.refresh.Rotate(r.Context(), strings.TrimSpace(req.RefreshToken))
	if err != nil {
		if errors.Is(err, ErrRefreshTokenReused) {
			h.log.Warn("refresh token reuse detected")
			writeJSONError(w, http.StatusUnauthorized, "refresh token reuse detected; session revoked")
			return
		}
		if errors.Is(err, ErrInvalidRefreshToken) {
			writeJSONError(w, http.StatusUnauthorized, "invalid or expired refresh token")
			return
		}
		h.log.Error("refresh token rotation failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	accessTok, accessExp, err := h.tokens.IssueAccessToken(userID)
	if err != nil {
		h.log.Error("issue access token on refresh failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	writeJSON(w, http.StatusOK, tokenResponse{
		AccessToken:      accessTok,
		TokenType:        "Bearer",
		ExpiresAt:        accessExp,
		RefreshToken:     newRefresh,
		RefreshExpiresAt: refreshExp,
	})
}

// HandleLogout handles POST /auth_service/v1/auth/logout (requires valid access JWT).
func (h *Handler) HandleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req logoutRequest
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req)
	}

	if err := h.refresh.RevokeOnLogout(r.Context(), userID, strings.TrimSpace(req.RefreshToken)); err != nil {
		h.log.Error("logout revoke failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}

	uid := userID
	_ = audit.Record(r.Context(), h.store.DB, audit.Event{
		ActorID:    &uid,
		Action:     "auth.logout",
		TargetType: "user",
		TargetID:   userID.String(),
	})

	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

// HandleMe handles GET /auth_service/v1/auth/me (requires valid access JWT).
func (h *Handler) HandleMe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	userID, ok := UserIDFromContext(r.Context())
	if !ok {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	user, err := h.store.GetUserByID(r.Context(), userID)
	if err != nil {
		if errors.Is(err, database.ErrNotFound) {
			writeJSONError(w, http.StatusUnauthorized, "user not found")
			return
		}
		h.log.Error("me lookup failed", "error", err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if user.Status != identity.UserStatusActive {
		writeJSONError(w, http.StatusUnauthorized, "account is disabled")
		return
	}

	writeJSON(w, http.StatusOK, user)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
