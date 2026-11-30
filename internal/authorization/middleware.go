package authorization

import (
	"encoding/json"
	"net/http"
	"strings"

	"auth_service/internal/authentication"
	"auth_service/internal/identity"
	"auth_service/internal/logger"
)

// Middleware provides JWT authentication, business-route authorization, and reserved admin guards.
type Middleware struct {
	tokens *authentication.TokenManager
	cache  *AuthCache
	log    *logger.Logger
}

func NewMiddleware(tokens *authentication.TokenManager, cache *AuthCache, log *logger.Logger) *Middleware {
	return &Middleware{
		tokens: tokens,
		cache:  cache,
		log:    log,
	}
}

// RequireAuth validates the Bearer access JWT and injects the verified user UUID into the request context.
func (m *Middleware) RequireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawToken, ok := extractBearerToken(r.Header.Get("Authorization"))
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "missing or malformed bearer token")
			return
		}

		userID, _, err := m.tokens.VerifyAccessToken(rawToken)
		if err != nil {
			m.log.Warn("jwt verification failed", "reason", err.Error())
			writeJSONError(w, http.StatusUnauthorized, "invalid or expired token")
			return
		}

		ctx := authentication.ContextWithUserID(r.Context(), userID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequireBusinessPermission authenticates the JWT, strictly enforces HTTP method equality,
// and authorizes the user against the in-memory 2D matrix for permKey.
func (m *Middleware) RequireBusinessPermission(expectedMethod string, permKey identity.PermissionKey, next http.Handler) http.Handler {
	return m.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Go's ServeMux matches HEAD on GET patterns; enforce strict method-specific permissions.
		if r.Method != expectedMethod {
			writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}

		userID, ok := authentication.UserIDFromContext(r.Context())
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		switch m.cache.CheckPermissionByKey(userID, permKey) {
		case DecisionAllowed:
			next.ServeHTTP(w, r)
		case DecisionCacheUnavailable:
			m.log.Error("authorization cache unavailable")
			writeJSONError(w, http.StatusServiceUnavailable, "authorization service unavailable")
		case DecisionUnknownUser:
			writeJSONError(w, http.StatusUnauthorized, "unknown user")
		case DecisionDisabledUser:
			writeJSONError(w, http.StatusUnauthorized, "user is disabled")
		case DecisionNoRole:
			writeJSONError(w, http.StatusForbidden, "user has no assigned role")
		default:
			writeJSONError(w, http.StatusForbidden, "forbidden")
		}
	}))
}

// RequireSystemAdmin protects /auth_service/v1/admin/* endpoints using the reserved admin identity check.
func (m *Middleware) RequireSystemAdmin(next http.Handler) http.Handler {
	return m.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID, ok := authentication.UserIDFromContext(r.Context())
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		switch m.cache.CheckSystemAdmin(userID) {
		case DecisionAllowed:
			next.ServeHTTP(w, r)
		case DecisionCacheUnavailable:
			m.log.Error("authorization cache unavailable")
			writeJSONError(w, http.StatusServiceUnavailable, "authorization service unavailable")
		case DecisionUnknownUser:
			writeJSONError(w, http.StatusUnauthorized, "unknown user")
		case DecisionDisabledUser:
			writeJSONError(w, http.StatusUnauthorized, "user is disabled")
		default:
			writeJSONError(w, http.StatusForbidden, "administrator privileges required")
		}
	}))
}

func extractBearerToken(header string) (string, bool) {
	if header == "" {
		return "", false
	}
	parts := strings.SplitN(header, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(parts[1])
	if tok == "" {
		return "", false
	}
	return tok, true
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
