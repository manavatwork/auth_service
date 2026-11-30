package routing

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"auth_service/internal/admin"
	"auth_service/internal/authentication"
	"auth_service/internal/authorization"
	"auth_service/internal/config"
	"auth_service/internal/database"
	"auth_service/internal/logger"
	"auth_service/internal/proxy"

	"github.com/google/uuid"
)

// ServerDeps groups all dependencies needed to assemble the gateway HTTP handler.
type ServerDeps struct {
	Config         *config.Config
	Store          *database.Store
	AuthCache      *authorization.AuthCache
	TokenManager   *authentication.TokenManager
	PasswordHasher *authentication.PasswordHasher
	RefreshManager *authentication.RefreshManager
	Proxy          *proxy.GatewayProxy
	Logger         *logger.Logger
	BusinessRoutes []RouteDefinition
}

// BuildHandler validates routes against DB permissions, builds the ServeMux, and wraps it with
// Request-ID, structured access logging, and CORS middleware.
func BuildHandler(ctx context.Context, deps ServerDeps) (http.Handler, error) {
	routes := deps.BusinessRoutes
	if routes == nil {
		routes = BusinessRoutes
	}

	if err := ValidateCatalog(routes); err != nil {
		return nil, fmt.Errorf("validate route catalog: %w", err)
	}

	dbPerms, err := deps.Store.ListPermissions(ctx)
	if err != nil {
		return nil, fmt.Errorf("load permissions from db: %w", err)
	}
	if err := VerifyCatalogMatchesDB(routes, dbPerms); err != nil {
		return nil, err
	}

	authHandler := authentication.NewHandler(
		deps.Store,
		deps.PasswordHasher,
		deps.TokenManager,
		deps.RefreshManager,
		deps.Logger,
	)
	adminHandler := admin.NewHandler(
		deps.Store,
		deps.AuthCache,
		deps.PasswordHasher,
		deps.Logger,
	)
	authzMW := authorization.NewMiddleware(deps.TokenManager, deps.AuthCache, deps.Logger)

	mux := http.NewServeMux()

	// --- Public & Authenticated Auth Endpoints (/auth_service/v1/auth/*) ---
	mux.HandleFunc("POST /auth_service/v1/auth/login", authHandler.HandleLogin)
	mux.HandleFunc("POST /auth_service/v1/auth/refresh", authHandler.HandleRefresh)
	mux.Handle("POST /auth_service/v1/auth/logout", authzMW.RequireAuth(http.HandlerFunc(authHandler.HandleLogout)))
	mux.Handle("GET /auth_service/v1/auth/me", authzMW.RequireAuth(http.HandlerFunc(authHandler.HandleMe)))

	// --- Reserved Administrator Endpoints (/auth_service/v1/admin/*) ---
	mux.Handle("POST /auth_service/v1/admin/users", authzMW.RequireSystemAdmin(http.HandlerFunc(adminHandler.HandleCreateUser)))
	mux.Handle("GET /auth_service/v1/admin/users", authzMW.RequireSystemAdmin(http.HandlerFunc(adminHandler.HandleListUsers)))
	mux.Handle("GET /auth_service/v1/admin/users/{id}", authzMW.RequireSystemAdmin(http.HandlerFunc(adminHandler.HandleGetUser)))
	mux.Handle("PATCH /auth_service/v1/admin/users/{id}", authzMW.RequireSystemAdmin(http.HandlerFunc(adminHandler.HandleUpdateUser)))
	mux.Handle("PUT /auth_service/v1/admin/users/{id}/role", authzMW.RequireSystemAdmin(http.HandlerFunc(adminHandler.HandleSetUserRole)))

	mux.Handle("POST /auth_service/v1/admin/roles", authzMW.RequireSystemAdmin(http.HandlerFunc(adminHandler.HandleCreateRole)))
	mux.Handle("GET /auth_service/v1/admin/roles", authzMW.RequireSystemAdmin(http.HandlerFunc(adminHandler.HandleListRoles)))
	mux.Handle("PATCH /auth_service/v1/admin/roles/{id}", authzMW.RequireSystemAdmin(http.HandlerFunc(adminHandler.HandleUpdateRole)))
	mux.Handle("PUT /auth_service/v1/admin/roles/{id}/permissions", authzMW.RequireSystemAdmin(http.HandlerFunc(adminHandler.HandleSetRolePermissions)))

	mux.Handle("GET /auth_service/v1/admin/permissions", authzMW.RequireSystemAdmin(http.HandlerFunc(adminHandler.HandleListPermissions)))

	// --- Registered Business API Routes (forwarded to FastAPI) ---
	for _, rt := range routes {
		muxPattern := rt.Method + " " + rt.Pattern
		permKey := rt.PermissionKey()
		handler := authzMW.RequireBusinessPermission(rt.Method, permKey, deps.Proxy)
		if err := safeHandle(mux, muxPattern, handler); err != nil {
			return nil, fmt.Errorf("register route %q: %w", muxPattern, err)
		}
	}

	// Unknown routes automatically receive 404 from net/http.ServeMux, and unregistered
	// methods on registered paths automatically receive 405 Method Not Allowed (neither is
	// ever forwarded to FastAPI).

	var h http.Handler = mux
	h = CORSMiddleware(deps.Config.CORS, RegisteredMethods(routes), h)
	h = accessLogMiddleware(deps.Logger, h)
	h = requestIDMiddleware(h)
	return h, nil
}

// NewHTTPServer builds a configured *http.Server with safe production timeouts and header limits.
func NewHTTPServer(cfg config.ServerConfig, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:           cfg.ListenAddr,
		Handler:        handler,
		ReadTimeout:    cfg.ReadTimeout(),
		WriteTimeout:   cfg.WriteTimeout(),
		IdleTimeout:    cfg.IdleTimeout(),
		MaxHeaderBytes: cfg.MaxHeaderBytes,
	}
}

func requestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Always generate a fresh gateway request ID; never trust client-supplied X-Request-ID.
		reqID := uuid.NewString()
		w.Header().Set("X-Request-ID", reqID)
		ctx := proxy.ContextWithRequestID(r.Context(), reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

// Flush delegates http.Flusher so streaming responses from FastAPI work properly.
func (sr *statusRecorder) Flush() {
	if fl, ok := sr.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func accessLogMiddleware(log *logger.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)

		durationMs := time.Since(start).Milliseconds()
		reqID := proxy.RequestIDFromContext(r.Context())

		attrs := []any{
			"request_id", reqID,
			"method", r.Method,
			"path", r.URL.Path,
			"status_code", rec.status,
			"duration_ms", durationMs,
		}
		if rec.status >= 500 {
			log.Error("http request completed with server error", attrs...)
		} else {
			log.Info("http request completed", attrs...)
		}
	})
}
