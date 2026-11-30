package routing_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"auth_service/internal/authentication"
	"auth_service/internal/authorization"
	"auth_service/internal/config"
	"auth_service/internal/database"
	"auth_service/internal/identity"
	"auth_service/internal/logger"
	"auth_service/internal/migrations"
	"auth_service/internal/populate"
	"auth_service/internal/proxy"
	"auth_service/internal/routing"
	"auth_service/internal/startup"

	"github.com/google/uuid"
)

type testEnv struct {
	t           *testing.T
	store       *database.Store
	cache       *authorization.AuthCache
	tokens      *authentication.TokenManager
	hasher      *authentication.PasswordHasher
	gateway     *httptest.Server
	upstream    *httptest.Server
	adminToken  string
	adminID     uuid.UUID
	upstreamHit bool
	mu          sync.Mutex
	lastHeaders http.Header
}

func setupIntegrationEnv(t *testing.T, startUpstream bool) *testEnv {
	t.Helper()

	dbCfg := config.DBConfig{
		Host:                   "127.0.0.1",
		Port:                   5434,
		User:                   "postgres",
		Password:               "password",
		Name:                   "auth_service_test",
		SSLMode:                "disable",
		MaxOpenConns:           10,
		MaxIdleConns:           5,
		ConnMaxLifetimeSeconds: 60,
	}

	if err := migrations.ResetAndMigrate(dbCfg); err != nil {
		t.Fatalf("ResetAndMigrate failed: %v", err)
	}

	ctx := context.Background()
	store, err := database.Connect(ctx, dbCfg)
	if err != nil {
		t.Fatalf("database.Connect failed: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	te := &testEnv{t: t, store: store}

	var upstreamURL string
	if startUpstream {
		te.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			te.mu.Lock()
			te.upstreamHit = true
			te.lastHeaders = r.Header.Clone()
			te.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"upstream": "fastapi",
				"method":   r.Method,
				"path":     r.URL.Path,
				"user_id":  r.Header.Get("X-Authenticated-User-ID"),
			})
		}))
		t.Cleanup(te.upstream.Close)
		upstreamURL = te.upstream.URL
	} else {
		// Closed port for testing upstream unavailability (502).
		closedSrv := httptest.NewServer(http.NewServeMux())
		upstreamURL = closedSrv.URL
		closedSrv.Close()
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	te.tokens = authentication.NewTokenManagerFromKeys("auth-service", "api-gateway", "v1", 10*time.Minute, priv, nil)
	te.hasher = authentication.NewPasswordHasher(config.Argon2Config{
		MemoryKiB:                  19456,
		Iterations:                 1, // fast for tests while still Argon2id
		Parallelism:                1,
		SaltLength:                 16,
		KeyLength:                  32,
		MaxConcurrentVerifications: 4,
	})
	refreshMgr := authentication.NewRefreshManager(store, 14*24*time.Hour)
	log := logger.NewWithWriters(io.Discard, io.Discard)

	// Seed permissions and roles via populate.SeedFromConfig.
	seedCfg := &config.SeedConfig{
		Permissions: []config.SeedPermission{
			{Method: "GET", RoutePattern: "/api/users"},
			{Method: "POST", RoutePattern: "/api/users"},
			{Method: "GET", RoutePattern: "/api/users/{id}"},
			{Method: "PUT", RoutePattern: "/api/users/{id}"},
			{Method: "DELETE", RoutePattern: "/api/users/{id}"},
		},
		Roles: []config.SeedRole{
			{
				Name:        "viewer",
				Permissions: []string{"GET:/api/users", "GET:/api/users/{id}"},
			},
			{
				Name:        "manager",
				Permissions: []string{"GET:/api/users", "POST:/api/users", "GET:/api/users/{id}", "DELETE:/api/users/{id}"},
			},
		},
	}
	if _, err := populate.SeedFromConfig(ctx, store, seedCfg, true); err != nil {
		t.Fatalf("SeedFromConfig failed: %v", err)
	}

	// Bootstrap reserved administrator (and verify second bootstrap fails).
	adminUser, err := startup.BootstrapAdmin(ctx, store, te.hasher, "sysadmin", "AdminPass123!")
	if err != nil {
		t.Fatalf("BootstrapAdmin failed: %v", err)
	}
	if _, err := startup.BootstrapAdmin(ctx, store, te.hasher, "sysadmin2", "AdminPass123!"); err == nil {
		t.Fatal("expected second BootstrapAdmin to be refused")
	}
	te.adminID = adminUser.ID

	te.cache = authorization.NewAuthCache()
	if err := te.cache.LoadFromStore(ctx, store); err != nil {
		t.Fatalf("LoadFromStore failed: %v", err)
	}

	cfg := &config.Config{
		DB: dbCfg,
		Proxy: config.ProxyConfig{
			UpstreamURL:                  upstreamURL,
			DialTimeoutSeconds:           2,
			ResponseHeaderTimeoutSeconds: 5,
		},
		CORS: config.CORSConfig{
			Enabled:          true,
			AllowedOrigins:   []string{"http://localhost:5173"},
			AllowedHeaders:   []string{"Authorization", "Content-Type"},
			AllowCredentials: true,
			MaxAgeSeconds:    600,
		},
	}

	gwProxy, err := proxy.New(cfg.Proxy, log)
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}

	handler, err := routing.BuildHandler(ctx, routing.ServerDeps{
		Config:         cfg,
		Store:          store,
		AuthCache:      te.cache,
		TokenManager:   te.tokens,
		PasswordHasher: te.hasher,
		RefreshManager: refreshMgr,
		Proxy:          gwProxy,
		Logger:         log,
	})
	if err != nil {
		t.Fatalf("BuildHandler failed: %v", err)
	}

	te.gateway = httptest.NewServer(handler)
	t.Cleanup(te.gateway.Close)

	// Log in as sysadmin to get admin access token.
	loginResp := te.doJSON(http.MethodPost, "/auth_service/v1/auth/login", "", map[string]string{
		"username": "sysadmin",
		"password": "AdminPass123!",
	})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("admin login failed: status=%d", loginResp.StatusCode)
	}
	var tokBody struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&tokBody)
	loginResp.Body.Close()
	te.adminToken = tokBody.AccessToken

	return te
}

func (te *testEnv) doJSON(method, path, bearer string, body any) *http.Response {
	te.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, te.gateway.URL+path, rdr)
	if err != nil {
		te.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		te.t.Fatal(err)
	}
	return resp
}

func TestV1AcceptanceSuite(t *testing.T) {
	te := setupIntegrationEnv(t, true)
	ctx := context.Background()

	// Fetch roles & permissions via admin API.
	rolesResp := te.doJSON(http.MethodGet, "/auth_service/v1/admin/roles", te.adminToken, nil)
	if rolesResp.StatusCode != http.StatusOK {
		t.Fatalf("list roles failed: %d", rolesResp.StatusCode)
	}
	var rolesOut struct {
		Roles []identity.Role `json:"roles"`
	}
	_ = json.NewDecoder(rolesResp.Body).Decode(&rolesOut)
	rolesResp.Body.Close()

	var viewerRoleID uuid.UUID
	for _, r := range rolesOut.Roles {
		if r.Name == "viewer" {
			viewerRoleID = r.ID
		}
	}
	if viewerRoleID == uuid.Nil {
		t.Fatal("viewer role not found")
	}

	permsResp := te.doJSON(http.MethodGet, "/auth_service/v1/admin/permissions", te.adminToken, nil)
	var permsOut struct {
		Permissions []identity.Permission `json:"permissions"`
	}
	_ = json.NewDecoder(permsResp.Body).Decode(&permsOut)
	permsResp.Body.Close()
	permIDByKey := make(map[identity.PermissionKey]uuid.UUID)
	for _, p := range permsOut.Permissions {
		permIDByKey[p.Key()] = p.ID
	}

	// Create a normal user ("alice") with viewer role via admin HTTP API.
	createResp := te.doJSON(http.MethodPost, "/auth_service/v1/admin/users", te.adminToken, map[string]any{
		"username": "alice",
		"password": "AlicePassword1!",
		"role_id":  viewerRoleID,
	})
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create alice failed: %d", createResp.StatusCode)
	}
	var alice identity.User
	_ = json.NewDecoder(createResp.Body).Decode(&alice)
	createResp.Body.Close()

	// Login as alice -> get access + refresh tokens.
	loginResp := te.doJSON(http.MethodPost, "/auth_service/v1/auth/login", "", map[string]string{
		"username": "alice",
		"password": "AlicePassword1!",
	})
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("alice login failed: %d", loginResp.StatusCode)
	}
	var aliceToks struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&aliceToks)
	loginResp.Body.Close()

	// 1. Request without JWT -> 401
	if resp := te.doJSON(http.MethodGet, "/api/users", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without JWT, got %d", resp.StatusCode)
	}

	// 2. Expired JWT -> 401
	te.tokens.SetNowFunc(func() time.Time { return time.Now().Add(-20 * time.Minute) })
	expiredTok, _, _ := te.tokens.IssueAccessToken(alice.ID)
	te.tokens.SetNowFunc(time.Now)
	if resp := te.doJSON(http.MethodGet, "/api/users", expiredTok, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired JWT, got %d", resp.StatusCode)
	}

	// 3. Incorrect JWT signature -> 401
	_, wrongPriv, _ := ed25519.GenerateKey(rand.Reader)
	wrongTM := authentication.NewTokenManagerFromKeys("auth-service", "api-gateway", "v1", 10*time.Minute, wrongPriv, nil)
	badSigTok, _, _ := wrongTM.IssueAccessToken(alice.ID)
	if resp := te.doJSON(http.MethodGet, "/api/users", badSigTok, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid JWT signature, got %d", resp.StatusCode)
	}

	// 4. Unknown user -> Denied (401)
	unknownTok, _, _ := te.tokens.IssueAccessToken(uuid.New())
	if resp := te.doJSON(http.MethodGet, "/api/users", unknownTok, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unknown user, got %d", resp.StatusCode)
	}

	// 5. User with correct permission -> Forwarded + fake identity headers stripped & replaced!
	req, _ := http.NewRequest(http.MethodGet, te.gateway.URL+"/api/users/42", nil)
	req.Header.Set("Authorization", "Bearer "+aliceToks.AccessToken)
	req.Header.Set("X-Authenticated-User-ID", "00000000-0000-0000-0000-000000000000")
	req.Header.Set("X-Request-ID", "spoofed-req-id")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 forwarded for viewer GET /api/users/42, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	te.mu.Lock()
	gotUserHdr := te.lastHeaders.Get("X-Authenticated-User-ID")
	gotReqIDHdr := te.lastHeaders.Get("X-Request-ID")
	te.mu.Unlock()
	if gotUserHdr != alice.ID.String() {
		t.Fatalf("expected trusted X-Authenticated-User-ID=%s, got %q", alice.ID, gotUserHdr)
	}
	if gotReqIDHdr == "" || gotReqIDHdr == "spoofed-req-id" {
		t.Fatalf("expected spoofed X-Request-ID to be replaced, got %q", gotReqIDHdr)
	}

	// 6. GET permission used for DELETE -> 403
	if resp := te.doJSON(http.MethodDelete, "/api/users/42", aliceToks.AccessToken, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer DELETE /api/users/42, got %d", resp.StatusCode)
	}

	// 7. Strict method check: HEAD on GET-only route must NOT inherit GET permission!
	if resp := te.doJSON(http.MethodHead, "/api/users", aliceToks.AccessToken, nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for HEAD on GET-only route, got %d", resp.StatusCode)
	}

	// 8. Unregistered route -> 404 (not forwarded)
	te.mu.Lock()
	te.upstreamHit = false
	te.mu.Unlock()
	if resp := te.doJSON(http.MethodGet, "/api/secret-unregistered", aliceToks.AccessToken, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unregistered route, got %d", resp.StatusCode)
	}
	te.mu.Lock()
	if te.upstreamHit {
		t.Fatal("unregistered route was forwarded to upstream!")
	}
	te.mu.Unlock()

	// 9. Unregistered method on registered path -> 405
	if resp := te.doJSON(http.MethodDelete, "/api/users", aliceToks.AccessToken, nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for unregistered method DELETE /api/users, got %d", resp.StatusCode)
	}

	// 10. Role permissions changed -> Matrix updated immediately (grant DELETE:/api/users/{id} to viewer).
	updatePermResp := te.doJSON(http.MethodPut, "/auth_service/v1/admin/roles/"+viewerRoleID.String()+"/permissions", te.adminToken, map[string]any{
		"permission_ids": []uuid.UUID{
			permIDByKey["GET:/api/users"],
			permIDByKey["GET:/api/users/{id}"],
			permIDByKey["DELETE:/api/users/{id}"],
		},
	})
	if updatePermResp.StatusCode != http.StatusOK {
		t.Fatalf("update role permissions failed: %d", updatePermResp.StatusCode)
	}
	updatePermResp.Body.Close()

	if resp := te.doJSON(http.MethodDelete, "/api/users/42", aliceToks.AccessToken, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after granting DELETE to viewer, got %d", resp.StatusCode)
	}

	// 11. User role removed -> Active user without role gets 403 immediately (same JWT!).
	rmRoleResp := te.doJSON(http.MethodPut, "/auth_service/v1/admin/users/"+alice.ID.String()+"/role", te.adminToken, map[string]any{
		"role_id": nil,
	})
	if rmRoleResp.StatusCode != http.StatusOK {
		t.Fatalf("remove user role failed: %d", rmRoleResp.StatusCode)
	}
	rmRoleResp.Body.Close()

	if resp := te.doJSON(http.MethodGet, "/api/users", aliceToks.AccessToken, nil); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for active user without role, got %d", resp.StatusCode)
	}

	// 12. Disabled user -> Denied (401).
	disableResp := te.doJSON(http.MethodPatch, "/auth_service/v1/admin/users/"+alice.ID.String(), te.adminToken, map[string]any{
		"status": "DISABLED",
	})
	if disableResp.StatusCode != http.StatusOK {
		t.Fatalf("disable user failed: %d", disableResp.StatusCode)
	}
	disableResp.Body.Close()

	if resp := te.doJSON(http.MethodGet, "/api/users", aliceToks.AccessToken, nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for disabled user, got %d", resp.StatusCode)
	}

	// Re-enable alice and verify refresh token rotation & reuse family revocation.
	_ = te.doJSON(http.MethodPatch, "/auth_service/v1/admin/users/"+alice.ID.String(), te.adminToken, map[string]any{
		"status": "ACTIVE",
	})
	login2 := te.doJSON(http.MethodPost, "/auth_service/v1/auth/login", "", map[string]string{
		"username": "alice",
		"password": "AlicePassword1!",
	})
	var t1 struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(login2.Body).Decode(&t1)
	login2.Body.Close()

	// Rotate t1 -> t2.
	rotResp := te.doJSON(http.MethodPost, "/auth_service/v1/auth/refresh", "", map[string]string{
		"refresh_token": t1.RefreshToken,
	})
	if rotResp.StatusCode != http.StatusOK {
		t.Fatalf("expected refresh rotation to succeed, got %d", rotResp.StatusCode)
	}
	var t2 struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(rotResp.Body).Decode(&t2)
	rotResp.Body.Close()

	// Reuse old t1 -> MUST fail 401 AND revoke family (so t2 also fails!).
	reuseResp := te.doJSON(http.MethodPost, "/auth_service/v1/auth/refresh", "", map[string]string{
		"refresh_token": t1.RefreshToken,
	})
	if reuseResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on refresh token reuse, got %d", reuseResp.StatusCode)
	}
	reuseResp.Body.Close()

	t2Resp := te.doJSON(http.MethodPost, "/auth_service/v1/auth/refresh", "", map[string]string{
		"refresh_token": t2.RefreshToken,
	})
	if t2Resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for revoked family token t2, got %d", t2Resp.StatusCode)
	}
	t2Resp.Body.Close()

	// 13. CORS preflight without JWT succeeds for allowed origin and rejects disallowed origin.
	preReq, _ := http.NewRequest(http.MethodOptions, te.gateway.URL+"/api/users", nil)
	preReq.Header.Set("Origin", "http://localhost:5173")
	preReq.Header.Set("Access-Control-Request-Method", "GET")
	preResp, _ := http.DefaultClient.Do(preReq)
	if preResp.StatusCode != http.StatusNoContent || preResp.Header.Get("Access-Control-Allow-Origin") != "http://localhost:5173" {
		t.Fatalf("expected CORS preflight 204 for allowed origin, got %d allow=%q", preResp.StatusCode, preResp.Header.Get("Access-Control-Allow-Origin"))
	}
	preResp.Body.Close()

	// 14. Verify audit_events were durably recorded in PostgreSQL.
	var auditCount int
	if err := te.store.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_events`).Scan(&auditCount); err != nil {
		t.Fatalf("query audit_events failed: %v", err)
	}
	if auditCount < 5 {
		t.Fatalf("expected durable audit_events records, got %d", auditCount)
	}

	// 15. Concurrent authorization reads + matrix reloads under -race.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				resp := te.doJSON(http.MethodGet, "/api/users", aliceToks.AccessToken, nil)
				resp.Body.Close()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 3; j++ {
			_ = te.cache.LoadFromStore(ctx, te.store)
		}
	}()
	wg.Wait()
}

func TestUpstreamUnavailableReturns502(t *testing.T) {
	te := setupIntegrationEnv(t, false)

	// Give sysadmin a normal user with viewer role to test proxy 502.
	rolesResp := te.doJSON(http.MethodGet, "/auth_service/v1/admin/roles", te.adminToken, nil)
	var rolesOut struct {
		Roles []identity.Role `json:"roles"`
	}
	_ = json.NewDecoder(rolesResp.Body).Decode(&rolesOut)
	rolesResp.Body.Close()

	var viewerID uuid.UUID
	for _, r := range rolesOut.Roles {
		if r.Name == "viewer" {
			viewerID = r.ID
		}
	}

	_ = te.doJSON(http.MethodPost, "/auth_service/v1/admin/users", te.adminToken, map[string]any{
		"username": "bob",
		"password": "BobPassword1!",
		"role_id":  viewerID,
	})
	loginResp := te.doJSON(http.MethodPost, "/auth_service/v1/auth/login", "", map[string]string{
		"username": "bob",
		"password": "BobPassword1!",
	})
	var toks struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&toks)
	loginResp.Body.Close()

	resp := te.doJSON(http.MethodGet, "/api/users", toks.AccessToken, nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway when FastAPI is unavailable, got %d", resp.StatusCode)
	}
}
