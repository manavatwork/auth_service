package routing

import (
	"fmt"
	"net/http"
	"strings"

	"auth_service/internal/identity"
)

var allowedHTTPMethods = map[string]struct{}{
	http.MethodGet:     {},
	http.MethodPost:    {},
	http.MethodPut:     {},
	http.MethodPatch:   {},
	http.MethodDelete:  {},
	http.MethodHead:    {},
	http.MethodOptions: {},
}

// ValidateCatalog checks that all RouteDefinitions are well-formed, contain no catch-all wildcards,
// do not encroach on /auth_service/, and do not conflict in net/http.ServeMux.
func ValidateCatalog(routes []RouteDefinition) error {
	seen := make(map[identity.PermissionKey]struct{}, len(routes))
	testMux := http.NewServeMux()
	noop := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	for i, rt := range routes {
		method := strings.ToUpper(strings.TrimSpace(rt.Method))
		pattern := strings.TrimSpace(rt.Pattern)

		if _, ok := allowedHTTPMethods[method]; !ok {
			return fmt.Errorf("route[%d]: unsupported HTTP method %q", i, rt.Method)
		}
		if !strings.HasPrefix(pattern, "/") {
			return fmt.Errorf("route[%d]: pattern %q must start with '/'", i, pattern)
		}
		if strings.HasPrefix(pattern, "/auth_service/") || pattern == "/auth_service" {
			return fmt.Errorf("route[%d]: pattern %q conflicts with reserved /auth_service/ namespace", i, pattern)
		}
		if strings.Contains(pattern, "...}") {
			return fmt.Errorf("route[%d]: catch-all wildcard in %q is prohibited in v1", i, pattern)
		}

		key := identity.NewPermissionKey(method, pattern)
		if _, dup := seen[key]; dup {
			return fmt.Errorf("route[%d]: duplicate route definition %q", i, key)
		}
		seen[key] = struct{}{}

		muxPattern := method + " " + pattern
		if err := safeHandle(testMux, muxPattern, noop); err != nil {
			return fmt.Errorf("route[%d] (%s): conflicting ServeMux pattern: %w", i, muxPattern, err)
		}
	}

	return nil
}

// VerifyCatalogMatchesDB ensures every route in the developer catalog has a corresponding
// permission record in PostgreSQL before accepting traffic.
func VerifyCatalogMatchesDB(routes []RouteDefinition, dbPerms []identity.Permission) error {
	dbSet := make(map[identity.PermissionKey]struct{}, len(dbPerms))
	for _, p := range dbPerms {
		dbSet[p.Key()] = struct{}{}
	}

	var missing []string
	for _, rt := range routes {
		key := rt.PermissionKey()
		if _, ok := dbSet[key]; !ok {
			missing = append(missing, string(key))
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("route catalog out of sync with database permissions; missing: %s (run 'seed' command)", strings.Join(missing, ", "))
	}
	return nil
}

// RegisteredMethods returns the unique list of HTTP methods present across routes plus internal auth/admin methods.
func RegisteredMethods(routes []RouteDefinition) []string {
	m := map[string]struct{}{
		http.MethodGet:     {},
		http.MethodPost:    {},
		http.MethodPut:     {},
		http.MethodPatch:   {},
		http.MethodOptions: {},
	}
	for _, rt := range routes {
		m[strings.ToUpper(strings.TrimSpace(rt.Method))] = struct{}{}
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func safeHandle(mux *http.ServeMux, pattern string, handler http.Handler) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	mux.Handle(pattern, handler)
	return nil
}
