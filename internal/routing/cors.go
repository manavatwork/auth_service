package routing

import (
	"net/http"
	"strconv"
	"strings"

	"auth_service/internal/config"
)

// CORSMiddleware enforces explicit origin allowlisting and handles OPTIONS preflight
// requests without requiring a JWT.
func CORSMiddleware(cfg config.CORSConfig, allowedMethods []string, next http.Handler) http.Handler {
	if !cfg.Enabled {
		return next
	}

	allowedOrigins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, o := range cfg.AllowedOrigins {
		allowedOrigins[strings.TrimSpace(o)] = struct{}{}
	}
	methodsHeader := strings.Join(allowedMethods, ", ")
	headersHeader := strings.Join(cfg.AllowedHeaders, ", ")
	maxAgeHeader := strconv.Itoa(cfg.MaxAgeSeconds)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}

		_, allowed := allowedOrigins[origin]
		w.Header().Add("Vary", "Origin")

		if allowed {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			if cfg.AllowCredentials {
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
		}

		// Handle CORS preflight without requiring JWT authentication.
		if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
			w.Header().Add("Vary", "Access-Control-Request-Method")
			w.Header().Add("Vary", "Access-Control-Request-Headers")
			if !allowed {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Access-Control-Allow-Methods", methodsHeader)
			w.Header().Set("Access-Control-Allow-Headers", headersHeader)
			w.Header().Set("Access-Control-Max-Age", maxAgeHeader)
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}
