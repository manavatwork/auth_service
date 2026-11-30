package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"auth_service/internal/authentication"
	"auth_service/internal/config"
	"auth_service/internal/logger"
)

type reqIDCtxKey struct{}

// ContextWithRequestID stores the gateway-generated request ID in context.
func ContextWithRequestID(ctx context.Context, reqID string) context.Context {
	return context.WithValue(ctx, reqIDCtxKey{}, reqID)
}

// RequestIDFromContext retrieves the gateway-generated request ID from context.
func RequestIDFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(reqIDCtxKey{}).(string); ok {
		return v
	}
	return ""
}

// GatewayProxy wraps httputil.ReverseProxy using the modern Rewrite API.
type GatewayProxy struct {
	rp *httputil.ReverseProxy
}

// New creates a ReverseProxy targeting cfg.UpstreamURL with strict identity header rewriting.
func New(cfg config.ProxyConfig, log *logger.Logger) (*GatewayProxy, error) {
	target, err := url.Parse(cfg.UpstreamURL)
	if err != nil || target.Host == "" {
		return nil, fmt.Errorf("invalid upstream_url %q: %w", cfg.UpstreamURL, err)
	}

	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   time.Duration(cfg.DialTimeoutSeconds) * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: time.Duration(cfg.ResponseHeaderTimeoutSeconds) * time.Second,
	}

	rp := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)

			// Strip any client-supplied identity or forwarding headers before setting trusted values.
			pr.Out.Header.Del("X-Authenticated-User-ID")
			pr.Out.Header.Del("X-Request-ID")
			pr.Out.Header.Del("X-Forwarded-For")
			pr.Out.Header.Del("X-Forwarded-Proto")
			pr.Out.Header.Del("X-Forwarded-Host")

			// SetXForwarded safely populates X-Forwarded-For, X-Forwarded-Host, X-Forwarded-Proto.
			pr.SetXForwarded()

			if userID, ok := authentication.UserIDFromContext(pr.In.Context()); ok {
				pr.Out.Header.Set("X-Authenticated-User-ID", userID.String())
			}
			if reqID := RequestIDFromContext(pr.In.Context()); reqID != "" {
				pr.Out.Header.Set("X-Request-ID", reqID)
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Error("upstream reverse proxy error",
				"request_id", RequestIDFromContext(r.Context()),
				"method", r.Method,
				"path", r.URL.Path,
				"error", err.Error(),
			)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error": "upstream service unavailable",
			})
		},
	}

	return &GatewayProxy{rp: rp}, nil
}

// ServeHTTP forwards the authorized request to the FastAPI upstream.
func (p *GatewayProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.rp.ServeHTTP(w, r)
}
