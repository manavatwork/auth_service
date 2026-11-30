package config

import (
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config represents the complete application configuration loaded from config.json.
type Config struct {
	DB     DBConfig     `json:"db"`
	Server ServerConfig `json:"server"`
	JWT    JWTConfig    `json:"jwt"`
	Argon2 Argon2Config `json:"argon2"`
	Proxy  ProxyConfig  `json:"proxy"`
	CORS   CORSConfig   `json:"cors"`
}

// DBConfig holds PostgreSQL connection settings.
type DBConfig struct {
	Host                   string `json:"host"`
	Port                   int    `json:"port"`
	User                   string `json:"user"`
	Password               string `json:"password"`
	Name                   string `json:"name"`
	SSLMode                string `json:"sslmode"`
	MaxOpenConns           int    `json:"max_open_conns"`
	MaxIdleConns           int    `json:"max_idle_conns"`
	ConnMaxLifetimeSeconds int    `json:"conn_max_lifetime_seconds"`
}

// DBURL returns a PostgreSQL connection URI.
func (db DBConfig) DBURL() string {
	sslMode := db.SSLMode
	if sslMode == "" {
		sslMode = "disable"
	}
	u := url.URL{
		Scheme: "postgres",
		Host:   fmt.Sprintf("%s:%d", db.Host, db.Port),
		Path:   db.Name,
		User:   url.UserPassword(db.User, db.Password),
	}
	q := u.Query()
	q.Set("sslmode", sslMode)
	u.RawQuery = q.Encode()
	return u.String()
}

// ServerConfig holds HTTP server settings.
type ServerConfig struct {
	ListenAddr             string `json:"listen_addr"`
	ReadTimeoutSeconds     int    `json:"read_timeout_seconds"`
	WriteTimeoutSeconds    int    `json:"write_timeout_seconds"`
	IdleTimeoutSeconds     int    `json:"idle_timeout_seconds"`
	ShutdownTimeoutSeconds int    `json:"shutdown_timeout_seconds"`
	MaxHeaderBytes         int    `json:"max_header_bytes"`
}

func (s ServerConfig) ReadTimeout() time.Duration {
	return time.Duration(s.ReadTimeoutSeconds) * time.Second
}

func (s ServerConfig) WriteTimeout() time.Duration {
	return time.Duration(s.WriteTimeoutSeconds) * time.Second
}

func (s ServerConfig) IdleTimeout() time.Duration {
	return time.Duration(s.IdleTimeoutSeconds) * time.Second
}

func (s ServerConfig) ShutdownTimeout() time.Duration {
	return time.Duration(s.ShutdownTimeoutSeconds) * time.Second
}

// JWTConfig holds Ed25519 JWT signing and verification configuration.
type JWTConfig struct {
	Issuer                 string            `json:"issuer"`
	Audience               string            `json:"audience"`
	AccessTokenTTLSeconds  int               `json:"access_token_ttl_seconds"`
	RefreshTokenTTLSeconds int               `json:"refresh_token_ttl_seconds"`
	ActiveKID              string            `json:"active_kid"`
	PrivateKeyPath         string            `json:"private_key_path"`
	PublicKeys             map[string]string `json:"public_keys"`
}

func (j JWTConfig) AccessTokenTTL() time.Duration {
	return time.Duration(j.AccessTokenTTLSeconds) * time.Second
}

func (j JWTConfig) RefreshTokenTTL() time.Duration {
	return time.Duration(j.RefreshTokenTTLSeconds) * time.Second
}

// Argon2Config holds Argon2id password hashing parameters and concurrency limits.
type Argon2Config struct {
	MemoryKiB                  uint32 `json:"memory_kib"`
	Iterations                 uint32 `json:"iterations"`
	Parallelism                uint8  `json:"parallelism"`
	SaltLength                 uint32 `json:"salt_length"`
	KeyLength                  uint32 `json:"key_length"`
	MaxConcurrentVerifications int    `json:"max_concurrent_verifications"`
}

// ProxyConfig holds reverse proxy upstream settings.
type ProxyConfig struct {
	UpstreamURL                  string `json:"upstream_url"`
	DialTimeoutSeconds           int    `json:"dial_timeout_seconds"`
	ResponseHeaderTimeoutSeconds int    `json:"response_header_timeout_seconds"`
}

// CORSConfig holds explicit browser CORS rules.
type CORSConfig struct {
	Enabled          bool     `json:"enabled"`
	AllowedOrigins   []string `json:"allowed_origins"`
	AllowedHeaders   []string `json:"allowed_headers"`
	AllowCredentials bool     `json:"allow_credentials"`
	MaxAgeSeconds    int      `json:"max_age_seconds"`
}

// SeedConfig defines the JSON structure passed to the `seed` CLI command.
type SeedConfig struct {
	Permissions []SeedPermission `json:"permissions"`
	Roles       []SeedRole       `json:"roles"`
}

// SeedPermission defines a single method + route pattern permission record.
type SeedPermission struct {
	Method       string `json:"method"`
	RoutePattern string `json:"route_pattern"`
}

// SeedRole defines a role and the permission keys ("METHOD:/path") assigned to it.
type SeedRole struct {
	Name        string   `json:"name"`
	Permissions []string `json:"permissions"`
}

func (c *Config) applyDefaults() {
	if c.DB.SSLMode == "" {
		c.DB.SSLMode = "disable"
	}
	if c.DB.MaxOpenConns <= 0 {
		c.DB.MaxOpenConns = 25
	}
	if c.DB.MaxIdleConns <= 0 {
		c.DB.MaxIdleConns = 10
	}
	if c.DB.ConnMaxLifetimeSeconds <= 0 {
		c.DB.ConnMaxLifetimeSeconds = 300
	}

	if c.Server.ListenAddr == "" {
		c.Server.ListenAddr = ":8080"
	}
	if c.Server.ReadTimeoutSeconds <= 0 {
		c.Server.ReadTimeoutSeconds = 15
	}
	if c.Server.WriteTimeoutSeconds <= 0 {
		c.Server.WriteTimeoutSeconds = 30
	}
	if c.Server.IdleTimeoutSeconds <= 0 {
		c.Server.IdleTimeoutSeconds = 60
	}
	if c.Server.ShutdownTimeoutSeconds <= 0 {
		c.Server.ShutdownTimeoutSeconds = 15
	}
	if c.Server.MaxHeaderBytes <= 0 {
		c.Server.MaxHeaderBytes = 1 << 20 // 1 MiB
	}

	if c.JWT.Issuer == "" {
		c.JWT.Issuer = "auth-service"
	}
	if c.JWT.Audience == "" {
		c.JWT.Audience = "api-gateway"
	}
	if c.JWT.AccessTokenTTLSeconds <= 0 {
		c.JWT.AccessTokenTTLSeconds = 600 // 10 minutes
	}
	if c.JWT.RefreshTokenTTLSeconds <= 0 {
		c.JWT.RefreshTokenTTLSeconds = 1209600 // 14 days
	}

	if c.Argon2.MemoryKiB == 0 {
		c.Argon2.MemoryKiB = 19456 // 19 MiB (OWASP minimum)
	}
	if c.Argon2.Iterations == 0 {
		c.Argon2.Iterations = 2
	}
	if c.Argon2.Parallelism == 0 {
		c.Argon2.Parallelism = 1
	}
	if c.Argon2.SaltLength == 0 {
		c.Argon2.SaltLength = 16
	}
	if c.Argon2.KeyLength == 0 {
		c.Argon2.KeyLength = 32
	}
	if c.Argon2.MaxConcurrentVerifications <= 0 {
		c.Argon2.MaxConcurrentVerifications = 4
	}

	if c.Proxy.DialTimeoutSeconds <= 0 {
		c.Proxy.DialTimeoutSeconds = 5
	}
	if c.Proxy.ResponseHeaderTimeoutSeconds <= 0 {
		c.Proxy.ResponseHeaderTimeoutSeconds = 30
	}

	if len(c.CORS.AllowedHeaders) == 0 {
		c.CORS.AllowedHeaders = []string{"Authorization", "Content-Type"}
	}
	if c.CORS.MaxAgeSeconds <= 0 {
		c.CORS.MaxAgeSeconds = 600
	}
}

func (c *Config) resolvePaths(baseDir string) {
	if c.JWT.PrivateKeyPath != "" && !filepath.IsAbs(c.JWT.PrivateKeyPath) {
		c.JWT.PrivateKeyPath = filepath.Join(baseDir, c.JWT.PrivateKeyPath)
	}
	if len(c.JWT.PublicKeys) > 0 {
		resolved := make(map[string]string, len(c.JWT.PublicKeys))
		for kid, p := range c.JWT.PublicKeys {
			if p != "" && !filepath.IsAbs(p) {
				resolved[kid] = filepath.Join(baseDir, p)
			} else {
				resolved[kid] = p
			}
		}
		c.JWT.PublicKeys = resolved
	}
}

// ValidateDB validates only the database portion of the configuration (useful for migrate/seed/bootstrap).
func (c *Config) ValidateDB() error {
	if strings.TrimSpace(c.DB.Host) == "" {
		return fmt.Errorf("db.host is required")
	}
	if c.DB.Port < 1 || c.DB.Port > 65535 {
		return fmt.Errorf("db.port must be between 1 and 65535, got %s", strconv.Itoa(c.DB.Port))
	}
	if strings.TrimSpace(c.DB.User) == "" {
		return fmt.Errorf("db.user is required")
	}
	if strings.TrimSpace(c.DB.Name) == "" {
		return fmt.Errorf("db.name is required")
	}
	return nil
}

// ValidateServe validates the full configuration required to run the HTTP gateway.
func (c *Config) ValidateServe() error {
	if err := c.ValidateDB(); err != nil {
		return err
	}
	if strings.TrimSpace(c.JWT.ActiveKID) == "" {
		return fmt.Errorf("jwt.active_kid is required")
	}
	if strings.TrimSpace(c.JWT.PrivateKeyPath) == "" {
		return fmt.Errorf("jwt.private_key_path is required")
	}
	if strings.TrimSpace(c.Proxy.UpstreamURL) == "" {
		return fmt.Errorf("proxy.upstream_url is required")
	}
	u, err := url.Parse(c.Proxy.UpstreamURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("proxy.upstream_url must be a valid http(s) URL: %q", c.Proxy.UpstreamURL)
	}
	if c.CORS.Enabled && c.CORS.AllowCredentials {
		for _, origin := range c.CORS.AllowedOrigins {
			if strings.TrimSpace(origin) == "*" {
				return fmt.Errorf("cors.allowed_origins cannot contain '*' when cors.allow_credentials is true")
			}
		}
	}
	return nil
}
