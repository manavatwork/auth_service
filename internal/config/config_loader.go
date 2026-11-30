package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LoadConfig reads and parses a JSON application config file, applying defaults and resolving relative key paths.
func LoadConfig(filename string) (*Config, error) {
	if strings.TrimSpace(filename) == "" {
		return nil, fmt.Errorf("config file path is required")
	}
	raw, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("read config file %q: %w", filename, err)
	}

	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config JSON %q: %w", filename, err)
	}

	cfg.applyDefaults()
	absPath, err := filepath.Abs(filename)
	if err == nil {
		cfg.resolvePaths(filepath.Dir(absPath))
	}

	return &cfg, nil
}

// LoadJsonDB loads only the DBConfig section from a config.json file.
func LoadJsonDB(filename string) (DBConfig, error) {
	cfg, err := LoadConfig(filename)
	if err != nil {
		return DBConfig{}, err
	}
	if err := cfg.ValidateDB(); err != nil {
		return DBConfig{}, err
	}
	return cfg.DB, nil
}

// LoadSeedConfig reads and parses a seed.json file containing permissions and roles.
func LoadSeedConfig(filename string) (*SeedConfig, error) {
	if strings.TrimSpace(filename) == "" {
		return nil, fmt.Errorf("seed file path is required")
	}
	raw, err := os.ReadFile(filename)
	if err != nil {
		return nil, fmt.Errorf("read seed file %q: %w", filename, err)
	}

	var seed SeedConfig
	if err := json.Unmarshal(raw, &seed); err != nil {
		return nil, fmt.Errorf("parse seed JSON %q: %w", filename, err)
	}

	for i, p := range seed.Permissions {
		method := strings.ToUpper(strings.TrimSpace(p.Method))
		pattern := strings.TrimSpace(p.RoutePattern)
		if method == "" || pattern == "" {
			return nil, fmt.Errorf("seed permission[%d]: method and route_pattern are required", i)
		}
		if !strings.HasPrefix(pattern, "/") {
			return nil, fmt.Errorf("seed permission[%d]: route_pattern %q must start with '/'", i, pattern)
		}
		seed.Permissions[i].Method = method
		seed.Permissions[i].RoutePattern = pattern
	}

	for i, r := range seed.Roles {
		name := strings.TrimSpace(r.Name)
		if name == "" {
			return nil, fmt.Errorf("seed role[%d]: name is required", i)
		}
		seed.Roles[i].Name = name
	}

	return &seed, nil
}
