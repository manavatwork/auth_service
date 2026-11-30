# Go Authentication & Authorization Gateway (`auth_service`)

Single-entry HTTP gateway in Go providing Ed25519 JWT authentication, in-memory 2D user-permission matrix authorization, PostgreSQL persistence, durable audit logging, and `net/http/httputil.ReverseProxy` forwarding to FastAPI.

## Quickstart

```powershell
cd auth_service

# 1. Build the CLI binary
go build -o bin/auth-service.exe ./cmd/auth-service

# 2. Generate Ed25519 signing keys (stored in config/keys/)
./bin/auth-service.exe keygen --out-dir config/keys --prefix ed25519_v1

# 3. Apply PostgreSQL migrations (uses config/config.dev.json)
./bin/auth-service.exe migrate --config config/config.dev.json

# 4. Seed permissions and roles from seed.json
./bin/auth-service.exe seed --config config/config.dev.json --seed config/seed.example.json

# 5. Bootstrap the initial reserved administrator (prompts without echo if --password is omitted)
./bin/auth-service.exe bootstrap-admin --config config/config.dev.json --username admin

# 6. Start the gateway
./bin/auth-service.exe serve --config config/config.dev.json
```

## CLI Commands

| Command | Purpose |
| :--- | :--- |
| `auth-service keygen --out-dir config/keys --prefix ed25519_v1` | Generate Ed25519 PEM keypair for JWT signing |
| `auth-service migrate --config <config.json> [--down \| --reset]` | Run embedded PostgreSQL schema migrations |
| `auth-service seed --config <config.json> --seed <seed.json>` | Upsert permissions, roles, and role-permission mappings |
| `auth-service bootstrap-admin --config <config.json>` | Create the single reserved administrator account |
| `auth-service reset-admin-password --config <config.json>` | Reset administrator password and revoke refresh tokens |
| `auth-service serve --config <config.json>` | Validate route catalog, build 2D matrix, and serve HTTP |

## Running Tests

```powershell
go test -v ./...
```
