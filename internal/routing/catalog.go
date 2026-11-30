package routing

import (
	"auth_service/internal/identity"
)

// RouteDefinition declares a developer-controlled business API route forwarded to FastAPI.
type RouteDefinition struct {
	Method  string
	Pattern string
}

// PermissionKey returns the unique permission identifier ("METHOD:/pattern") for this route.
func (r RouteDefinition) PermissionKey() identity.PermissionKey {
	return identity.NewPermissionKey(r.Method, r.Pattern)
}

// BusinessRoutes is the developer-controlled catalog of business API routes
// that the gateway is permitted to authorize and forward to FastAPI.
// Newly developed FastAPI endpoints remain inaccessible until registered here
// and seeded into the database permissions table.
var BusinessRoutes = []RouteDefinition{
	{Method: "GET", Pattern: "/api/users"},
	{Method: "POST", Pattern: "/api/users"},
	{Method: "GET", Pattern: "/api/users/{id}"},
	{Method: "PUT", Pattern: "/api/users/{id}"},
	{Method: "DELETE", Pattern: "/api/users/{id}"},
}
