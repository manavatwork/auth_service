package routing

import (
	"testing"

	"auth_service/internal/identity"

	"github.com/google/uuid"
)

func TestValidateCatalog(t *testing.T) {
	if err := ValidateCatalog(BusinessRoutes); err != nil {
		t.Fatalf("expected default BusinessRoutes to be valid, got: %v", err)
	}

	// Duplicate route must fail startup.
	dup := []RouteDefinition{
		{Method: "GET", Pattern: "/api/items"},
		{Method: "GET", Pattern: "/api/items"},
	}
	if err := ValidateCatalog(dup); err == nil {
		t.Fatal("expected duplicate route to fail validation")
	}

	// Conflicting ServeMux wildcard patterns must fail startup.
	conflict := []RouteDefinition{
		{Method: "GET", Pattern: "/api/orders/{id}/details"},
		{Method: "GET", Pattern: "/api/orders/latest/{section}"},
	}
	if err := ValidateCatalog(conflict); err == nil {
		t.Fatal("expected conflicting ServeMux patterns to fail validation")
	}

	// Catch-all wildcard must fail in v1.
	catchAll := []RouteDefinition{
		{Method: "GET", Pattern: "/api/files/{path...}"},
	}
	if err := ValidateCatalog(catchAll); err == nil {
		t.Fatal("expected catch-all wildcard to fail validation")
	}

	// Reserved /auth_service/ namespace must fail.
	reserved := []RouteDefinition{
		{Method: "GET", Pattern: "/auth_service/v1/custom"},
	}
	if err := ValidateCatalog(reserved); err == nil {
		t.Fatal("expected /auth_service/ route in business catalog to fail")
	}
}

func TestVerifyCatalogMatchesDB(t *testing.T) {
	routes := []RouteDefinition{
		{Method: "GET", Pattern: "/api/users"},
		{Method: "POST", Pattern: "/api/users"},
	}
	dbPerms := []identity.Permission{
		{ID: uuid.New(), Method: "GET", RoutePattern: "/api/users"},
	}
	if err := VerifyCatalogMatchesDB(routes, dbPerms); err == nil {
		t.Fatal("expected missing DB permission to fail startup verification")
	}

	dbPerms = append(dbPerms, identity.Permission{ID: uuid.New(), Method: "POST", RoutePattern: "/api/users"})
	if err := VerifyCatalogMatchesDB(routes, dbPerms); err != nil {
		t.Fatalf("expected matching DB permissions to pass, got: %v", err)
	}
}
