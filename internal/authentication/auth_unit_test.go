package authentication

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"auth_service/internal/config"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

func TestPasswordHasher_HashAndVerify(t *testing.T) {
	hasher := NewPasswordHasher(config.Argon2Config{
		MemoryKiB:                  19456,
		Iterations:                 2,
		Parallelism:                1,
		SaltLength:                 16,
		KeyLength:                  32,
		MaxConcurrentVerifications: 2,
	})

	ctx := context.Background()
	cred1, err := hasher.Hash(ctx, "SuperSecretPassword!1")
	if err != nil {
		t.Fatalf("Hash failed: %v", err)
	}
	cred2, err := hasher.Hash(ctx, "SuperSecretPassword!1")
	if err != nil {
		t.Fatalf("Hash 2 failed: %v", err)
	}
	if string(cred1.Salt) == string(cred2.Salt) {
		t.Fatal("expected unique random salt per password")
	}

	ok, err := hasher.Verify(ctx, "SuperSecretPassword!1", cred1)
	if err != nil || !ok {
		t.Fatalf("expected valid password to verify, ok=%v err=%v", ok, err)
	}

	ok, err = hasher.Verify(ctx, "WrongPassword!1", cred1)
	if err != nil || ok {
		t.Fatalf("expected wrong password to fail, ok=%v err=%v", ok, err)
	}

	if _, err := hasher.Hash(ctx, "short"); err == nil {
		t.Fatal("expected weak password error")
	}
}

func TestTokenManager_SignVerifyRotationAndRejections(t *testing.T) {
	pub1, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	tm1 := NewTokenManagerFromKeys("auth-service", "api-gateway", "k1", 10*time.Minute, priv1, nil)
	tm1.SetNowFunc(func() time.Time { return now })

	userID := uuid.New()
	tok, _, err := tm1.IssueAccessToken(userID)
	if err != nil {
		t.Fatalf("IssueAccessToken failed: %v", err)
	}

	// Verify with same key.
	gotID, claims, err := tm1.VerifyAccessToken(tok)
	if err != nil {
		t.Fatalf("VerifyAccessToken failed: %v", err)
	}
	if gotID != userID || claims.Issuer != "auth-service" {
		t.Fatalf("unexpected claims: gotID=%s iss=%s", gotID, claims.Issuer)
	}

	// Key rotation: tm2 signs with k2, still trusts k1 public key.
	tm2 := NewTokenManagerFromKeys("auth-service", "api-gateway", "k2", 10*time.Minute, priv2, map[string]ed25519.PublicKey{
		"k1": pub1,
	})
	tm2.SetNowFunc(func() time.Time { return now })
	if gotID, _, err := tm2.VerifyAccessToken(tok); err != nil || gotID != userID {
		t.Fatalf("expected rotated verifier to accept k1 token, got err=%v", err)
	}

	// Expired token must fail.
	tm1.SetNowFunc(func() time.Time { return now.Add(11 * time.Minute) })
	if _, _, err := tm1.VerifyAccessToken(tok); err == nil {
		t.Fatal("expected expired JWT to be rejected")
	}
	tm1.SetNowFunc(func() time.Time { return now })

	// Token signed with wrong private key (same kid) must fail.
	badTM := NewTokenManagerFromKeys("auth-service", "api-gateway", "k1", 10*time.Minute, priv2, nil)
	badTM.SetNowFunc(func() time.Time { return now })
	badTok, _, _ := badTM.IssueAccessToken(userID)
	if _, _, err := tm1.VerifyAccessToken(badTok); err == nil {
		t.Fatal("expected JWT signed with wrong key to be rejected")
	}

	// HS256 algorithm confusion attack must fail.
	hsTok := jwt.NewWithClaims(jwt.SigningMethodHS256, AccessClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "auth-service",
			Subject:   userID.String(),
			Audience:  jwt.ClaimStrings{"api-gateway"},
			ExpiresAt: jwt.NewNumericDate(now.Add(5 * time.Minute)),
		},
	})
	hsTok.Header["kid"] = "k1"
	hsSigned, _ := hsTok.SignedString([]byte("secret"))
	if _, _, err := tm1.VerifyAccessToken(hsSigned); err == nil {
		t.Fatal("expected HS256 JWT to be rejected")
	}
}
