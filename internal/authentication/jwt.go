package authentication

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"auth_service/internal/config"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
)

var (
	ErrInvalidToken = errors.New("invalid or expired access token")
)

// AccessClaims are the identity-only JWT claims (no roles or permissions).
type AccessClaims struct {
	jwt.RegisteredClaims
}

// TokenManager signs and verifies Ed25519 access JWTs with kid-based key rotation.
type TokenManager struct {
	issuer     string
	audience   string
	accessTTL  time.Duration
	activeKID  string
	privateKey ed25519.PrivateKey
	publicKeys map[string]ed25519.PublicKey
	nowFunc    func() time.Time
}

// NewTokenManagerFromConfig loads the active Ed25519 private key and any additional rotation public keys.
func NewTokenManagerFromConfig(cfg config.JWTConfig) (*TokenManager, error) {
	priv, err := loadEd25519PrivateKey(cfg.PrivateKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load jwt private key: %w", err)
	}

	pubKeys := make(map[string]ed25519.PublicKey)
	pubKeys[cfg.ActiveKID] = priv.Public().(ed25519.PublicKey)

	for kid, path := range cfg.PublicKeys {
		pub, err := loadEd25519PublicKey(path)
		if err != nil {
			return nil, fmt.Errorf("load jwt public key for kid %q: %w", kid, err)
		}
		pubKeys[kid] = pub
	}

	return &TokenManager{
		issuer:     cfg.Issuer,
		audience:   cfg.Audience,
		accessTTL:  cfg.AccessTokenTTL(),
		activeKID:  cfg.ActiveKID,
		privateKey: priv,
		publicKeys: pubKeys,
		nowFunc:    time.Now,
	}, nil
}

// NewTokenManagerFromKeys constructs a TokenManager directly from in-memory Ed25519 keys (useful in tests).
func NewTokenManagerFromKeys(
	issuer, audience, activeKID string,
	accessTTL time.Duration,
	priv ed25519.PrivateKey,
	extraPublicKeys map[string]ed25519.PublicKey,
) *TokenManager {
	pubKeys := make(map[string]ed25519.PublicKey, len(extraPublicKeys)+1)
	for k, v := range extraPublicKeys {
		pubKeys[k] = v
	}
	pubKeys[activeKID] = priv.Public().(ed25519.PublicKey)
	return &TokenManager{
		issuer:     issuer,
		audience:   audience,
		accessTTL:  accessTTL,
		activeKID:  activeKID,
		privateKey: priv,
		publicKeys: pubKeys,
		nowFunc:    time.Now,
	}
}

// SetNowFunc overrides the clock (primarily for deterministic expiration tests).
func (tm *TokenManager) SetNowFunc(fn func() time.Time) {
	tm.nowFunc = fn
}

// AccessTTL returns the configured access token lifetime.
func (tm *TokenManager) AccessTTL() time.Duration {
	return tm.accessTTL
}

// IssueAccessToken signs a new Ed25519 JWT containing identity-only claims.
func (tm *TokenManager) IssueAccessToken(userID uuid.UUID) (string, time.Time, error) {
	now := tm.nowFunc().UTC()
	exp := now.Add(tm.accessTTL)

	claims := AccessClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    tm.issuer,
			Subject:   userID.String(),
			Audience:  jwt.ClaimStrings{tm.audience},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(exp),
			ID:        uuid.NewString(),
		},
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = tm.activeKID

	signed, err := tok.SignedString(tm.privateKey)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("sign access jwt: %w", err)
	}
	return signed, exp, nil
}

// VerifyAccessToken validates signature, EdDSA algorithm, kid, issuer, audience, expiry, and subject UUID.
func (tm *TokenManager) VerifyAccessToken(tokenStr string) (uuid.UUID, *AccessClaims, error) {
	claims := &AccessClaims{}
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(tm.issuer),
		jwt.WithAudience(tm.audience),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(tm.nowFunc),
	)

	tok, err := parser.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		kidRaw, ok := t.Header["kid"]
		if !ok {
			return nil, fmt.Errorf("%w: missing kid header", ErrInvalidToken)
		}
		kid, ok := kidRaw.(string)
		if !ok || kid == "" {
			return nil, fmt.Errorf("%w: invalid kid header", ErrInvalidToken)
		}
		pub, exists := tm.publicKeys[kid]
		if !exists {
			return nil, fmt.Errorf("%w: unknown kid %q", ErrInvalidToken, kid)
		}
		return pub, nil
	})
	if err != nil || !tok.Valid {
		return uuid.Nil, nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	userID, err := uuid.Parse(claims.Subject)
	if err != nil {
		return uuid.Nil, nil, fmt.Errorf("%w: invalid subject uuid", ErrInvalidToken)
	}
	return userID, claims, nil
}

// GenerateEd25519KeyPairFiles creates a new Ed25519 private/public PEM keypair on disk.
func GenerateEd25519KeyPairFiles(outDir, prefix string) (privPath, pubPath string, err error) {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create key dir %q: %w", outDir, err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("generate ed25519 keypair: %w", err)
	}

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return "", "", fmt.Errorf("marshal private key: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", fmt.Errorf("marshal public key: %w", err)
	}

	privPath = filepath.Join(outDir, prefix+"_private.pem")
	pubPath = filepath.Join(outDir, prefix+"_public.pem")

	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		return "", "", fmt.Errorf("write private key %q: %w", privPath, err)
	}
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		return "", "", fmt.Errorf("write public key %q: %w", pubPath, err)
	}
	return privPath, pubPath, nil
}

func loadEd25519PrivateKey(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid PEM block in private key file")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS8 private key: %w", err)
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not Ed25519")
	}
	return key, nil
}

func loadEd25519PublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid PEM block in public key file")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX public key: %w", err)
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("public key is not Ed25519")
	}
	return key, nil
}
