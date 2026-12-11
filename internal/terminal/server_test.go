package terminal

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"testing"
	"time"
)

func signTestToken(secret []byte, claims TokenClaims) string {
	raw, _ := json.Marshal(claims)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payload))
	return payload + "." + hex.EncodeToString(mac.Sum(nil))
}

func TestVerifyTokenSecurityInvariants(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	srv := &Server{secret: secret, logger: slog.Default(), usedJTIs: make(map[string]int64)}

	// 1. Valid website token succeeds once, replay fails
	tok := signTestToken(secret, TokenClaims{
		JTI:   "tok-1",
		Exp:   time.Now().Unix() + 30,
		Scope: "website",
		User:  "web1",
		Cwd:   "/var/www/clients/client1/web1/web",
	})
	claims, err := srv.VerifyToken(tok)
	if err != nil || claims.User != "web1" {
		t.Fatalf("expected valid website token, got err=%v", err)
	}
	if _, err := srv.VerifyToken(tok); err == nil {
		t.Fatal("expected replay token to be rejected")
	}

	// 2. Website scope with root user must be rejected
	rootWebsite := signTestToken(secret, TokenClaims{
		JTI: "tok-2", Exp: time.Now().Unix() + 30, Scope: "website", User: "root", Cwd: "/var/www/clients/client1/web1/web",
	})
	if _, err := srv.VerifyToken(rootWebsite); err == nil {
		t.Fatal("expected website scope with root user to be rejected")
	}

	// 3. Website scope escaping /var/www must be rejected
	escape := signTestToken(secret, TokenClaims{
		JTI: "tok-3", Exp: time.Now().Unix() + 30, Scope: "website", User: "web1", Cwd: "/etc",
	})
	if _, err := srv.VerifyToken(escape); err == nil {
		t.Fatal("expected website scope outside /var/www to be rejected")
	}

	// 4. Expired token must be rejected
	expired := signTestToken(secret, TokenClaims{
		JTI: "tok-4", Exp: time.Now().Unix() - 5, Scope: "server", User: "root", Cwd: "/root",
	})
	if _, err := srv.VerifyToken(expired); err == nil {
		t.Fatal("expected expired token to be rejected")
	}
}
