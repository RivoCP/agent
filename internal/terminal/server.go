package terminal

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

var (
	reTermUser = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,31}$`)
	upgrader   = websocket.Upgrader{
		ReadBufferSize:  4096,
		WriteBufferSize: 4096,
		CheckOrigin:     func(r *http.Request) bool { return true }, // Protected by single-use HMAC token + loopback bind
	}
)

// TokenClaims represents the signed single-use terminal session payload issued by the RivoCP panel.
type TokenClaims struct {
	JTI   string `json:"jti"`
	Exp   int64  `json:"exp"`
	Scope string `json:"scope"` // "server" (admin) or "website" (sandboxed user)
	User  string `json:"user"`  // "root" or "web<id>"
	Cwd   string `json:"cwd"`
}

type Server struct {
	secretPath string
	secret     []byte
	logger     *slog.Logger

	mu       sync.Mutex
	usedJTIs map[string]int64
}

// Start runs the loopback-only WebSocket PTY server until ctx is canceled.
func Start(ctx context.Context, listenAddr, secretPath string, logger *slog.Logger) {
	if listenAddr == "" {
		listenAddr = "127.0.0.1:8091"
	}
	if secretPath == "" {
		secretPath = "/etc/rivocpd/terminal.secret"
	}
	secret, err := ensureSecret(secretPath)
	if err != nil {
		logger.Warn("web terminal disabled: failed to initialize secret", "path", secretPath, "error", err)
		return
	}

	srv := &Server{
		secretPath: secretPath,
		secret:     secret,
		logger:     logger,
		usedJTIs:   make(map[string]int64),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/_terminal/ws", srv.handleWS)
	mux.HandleFunc("/ws/terminal", srv.handleWS)
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutCtx)
	}()

	logger.Info("web terminal PTY server listening", "addr", listenAddr)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Warn("web terminal server stopped", "error", err)
	}
}

func ensureSecret(path string) ([]byte, error) {
	if raw, err := os.ReadFile(path); err == nil {
		trimmed := strings.TrimSpace(string(raw))
		if len(trimmed) >= 32 {
			return []byte(trimmed), nil
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	hexSecret := hex.EncodeToString(buf)
	if err := os.WriteFile(path, []byte(hexSecret+"\n"), 0o640); err != nil {
		return nil, err
	}
	// Allow panel PHP-FPM group ("rivocp") to read the secret for HMAC token signing
	if grp, err := user.LookupGroup("rivocp"); err == nil {
		if gid, err := strconv.Atoi(grp.Gid); err == nil {
			_ = os.Chown(path, 0, gid)
			_ = os.Chown(filepath.Dir(path), 0, gid)
		}
	}
	return []byte(hexSecret), nil
}

// VerifyToken validates HMAC-SHA256 signature, expiry, single-use JTI, and scope/user/cwd safety.
func (s *Server) VerifyToken(token string) (*TokenClaims, error) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 2 {
		return nil, errors.New("malformed token")
	}
	payloadB64, sigHex := parts[0], parts[1]

	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(payloadB64))
	expected := mac.Sum(nil)
	gotSig, err := hex.DecodeString(sigHex)
	if err != nil || !hmac.Equal(expected, gotSig) {
		return nil, errors.New("invalid token signature")
	}

	rawJSON, err := base64.RawURLEncoding.DecodeString(payloadB64)
	if err != nil {
		return nil, fmt.Errorf("invalid base64 payload: %w", err)
	}
	var claims TokenClaims
	if err := json.Unmarshal(rawJSON, &claims); err != nil {
		return nil, fmt.Errorf("invalid claims json: %w", err)
	}
	now := time.Now().Unix()
	if claims.JTI == "" || claims.Exp < now {
		return nil, errors.New("token expired or missing jti")
	}
	if claims.Scope != "server" && claims.Scope != "website" {
		return nil, errors.New("invalid scope")
	}
	if claims.Scope == "website" {
		if !reTermUser.MatchString(claims.User) || claims.User == "root" {
			return nil, errors.New("invalid website terminal user")
		}
		cleanCwd := filepath.ToSlash(filepath.Clean(claims.Cwd))
		if !strings.HasPrefix(cleanCwd, "/var/www/") || strings.Contains(cleanCwd, "..") {
			return nil, errors.New("website terminal cwd outside /var/www")
		}
		claims.Cwd = cleanCwd
	} else {
		if claims.User == "" {
			claims.User = "root"
		}
		if claims.Cwd == "" {
			claims.Cwd = "/root"
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	for k, exp := range s.usedJTIs {
		if exp < now {
			delete(s.usedJTIs, k)
		}
	}
	if _, seen := s.usedJTIs[claims.JTI]; seen {
		return nil, errors.New("token already consumed")
	}
	s.usedJTIs[claims.JTI] = claims.Exp + 60
	return &claims, nil
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	claims, err := s.VerifyToken(token)
	if err != nil {
		http.Error(w, "unauthorized: "+err.Error(), http.StatusUnauthorized)
		return
	}

	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.logger.Warn("terminal websocket upgrade failed", "error", err)
		return
	}
	defer conn.Close()

	s.logger.Info("terminal session started", "scope", claims.Scope, "user", claims.User, "cwd", claims.Cwd)
	if err := runPTYSession(conn, claims); err != nil {
		s.logger.Info("terminal session ended", "user", claims.User, "reason", err.Error())
	}
}
