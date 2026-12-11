//go:build !linux && !darwin

package terminal

import (
	"errors"

	"github.com/gorilla/websocket"
)

func runPTYSession(conn *websocket.Conn, _ *TokenClaims) error {
	_ = conn.WriteMessage(websocket.TextMessage, []byte("PTY sessions are supported on Linux/macOS hosts only.\r\n"))
	return errors.New("pty unsupported on this OS")
}
