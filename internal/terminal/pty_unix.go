//go:build linux || darwin

package terminal

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/creack/pty"
	"github.com/gorilla/websocket"
)

type controlMsg struct {
	Type string `json:"type"`
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

func runPTYSession(conn *websocket.Conn, claims *TokenClaims) error {
	var cmd *exec.Cmd
	if claims.Scope == "website" && claims.User != "root" {
		// Strictly isolated shell as the domain's Linux user inside its document root
		cmd = exec.Command("su", "-s", "/bin/bash", claims.User)
	} else {
		cmd = exec.Command("/bin/bash", "-l")
	}

	if fi, err := os.Stat(claims.Cwd); err == nil && fi.IsDir() {
		cmd.Dir = claims.Cwd
	}
	cmd.Env = append(os.Environ(),
		"TERM=xterm-256color",
		"COLORTERM=truecolor",
		"LANG=C.UTF-8",
	)

	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Cols: 110, Rows: 28})
	if err != nil {
		_ = conn.WriteMessage(websocket.TextMessage, []byte("\r\n\x1b[31mFailed to start PTY: "+err.Error()+"\x1b[0m\r\n"))
		return err
	}
	defer func() {
		_ = ptmx.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	// Configure colored prompt, dircolors, and ls/grep color aliases (leading space avoids bash history)
	colorSetup := ` eval "$(dircolors -b 2>/dev/null)"; alias ls='ls --color=auto' ll='ls -la --color=auto' grep='grep --color=auto' diff='diff --color=auto'`
	if claims.Scope == "website" {
		initCmd := colorSetup + `; export PS1='\[\e[1;32m\]\u@\h\[\e[0m\]:\[\e[1;36m\]\w\[\e[0m\]\$ '`
		if claims.Cwd != "" {
			initCmd += fmt.Sprintf(`; cd %q`, claims.Cwd)
		}
		_, _ = ptmx.Write([]byte(initCmd + " && clear\n"))
	} else {
		initCmd := colorSetup + `; export PS1='\[\e[1;31m\]\u@\h\[\e[0m\]:\[\e[1;36m\]\w\[\e[0m\]\# '`
		_, _ = ptmx.Write([]byte(initCmd + " && clear\n"))
	}

	done := make(chan struct{})
	// PTY -> WebSocket
	go func() {
		defer close(done)
		buf := make([]byte, 4096)
		for {
			n, rerr := ptmx.Read(buf)
			if n > 0 {
				if werr := conn.WriteMessage(websocket.TextMessage, buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				if rerr != io.EOF {
					_ = conn.WriteMessage(websocket.TextMessage, []byte("\r\n\x1b[33m[Session beendet]\x1b[0m\r\n"))
				}
				return
			}
		}
	}()

	// WebSocket -> PTY
	for {
		msgType, data, rerr := conn.ReadMessage()
		if rerr != nil {
			return rerr
		}
		if msgType == websocket.TextMessage && len(data) > 0 && data[0] == '{' && strings.Contains(string(data), `"resize"`) {
			var ctl controlMsg
			if json.Unmarshal(data, &ctl) == nil && ctl.Type == "resize" && ctl.Cols > 0 && ctl.Rows > 0 {
				_ = pty.Setsize(ptmx, &pty.Winsize{Cols: ctl.Cols, Rows: ctl.Rows})
				continue
			}
		}
		if _, werr := ptmx.Write(data); werr != nil {
			return werr
		}
	}
}
