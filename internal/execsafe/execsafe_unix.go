//go:build !windows

package execsafe

import (
	"os/exec"
	"syscall"
	"time"
)

// configureCmd places the child in its own process group so context timeouts
// terminate the entire subtree (e.g. acme.sh + sleep/curl children) and never
// deadlock waiting for orphaned processes holding stdout/stderr pipes open.
func configureCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 3 * time.Second
}
