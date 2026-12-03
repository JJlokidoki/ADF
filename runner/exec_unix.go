//go:build unix

package runner

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// setupProcessGroup запускает скрипт в отдельной группе процессов и при отмене
// контекста завершает её целиком: вместе с процессами, которые породил скрипт.
func setupProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		if errors.Is(err, syscall.ESRCH) {
			// Группа процессов уже завершилась
			return os.ErrProcessDone
		}
		return err
	}
}
