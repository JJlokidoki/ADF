//go:build unix

package server

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"sync"
	"syscall"
)

// setOwnProcessGroup помещает процесс скрипта в отдельную группу процессов:
// сигналы, адресованные серверу (например, Ctrl+C в терминале), его не задевают.
func setOwnProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// processAlive сообщает, работает ли процесс pid, выполняющий path.
func processAlive(pid int, path string) bool {
	if err := syscall.Kill(pid, 0); err != nil {
		return false
	}
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		// Без /proc (не Linux) остаётся верить проверке сигналом
		if !procFSAvailable() {
			return true
		}
		// Процесс исчез между проверкой pid и чтением cmdline
		return false
	}
	// Сверяем командную строку, чтобы не принять чужой процесс за переиспользованный pid.
	// У зомби она пуста - такой процесс считается завершившимся
	return bytes.Contains(cmdline, []byte(path))
}

var procFSCheck sync.Once

// procFSAvailable сообщает, смонтирован ли /proc.
func procFSAvailable() bool {
	var available bool
	procFSCheck.Do(func() {
		_, err := os.Stat("/proc/self")
		available = err == nil
	})
	return available
}

// interruptProcess отправляет процессу скрипта и его группе SIGINT.
func interruptProcess(pid int) error {
	return syscall.Kill(-pid, syscall.SIGINT)
}

// killProcess безусловно завершает процесс скрипта и его группу.
func killProcess(pid int) error {
	return syscall.Kill(-pid, syscall.SIGKILL)
}
