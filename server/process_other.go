//go:build !unix

package server

import (
	"errors"
	"os/exec"
)

// setOwnProcessGroup на этой платформе ничего не делает.
func setOwnProcessGroup(cmd *exec.Cmd) {}

// processAlive всегда считает процесс завершённым: усыновление не поддерживается.
func processAlive(pid int, path string) bool {
	return false
}

func interruptProcess(pid int) error {
	return errors.New("not supported on this platform")
}

func killProcess(pid int) error {
	return errors.New("not supported on this platform")
}
