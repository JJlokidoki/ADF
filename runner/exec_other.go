//go:build !unix

package runner

import "os/exec"

// setupProcessGroup на этой платформе ничего не делает: при отмене контекста
// завершается только сам скрипт.
func setupProcessGroup(cmd *exec.Cmd) {}
