package runner

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/JJlokidoki/ADF/database"
)

type Runner struct {
	db            *database.DB
	scriptPath    string
	ips           []string
	timeout       time.Duration
	maxConcurrent int
	roundTime     time.Duration
	flagRegex     *regexp.Regexp
	flagChan      chan<- string
}

func New(db *database.DB, scriptPath string, ips []string, timeout time.Duration, maxConcurrent int, roundTime time.Duration, flagRegex *regexp.Regexp, flagChan chan<- string) *Runner {
	return &Runner{
		db:            db,
		scriptPath:    scriptPath,
		ips:           ips,
		timeout:       timeout,
		maxConcurrent: maxConcurrent,
		roundTime:     roundTime,
		flagRegex:     flagRegex,
		flagChan:      flagChan,
	}
}

func (r *Runner) Run(ctx context.Context) error {
	sem := make(chan struct{}, r.maxConcurrent)
	roundNum := 0

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		roundNum++
		roundStart := time.Now()
		slog.Info("starting round", "round", roundNum, "targets", len(r.ips))

		done := make(chan struct{})
		var activeJobs int

		for _, ip := range r.ips {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case sem <- struct{}{}:
			}

			activeJobs++
			go func(targetIP string) {
				defer func() {
					<-sem
					done <- struct{}{}
				}()
				if err := r.executeScript(ctx, targetIP); err != nil {
					slog.Error("script execution failed", "ip", targetIP, "error", err)
				}
			}(ip)
		}

		for i := 0; i < activeJobs; i++ {
			select {
			case <-done:
			case <-ctx.Done():
				return ctx.Err()
			}
		}

		elapsed := time.Since(roundStart)
		slog.Info("round completed", "round", roundNum, "duration", elapsed.Round(time.Second))

		if r.roundTime > 0 {
			waitTime := r.roundTime - elapsed
			if waitTime > 0 {
				slog.Info("waiting for next round", "wait_time", waitTime.Round(time.Second))
				select {
				case <-time.After(waitTime):
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
	}
}

func (r *Runner) executeScript(ctx context.Context, targetIP string) error {
	scriptCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	var cmd *exec.Cmd
	if strings.HasSuffix(r.scriptPath, ".py") {
		cmd = exec.CommandContext(scriptCtx, "python3", r.scriptPath, targetIP)
	} else if strings.HasSuffix(r.scriptPath, ".sh") {
		cmd = exec.CommandContext(scriptCtx, "bash", r.scriptPath, targetIP)
	} else {
		cmd = exec.CommandContext(scriptCtx, r.scriptPath, targetIP)
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("creating stdout pipe: %w", err)
	}

	stderr, err := cmd.StderrPipe()
	if err != nil {
		return fmt.Errorf("creating stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting script: %w", err)
	}

	runID, err := r.db.CreateScriptRun(r.scriptPath, targetIP, cmd.Process.Pid)
	if err != nil {
		slog.Error("failed to create script run", "error", err)
	}

	var outputBuf bytes.Buffer
	doneChan := make(chan struct{})
	flagsNotFound := 0

	go func() {
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			outputBuf.WriteString(line + "\n")

			if line != "" {
				flags := r.flagRegex.FindAllString(line, -1)
				if len(flags) > 0 {
					for _, flag := range flags {
						isDuplicate, err := r.db.AddFlag(flag, r.scriptPath, targetIP)
						if err == nil {
							if isDuplicate {
								slog.Info("duplicate flag found", "ip", targetIP, "flag", flag)
							} else {
								// Только новые флаги отправляем в канал на сабмит
								select {
								case r.flagChan <- flag:
								case <-scriptCtx.Done():
									return
								}
							}
						}
					}
				} else {
					flagsNotFound++
					slog.Warn("no flag found in output", "ip", targetIP, "line", line)
				}
			}
		}
		close(doneChan)
	}()

	stderrData, _ := io.ReadAll(stderr)
	outputBuf.Write(stderrData)

	<-doneChan
	err = cmd.Wait()

	exitStatus := "COMPLETED"
	exitCode := 0

	if err != nil {
		if scriptCtx.Err() == context.DeadlineExceeded {
			exitStatus = "TIMEOUT"
		} else {
			exitStatus = "CRASHED"
			// Получаем exit code
			if exitErr, ok := err.(*exec.ExitError); ok {
				exitCode = exitErr.ExitCode()
			}
		}
	}

	// Выводим вывод в консоль если exit code != 0
	if exitCode != 0 {
		fmt.Printf("\033[31m[ERROR] Script exited with code %d for target %s\033[0m\n", exitCode, targetIP)
		output := outputBuf.String()
		if output != "" {
			fmt.Printf("=== Output ===\n\033[31m%s\n\033[0m", output)
		}
	}

	if runID > 0 {
		if err := r.db.FinishScriptRun(runID, exitStatus, outputBuf.String(), flagsNotFound); err != nil {
			slog.Error("failed to finish script run", "error", err)
		}
	}

	return nil
}
