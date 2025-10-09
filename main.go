package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/JJlokidoki/ADF/config"
	"github.com/JJlokidoki/ADF/database"
	"github.com/JJlokidoki/ADF/runner"
	"github.com/JJlokidoki/ADF/submitter"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:   "farm",
	Short: "Automation tool for attack-defense CTF",
}

var runCmd = &cobra.Command{
	Use:   "run <script_path>",
	Short: "Start the attack loop",
	Args:  cobra.ExactArgs(1),
	RunE:  runAttack,
}

var logsCmd = &cobra.Command{
	Use:   "logs <script_path>",
	Short: "Display recent logs for a script",
	Args:  cobra.ExactArgs(1),
	RunE:  showLogs,
}

var statsCmd = &cobra.Command{
	Use:   "stats [script_path]",
	Short: "Display statistics for a script or list all scripts",
	Args:  cobra.MaximumNArgs(1),
	RunE:  showStats,
}

var testCmd = &cobra.Command{
	Use:   "test <script_path>",
	Short: "Test exploit script against all targets once",
	Args:  cobra.ExactArgs(1),
	RunE:  testExploit,
}

var shitCmd = &cobra.Command{
	Use:   "shit <script_path>",
	Short: "Run noise script without flag extraction or logging",
	Args:  cobra.ExactArgs(1),
	RunE:  runNoiseScript,
}

func init() {
	rootCmd.CompletionOptions.DisableDefaultCmd = true
	rootCmd.AddCommand(runCmd, logsCmd, statsCmd, testCmd, shitCmd)
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func runAttack(cmd *cobra.Command, args []string) error {
	scriptPath := args[0]

	// Проверяем существование файла
	if _, err := os.Stat(scriptPath); os.IsNotExist(err) {
		return fmt.Errorf("script file not found: %s", scriptPath)
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	db, err := database.Init()
	if err != nil {
		return fmt.Errorf("initializing database: %w", err)
	}
	defer db.Close()

	targets, err := cfg.ParseTargets()
	if err != nil {
		return fmt.Errorf("parsing targets: %w", err)
	}

	timeout, err := time.ParseDuration(cfg.Runner.ScriptTimeout)
	if err != nil {
		return fmt.Errorf("parsing timeout: %w", err)
	}

	flagRegex, err := regexp.Compile(cfg.Runner.FlagRegex)
	if err != nil {
		return fmt.Errorf("compiling flag regex: %w", err)
	}

	roundTime := time.Duration(cfg.Submitter.RoundTime) * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	flagChan := make(chan string, 100)

	r := runner.New(db, scriptPath, targets, timeout, cfg.Runner.MaxConcurrentPerScript, roundTime, flagRegex, flagChan)
	s := submitter.New(db, cfg, flagChan)

	go func() {
		if err := s.Run(ctx); err != nil && err != context.Canceled {
			slog.Error("submitter error", "error", err)
		}
	}()

	go func() {
		if err := r.Run(ctx); err != nil && err != context.Canceled {
			slog.Error("runner error", "error", err)
		}
	}()

	slog.Info("farm started", "script", scriptPath, "targets", len(targets))

	<-sigChan
	slog.Info("shutting down...")
	cancel()
	time.Sleep(2 * time.Second)

	return nil
}

func showLogs(cmd *cobra.Command, args []string) error {
	scriptPath := args[0]

	db, err := database.Init()
	if err != nil {
		return fmt.Errorf("initializing database: %w", err)
	}
	defer db.Close()

	runs, err := db.GetRecentLogs(scriptPath, 20)
	if err != nil {
		return fmt.Errorf("getting logs: %w", err)
	}

	if len(runs) == 0 {
		fmt.Println("No logs found for this script")
		return nil
	}

	for _, run := range runs {
		fmt.Printf("=== Run #%d ===\n", run.ID)
		fmt.Printf("Target: %s\n", run.TargetIP)
		fmt.Printf("Started: %s\n", run.StartedAt.Format(time.RFC3339))
		if run.FinishedAt.Valid {
			fmt.Printf("Finished: %s\n", run.FinishedAt.Time.Format(time.RFC3339))
		}
		fmt.Printf("Status: %s\n", run.ExitStatus)
		if run.FlagsNotFound > 0 {
			fmt.Printf("⚠️  Flags not found: %d lines\n", run.FlagsNotFound)
		}
		if run.Output.Valid {
			fmt.Printf("Output:\n%s\n", run.Output.String)
		}
		fmt.Println()
	}

	return nil
}

func showStats(cmd *cobra.Command, args []string) error {
	db, err := database.Init()
	if err != nil {
		return fmt.Errorf("initializing database: %w", err)
	}
	defer db.Close()

	// Если аргумент не передан, показываем список скриптов
	if len(args) == 0 {
		return showScriptList(db)
	}

	scriptPath := args[0]

	stats, err := db.GetFlagStats(scriptPath)
	if err != nil {
		return fmt.Errorf("getting flag stats: %w", err)
	}

	firstRun, err := db.GetFirstRunTime(scriptPath)
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			fmt.Println("No runs found for this script")
			return nil
		}
		return fmt.Errorf("getting first run time: %w", err)
	}

	lastValid, err := db.GetLastValidFlagTime(scriptPath)
	if err != nil {
		return fmt.Errorf("getting last valid flag time: %w", err)
	}

	// GMT+3 timezone
	gmt3 := time.FixedZone("GMT+3", 3*60*60)

	fmt.Println("=== Overall Statistics ===")
	fmt.Printf("First run: %s\n", firstRun.In(gmt3).Format("15:04:05"))
	fmt.Printf("Total flags: %d\n", stats.Total)
	fmt.Printf("  ✅ Accepted: %d\n", stats.Valid)
	fmt.Printf("  ⏳ Queued: %d\n", stats.Sent)
	fmt.Printf("  ❌ Rejected: %d\n", stats.Invalid)
	fmt.Printf("  📝 New: %d\n", stats.New)
	fmt.Printf("  🔄 Duplicate: %d\n", stats.Duplicate)

	if lastValid.Valid {
		fmt.Printf("Last valid flag: %s (%s ago)\n",
			lastValid.Time.In(gmt3).Format("15:04:05"),
			time.Since(lastValid.Time).Round(time.Second))
	} else {
		fmt.Println("Last valid flag: never")
	}

	ipStats, err := db.GetPerIPStats(scriptPath)
	if err != nil {
		return fmt.Errorf("getting per-IP stats: %w", err)
	}

	if len(ipStats) > 0 {
		fmt.Println("\n=== Per-IP Statistics ===")
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "IP Address\tTotal Flags\tValid Flags")
		fmt.Fprintln(w, "----------\t-----------\t-----------")
		for _, s := range ipStats {
			fmt.Fprintf(w, "%s\t%d\t%d\n", s.IP, s.TotalFlags, s.ValidFlags)
		}
		w.Flush()
	}

	return nil
}

func showScriptList(db *database.DB) error {
	scripts, err := db.GetAllScripts()
	if err != nil {
		return fmt.Errorf("getting scripts: %w", err)
	}

	if len(scripts) == 0 {
		fmt.Println("No scripts have been run yet")
		return nil
	}

	// GMT+3 timezone
	gmt3 := time.FixedZone("GMT+3", 3*60*60)

	fmt.Println("=== Scripts ===")
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "Script Path\tTotal Runs\tLast Run\tTotal Flags\tLast Valid Flag")
	fmt.Fprintln(w, "-----------\t----------\t--------\t-----------\t---------------")

	for _, script := range scripts {
		lastRun := "never"
		if script.LastRun.Valid {
			lastRun = script.LastRun.Time.In(gmt3).Format("15:04:05")
		}

		lastValidFlag := "never"
		if script.LastValidFlag.Valid {
			lastValidFlag = script.LastValidFlag.Time.In(gmt3).Format("15:04:05")
		}

		fmt.Fprintf(w, "%s\t%d\t%s\t%d\t%s\n",
			script.Path, script.TotalRuns, lastRun, script.TotalFlags, lastValidFlag)
	}
	w.Flush()

	fmt.Printf("\nUse 'farm stats <script_path>' to see detailed statistics\n")
	return nil
}

func testExploit(cmd *cobra.Command, args []string) error {
	scriptPath := args[0]

	// Проверяем существование файла
	if _, err := os.Stat(scriptPath); os.IsNotExist(err) {
		return fmt.Errorf("script file not found: %s", scriptPath)
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	targets, err := cfg.ParseTargets()
	if err != nil {
		return fmt.Errorf("parsing targets: %w", err)
	}

	timeout, err := time.ParseDuration(cfg.Runner.ScriptTimeout)
	if err != nil {
		return fmt.Errorf("parsing timeout: %w", err)
	}

	flagRegex, err := regexp.Compile(cfg.Runner.FlagRegex)
	if err != nil {
		return fmt.Errorf("compiling flag regex: %w", err)
	}

	fmt.Printf("Testing %s against %d targets...\n", scriptPath, len(targets))
	fmt.Printf("Flag regex: %s\n", cfg.Runner.FlagRegex)
	fmt.Printf("Submitting flags to: %s:%d%s\n\n", cfg.Submitter.Host, cfg.Submitter.Port, cfg.Submitter.Path)

	successCount := 0
	errorCount := 0
	totalFlags := 0
	totalLinesNoFlags := 0
	validFlags := 0
	invalidFlags := 0
	errorFlags := 0

	httpClient := &http.Client{}

	for i, target := range targets {
		fmt.Printf("[%d/%d] Testing %s... ", i+1, len(targets), target)

		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		output, flags, linesNoFlags, exitCode, err := runTestScript(ctx, scriptPath, target, flagRegex)
		cancel()

		hasError := false
		if err != nil {
			hasError = true
			if exitCode > 0 {
				fmt.Printf("❌ \033[31mERROR (exit code: %d)\033[0m\n", exitCode)
			} else {
				fmt.Printf("❌ ERROR\n")
			}
			fmt.Printf("  Error: %v\n", err)
			errorCount++
		} else {
			fmt.Printf("✅ OK (%d flags", len(flags))
			if linesNoFlags > 0 {
				fmt.Printf(", ⚠️  %d lines without flags", linesNoFlags)
			}
			fmt.Printf(")\n")
			successCount++
			totalFlags += len(flags)
			totalLinesNoFlags += linesNoFlags

			if len(flags) > 0 {
				for _, flag := range flags {
					status := submitTestFlag(httpClient, cfg, flag)
					statusEmoji := ""
					statusText := ""
					switch status {
					case "VALID":
						statusEmoji = "✅"
						statusText = "ACCEPTED"
						validFlags++
					case "INVALID":
						statusEmoji = "❌"
						statusText = "REJECTED"
						invalidFlags++
					case "SENT":
						statusEmoji = "⏳"
						statusText = "QUEUED"
						validFlags++
					default:
						statusEmoji = "⚠️"
						statusText = "ERROR"
						errorFlags++
					}
					fmt.Printf("  %s %s [%s]\n", statusEmoji, flag, statusText)
				}
			}
		}

		if hasError {
			fmt.Printf("\033[31m  Output:\033[0m\n")
			if output != "" {
				for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
					fmt.Printf("\033[31m    %s\033[0m\n", line)
				}
			} else {
				fmt.Printf("\033[31m    (no output)\033[0m\n")
			}
		} else {
			fmt.Printf("\033[31m  Output:\033[0m\n")
			if output != "" {
				for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
					fmt.Printf("\033[31m    %s\033[0m\n", line)
				}
			} else {
				fmt.Printf("    (no output)\n")
			}
		}
		fmt.Println()
	}

	fmt.Println("=== Test Summary ===")
	fmt.Printf("Total targets: %d\n", len(targets))
	fmt.Printf("Success: %d\n", successCount)
	fmt.Printf("Errors: %d\n", errorCount)
	fmt.Printf("\nFlags:\n")
	fmt.Printf("  Total found: %d\n", totalFlags)
	fmt.Printf("  ✅ Accepted: %d\n", validFlags)
	fmt.Printf("  ❌ Rejected: %d\n", invalidFlags)
	fmt.Printf("  ⚠️  Errors: %d\n", errorFlags)
	if totalLinesNoFlags > 0 {
		fmt.Printf("\n⚠️  Total lines without flags: %d\n", totalLinesNoFlags)
	}

	return nil
}

type flagResponse struct {
	Flag string `json:"flag"`
	Msg  string `json:"msg"`
}

func submitTestFlag(client *http.Client, cfg *config.Config, flag string) string {
	url := fmt.Sprintf("http://%s:%d%s", cfg.Submitter.Host, cfg.Submitter.Port, cfg.Submitter.Path)

	payload, err := json.Marshal([]string{flag})
	if err != nil {
		return "ERROR"
	}

	req, err := http.NewRequest(cfg.Submitter.Method, url, bytes.NewBuffer(payload))
	if err != nil {
		return "ERROR"
	}

	req.Header.Set("Content-Type", "application/json")
	if cfg.Submitter.TokenHeader != "" && cfg.Submitter.Token != "" {
		req.Header.Set(cfg.Submitter.TokenHeader, cfg.Submitter.Token)
	}

	var body []byte
	retryCount := 0

	for {
		resp, err := client.Do(req)
		if err != nil {
			return "ERROR"
		}

		body, err = io.ReadAll(resp.Body)
		resp.Body.Close()

		if err != nil {
			return "ERROR"
		}

		// Если получили 429, ждем 2 секунды и повторяем
		if resp.StatusCode == 429 {
			retryCount++
			fmt.Printf("  ⏳ Rate limit exceeded, retrying (%d)...\n", retryCount)
			time.Sleep(2 * time.Second)

			// Создаем новый запрос
			req, err = http.NewRequest(cfg.Submitter.Method, url, bytes.NewBuffer(payload))
			if err != nil {
				return "ERROR"
			}
			req.Header.Set("Content-Type", "application/json")
			if cfg.Submitter.TokenHeader != "" && cfg.Submitter.Token != "" {
				req.Header.Set(cfg.Submitter.TokenHeader, cfg.Submitter.Token)
			}
			continue
		}

		// Если статус не 429, выходим из цикла
		break
	}

	var responses []flagResponse
	if err := json.Unmarshal(body, &responses); err != nil {
		return "ERROR"
	}

	if len(responses) == 0 {
		return "ERROR"
	}

	msg := responses[0].Msg
	msgLower := strings.ToLower(msg)

	// Проверяем accepted статусы
	for _, pattern := range cfg.Statuses.Accepted {
		if strings.Contains(msgLower, strings.ToLower(pattern)) {
			return "VALID"
		}
	}

	// Проверяем rejected статусы
	for _, pattern := range cfg.Statuses.Rejected {
		if strings.Contains(msgLower, strings.ToLower(pattern)) {
			return "INVALID"
		}
	}

	// Проверяем queued статусы
	for _, pattern := range cfg.Statuses.Queued {
		if strings.Contains(msgLower, strings.ToLower(pattern)) {
			return "SENT"
		}
	}

	return "ERROR"
}

func runTestScript(ctx context.Context, scriptPath, targetIP string, flagRegex *regexp.Regexp) (string, []string, int, int, error) {
	var cmd *exec.Cmd
	if strings.HasSuffix(scriptPath, ".py") {
		cmd = exec.CommandContext(ctx, "python3", scriptPath, targetIP)
	} else if strings.HasSuffix(scriptPath, ".sh") {
		cmd = exec.CommandContext(ctx, "bash", scriptPath, targetIP)
	} else {
		cmd = exec.CommandContext(ctx, scriptPath, targetIP)
	}

	var outputBuf bytes.Buffer
	cmd.Stdout = &outputBuf
	cmd.Stderr = &outputBuf

	exitCode := 0
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		}
		return outputBuf.String(), nil, 0, exitCode, err
	}

	output := outputBuf.String()

	var flags []string
	linesNoFlags := 0
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			foundFlags := flagRegex.FindAllString(line, -1)
			if len(foundFlags) > 0 {
				flags = append(flags, foundFlags...)
			} else {
				linesNoFlags++
			}
		}
	}

	return output, flags, linesNoFlags, 0, nil
}

func runNoiseScript(cmd *cobra.Command, args []string) error {
	scriptPath := args[0]

	// Проверяем существование файла
	if _, err := os.Stat(scriptPath); os.IsNotExist(err) {
		return fmt.Errorf("script file not found: %s", scriptPath)
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	targets, err := cfg.ParseTargets()
	if err != nil {
		return fmt.Errorf("parsing targets: %w", err)
	}

	timeout, err := time.ParseDuration(cfg.Runner.ScriptTimeout)
	if err != nil {
		return fmt.Errorf("parsing timeout: %w", err)
	}

	roundTime := time.Duration(cfg.Submitter.RoundTime) * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		slog.Info("shutting down...")
		cancel()
	}()

	slog.Info("noise script started", "script", scriptPath, "targets", len(targets))

	sem := make(chan struct{}, cfg.Runner.MaxConcurrentPerScript)
	roundNum := 0

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}

		roundNum++
		roundStart := time.Now()
		slog.Info("\033[31m==========THIS IS SHIT SCRIPT==========\033[0m")
		slog.Info("starting round", "round", roundNum, "targets", len(targets))

		done := make(chan struct{})
		var activeJobs int

		for _, target := range targets {
			select {
			case <-ctx.Done():
				return nil
			case sem <- struct{}{}:
			}

			activeJobs++
			go func(targetIP string) {
				defer func() {
					<-sem
					done <- struct{}{}
				}()
				executeNoiseScript(ctx, scriptPath, targetIP, timeout)
			}(target)
		}

		for i := 0; i < activeJobs; i++ {
			select {
			case <-done:
			case <-ctx.Done():
				return nil
			}
		}

		elapsed := time.Since(roundStart)
		slog.Info("round completed", "round", roundNum, "duration", elapsed.Round(time.Second))

		if roundTime > 0 {
			waitTime := roundTime - elapsed
			if waitTime > 0 {
				select {
				case <-time.After(waitTime):
				case <-ctx.Done():
					return nil
				}
			}
		}
	}
}

func executeNoiseScript(ctx context.Context, scriptPath, targetIP string, timeout time.Duration) {
	scriptCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var cmd *exec.Cmd
	if strings.HasSuffix(scriptPath, ".py") {
		cmd = exec.CommandContext(scriptCtx, "python3", scriptPath, targetIP)
	} else if strings.HasSuffix(scriptPath, ".sh") {
		cmd = exec.CommandContext(scriptCtx, "bash", scriptPath, targetIP)
	} else {
		cmd = exec.CommandContext(scriptCtx, scriptPath, targetIP)
	}

	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Run(); err != nil {
		stderr := strings.TrimSpace(stderrBuf.String())
		if stderr != "" {
			slog.Error("script error", "target", targetIP, "stderr", stderr)
		}
	}
}
