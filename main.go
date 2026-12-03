package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/JJlokidoki/ADF/client"
	"github.com/JJlokidoki/ADF/config"
	"github.com/JJlokidoki/ADF/database"
	"github.com/JJlokidoki/ADF/runner"
	"github.com/JJlokidoki/ADF/server"
	"github.com/JJlokidoki/ADF/submitter"

	"github.com/spf13/cobra"
)

// shutdownTimeout ограничивает ожидание скриптов и отправки последнего батча после Ctrl+C.
const shutdownTimeout = 5 * time.Second

// errScriptStopped завершает farm run после остановки неэффективного скрипта.
var errScriptStopped = errors.New("the script was stopped")

// gmt3 - таймзона для всех временных меток в выводе
var gmt3 = time.FixedZone("GMT+3", 3*60*60)

// Флаги команд. -r/--remote есть у run, stats и logs и включает работу
// с удалённой фермой вместо локальной.
var (
	runRemote     bool
	runServerAddr string
	runSecret     string
	runStatusFile string

	statsRemote     bool
	statsAll        bool
	statsWatch      bool
	statsServerAddr string
	statsSecret     string

	logsRemote     bool
	logsFollow     bool
	logsLines      int
	logsServerAddr string
	logsSecret     string

	stopAll        bool
	stopServerAddr string
	stopSecret     string

	serverListen    string
	serverNewSecret bool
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
	// Ошибки во время работы не связаны с командной строкой - usage не нужен
	SilenceUsage: true,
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

var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "Run the farm server that accepts scripts from remote clients",
	Args:  cobra.NoArgs,
	RunE:  runServer,
}

var stopCmd = &cobra.Command{
	Use:   "stop <id|all>",
	Short: "Stop a script running on the remote farm",
	Args:  cobra.ExactArgs(1),
	RunE:  stopRemoteScript,
}

func init() {
	rootCmd.CompletionOptions.DisableDefaultCmd = true
	rootCmd.AddCommand(runCmd, logsCmd, statsCmd, testCmd, shitCmd, serverCmd, stopCmd)

	runCmd.Flags().BoolVarP(&runRemote, "remote", "r", false, "Upload the script to the remote farm instead of running it here")
	runCmd.Flags().StringVar(&runServerAddr, "server", "", "Remote farm address (overrides [client] server)")
	runCmd.Flags().StringVar(&runSecret, "secret", "", "Secret of the remote farm (overrides [client] secret)")
	runCmd.Flags().StringVar(&runStatusFile, "status-file", "", "Write round status to this file after each round")
	// Флаг нужен серверу фермы, который запускает farm run как дочерний процесс
	_ = runCmd.Flags().MarkHidden("status-file")

	statsCmd.Flags().BoolVarP(&statsRemote, "remote", "r", false, "Show scripts running on the remote farm")
	statsCmd.Flags().BoolVarP(&statsAll, "all", "a", false, "With -r: show scripts of all clients, not only yours")
	statsCmd.Flags().BoolVarP(&statsWatch, "watch", "w", false, "With -r: refresh every second")
	statsCmd.Flags().StringVar(&statsServerAddr, "server", "", "Remote farm address (overrides [client] server)")
	statsCmd.Flags().StringVar(&statsSecret, "secret", "", "Secret of the remote farm (overrides [client] secret)")

	logsCmd.Flags().BoolVarP(&logsRemote, "remote", "r", false, "Show the output of a script on the remote farm; the argument is its id")
	logsCmd.Flags().BoolVarP(&logsFollow, "follow", "f", false, "With -r: keep printing new lines")
	logsCmd.Flags().IntVar(&logsLines, "lines", 0, "With -r: number of last lines to show, default 50")
	logsCmd.Flags().StringVar(&logsServerAddr, "server", "", "Remote farm address (overrides [client] server)")
	logsCmd.Flags().StringVar(&logsSecret, "secret", "", "Secret of the remote farm (overrides [client] secret)")

	stopCmd.Flags().BoolVar(&stopAll, "all", false, "With \"all\": stop scripts of all clients, not only yours")
	stopCmd.Flags().StringVar(&stopServerAddr, "server", "", "Remote farm address (overrides [client] server)")
	stopCmd.Flags().StringVar(&stopSecret, "secret", "", "Secret of the remote farm (overrides [client] secret)")

	serverCmd.Flags().StringVar(&serverListen, "listen", "", "Address to listen on (overrides [server] listen)")
	serverCmd.Flags().BoolVar(&serverNewSecret, "new-secret", false, "Generate a new secret instead of the saved one; clients will need the new secret")
}

func main() {
	if err := rootCmd.Execute(); err != nil {
		if errors.Is(err, errScriptStopped) {
			os.Exit(server.ExitCodeIneffective)
		}
		os.Exit(1)
	}
}

func runAttack(cmd *cobra.Command, args []string) error {
	scriptPath := args[0]

	if runRemote {
		return runRemoteScript(scriptPath)
	}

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

	s := submitter.New(db, cfg, flagChan)
	// В конце раунда флаги сразу уходят в checksystem, чтобы их приём учитывался
	// при оценке эффективности скрипта
	r := runner.New(db, scriptPath, targets, timeout, cfg.Runner.MaxConcurrentPerScript, roundTime, flagRegex, flagChan, cfg.Runner.AlertRounds).
		WithRoundFlush(s.Flush)
	if runStatusFile != "" {
		r.WithRoundStatus(func(status runner.RoundStatus) {
			writeStatusFile(runStatusFile, status)
		})
	}

	runnerErr := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := s.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
			slog.Error("submitter error", "error", err)
		}
	}()
	go func() {
		defer wg.Done()
		err := r.Run(ctx)
		if err != nil && !errors.Is(err, context.Canceled) {
			slog.Error("runner error", "error", err)
		}
		runnerErr <- err
	}()

	slog.Info("farm started", "script", scriptPath, "targets", len(targets))

	// Ферма завершается по сигналу или когда раннер больше не может работать
	var stoppedBy error
	select {
	case <-sigChan:
		slog.Info("shutting down...")
	case err := <-runnerErr:
		stoppedBy = err
	}
	cancel()

	// Дожидаемся завершения скриптов и отправки последнего батча
	shutdown := make(chan struct{})
	go func() {
		wg.Wait()
		close(shutdown)
	}()
	select {
	case <-shutdown:
	case <-time.After(shutdownTimeout):
	}

	// Сигнал и остановка раннера могли произойти одновременно
	if errors.Is(stoppedBy, context.Canceled) {
		stoppedBy = nil
	}

	var ineffective *runner.IneffectiveError
	if errors.As(stoppedBy, &ineffective) {
		printStoppedBanner(scriptPath, ineffective)
		return errScriptStopped
	}

	return stoppedBy
}

// printStoppedBanner громко сообщает об остановке скрипта, переставшего приносить флаги.
func printStoppedBanner(scriptPath string, err *runner.IneffectiveError) {
	slog.Error("script stopped", "script", scriptPath, "rounds_without_flags", err.Rounds)
	fmt.Fprintf(os.Stderr, "\033[31m"+
		"!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\n"+
		"!! СКРИПТ ОСТАНОВЛЕН: %s\n"+
		"!! Не принято ни одного нового флага за %d %s подряд\n"+
		"!! Эксплоит не работает или цели запатчены - исправьте и запустите заново\n"+
		"!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!\033[0m\n",
		scriptPath, err.Rounds, roundsWord(err.Rounds))
}

// roundsWord возвращает слово "раунд" в форме, согласующейся с числом n.
func roundsWord(n int) string {
	n %= 100
	if n >= 11 && n <= 14 {
		return "раундов"
	}

	switch n % 10 {
	case 1:
		return "раунд"
	case 2, 3, 4:
		return "раунда"
	}
	return "раундов"
}

// writeStatusFile атомарно записывает статус раунда: сначала во временный файл,
// затем переименованием, чтобы читатель не увидел половину записи.
func writeStatusFile(path string, status runner.RoundStatus) {
	data, err := json.Marshal(status)
	if err != nil {
		slog.Error("failed to encode round status", "error", err)
		return
	}

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0644); err != nil {
		slog.Error("failed to write round status", "file", path, "error", err)
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		slog.Error("failed to write round status", "file", path, "error", err)
	}
}

// remoteClient создаёт клиента удалённой фермы: адрес и секрет берутся из флагов
// или конфига.
func remoteClient(flagAddr, flagSecret string) (*client.Client, error) {
	addr, secret := flagAddr, flagSecret
	if addr == "" || secret == "" {
		cfg, err := config.Load()
		if err != nil {
			return nil, fmt.Errorf("loading config: %w", err)
		}
		if addr == "" {
			addr = cfg.Client.Server
		}
		if secret == "" {
			secret = cfg.Client.Secret
		}
	}
	if addr == "" {
		return nil, errors.New("remote farm address is not set: pass --server http://host:port or set [client] server in the config")
	}
	if secret == "" {
		return nil, errors.New("farm server secret is not set: pass --secret or set [client] secret in the config (farm server prints the secret on start)")
	}

	c, err := client.New(addr, secret)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// runServer запускает сервер фермы. Остановка сервера не трогает скрипты:
// они продолжают работать, и следующий запуск сервера их подхватит.
func runServer(cmd *cobra.Command, args []string) error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("loading config: %w", err)
	}

	listen := serverListen
	if listen == "" {
		listen = cfg.Server.Listen
	}
	if listen == "" {
		listen = config.DefaultListen
	}

	db, err := database.Init()
	if err != nil {
		return fmt.Errorf("initializing database: %w", err)
	}
	defer db.Close()

	binary, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locating the farm binary: %w", err)
	}
	farmDir, err := config.FarmDir()
	if err != nil {
		return err
	}

	sup, err := server.NewSupervisor(filepath.Join(farmDir, "scripts"), binary)
	if err != nil {
		return err
	}

	// Секрет создаётся при первом запуске и сохраняется: клиенты указывают его в конфиге
	secretPath := filepath.Join(farmDir, server.SecretFile)
	secret, created, err := server.LoadOrCreateSecret(secretPath, serverNewSecret)
	if err != nil {
		return err
	}
	if created {
		slog.Info("generated a new server secret", "file", secretPath)
	} else {
		slog.Info("loaded the server secret", "file", secretPath)
	}

	httpServer := &http.Server{Addr: listen, Handler: server.New(sup, db, secret)}

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		slog.Info("shutting down the server; running scripts are left as they are")
		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = httpServer.Shutdown(ctx)
	}()

	slog.Info("farm server started", "listen", listen, "scripts", len(sup.List()))
	// Секрет печатается в stdout, чтобы его можно было скопировать в конфиги клиентов
	fmt.Printf("Server secret for clients ([client] secret): %s\n", secret)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// runRemoteScript загружает скрипт на удалённую ферму и отсоединяется.
func runRemoteScript(scriptPath string) error {
	if _, err := os.Stat(scriptPath); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("script file not found: %s", scriptPath)
		}
		return err
	}

	c, err := remoteClient(runServerAddr, runSecret)
	if err != nil {
		return err
	}

	sc, err := c.Upload(scriptPath)
	if err != nil {
		return err
	}

	fmt.Printf("Started on %s\n", c.Address())
	fmt.Printf("  id:     %s\n", sc.ID)
	fmt.Printf("  name:   %s\n", sc.Name)
	fmt.Printf("  client: %s\n", sc.Client)
	fmt.Printf("  status: %s\n", sc.Status)
	fmt.Printf("\nWatch: farm stats -r\nLogs:  farm logs -r %s\nStop:  farm stop %s\n", sc.ID, sc.ID)
	return nil
}

// showRemoteStats показывает скрипты на удалённой ферме; с watch обновляет каждую секунду.
func showRemoteStats() error {
	c, err := remoteClient(statsServerAddr, statsSecret)
	if err != nil {
		return err
	}

	for {
		scripts, err := c.List(!statsAll)
		if err != nil {
			return err
		}

		if statsWatch {
			fmt.Print("\033[H\033[2J")
		}
		printRemoteScripts(c.Address(), scripts)

		if !statsWatch {
			return nil
		}
		time.Sleep(time.Second)
	}
}

// printRemoteScripts выводит таблицу скриптов удалённой фермы.
func printRemoteScripts(address string, scripts []server.Script) {
	fmt.Printf("=== Scripts on %s ===\n", address)
	if len(scripts) == 0 {
		fmt.Println("No scripts")
		return
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tCLIENT\tSTATUS\tROUND\tNO FLAGS\tFLAGS\tVALID\tUPTIME")
	fmt.Fprintln(w, "--\t----\t------\t------\t-----\t--------\t-----\t-----\t------")
	for _, sc := range scripts {
		// Порог контроля эффективности выключен
		noFlags := "off"
		if sc.AlertAfter > 0 {
			noFlags = fmt.Sprintf("%d/%d", sc.RoundsWithoutFlags, sc.AlertAfter)
		}

		uptime := "-"
		if sc.Status == server.StatusRunning || sc.Status == server.StatusStopping {
			uptime = time.Since(sc.StartedAt).Round(time.Second).String()
		}

		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%d\t%s\t%d\t%d\t%s\n",
			sc.ID, sc.Name, sc.Client, sc.Status, sc.Round, noFlags, sc.Flags.Total, sc.Flags.Valid, uptime)
	}
	w.Flush()
}

// showRemoteLogs показывает вывод скрипта на удалённой ферме; с follow следит за ним.
func showRemoteLogs(id string) error {
	c, err := remoteClient(logsServerAddr, logsSecret)
	if err != nil {
		return err
	}

	chunk, err := c.Logs(id, 0, logsLines)
	if err != nil {
		return err
	}
	printLogLines(chunk.Lines)

	for logsFollow {
		time.Sleep(time.Second)
		chunk, err = c.Logs(id, chunk.NextOffset, 0)
		if err != nil {
			return err
		}
		printLogLines(chunk.Lines)
	}
	return nil
}

func printLogLines(lines []string) {
	for _, line := range lines {
		fmt.Println(line)
	}
}

// stopRemoteScript останавливает скрипт на удалённой ферме или все свои скрипты.
func stopRemoteScript(cmd *cobra.Command, args []string) error {
	c, err := remoteClient(stopServerAddr, stopSecret)
	if err != nil {
		return err
	}

	if args[0] != "all" {
		return stopAndReport(c, args[0])
	}

	scripts, err := c.List(!stopAll)
	if err != nil {
		return err
	}
	if len(scripts) == 0 {
		fmt.Println("No scripts to stop")
		return nil
	}

	// Один неудавшийся скрипт не должен мешать остановить остальные
	var errs []error
	for _, sc := range scripts {
		if err := stopAndReport(c, sc.ID); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func stopAndReport(c *client.Client, id string) error {
	sc, err := c.Stop(id)
	if err != nil {
		return err
	}
	fmt.Printf("%s %s: %s (client %s)\n", sc.ID, sc.Name, sc.Status, sc.Client)
	return nil
}

func showLogs(cmd *cobra.Command, args []string) error {
	if logsRemote {
		return showRemoteLogs(args[0])
	}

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
		fmt.Printf("Started: %s\n", run.StartedAt.In(gmt3).Format(time.RFC3339))
		if run.FinishedAt.Valid {
			fmt.Printf("Finished: %s\n", run.FinishedAt.Time.In(gmt3).Format(time.RFC3339))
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
	if statsRemote {
		if len(args) != 0 {
			return errors.New("farm stats -r does not take a script path")
		}
		return showRemoteStats()
	}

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
	queuedFlags := 0
	errorFlags := 0

	httpClient := &http.Client{Timeout: submitter.RequestTimeout}

	for i, target := range targets {
		fmt.Printf("[%d/%d] Testing %s... ", i+1, len(targets), target)

		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		output, flags, linesNoFlags, exitCode, err := runTestScript(ctx, scriptPath, target, flagRegex)
		timedOut := ctx.Err() == context.DeadlineExceeded
		cancel()

		if err != nil {
			if timedOut {
				fmt.Printf("❌ \033[31mERROR (timeout)\033[0m\n")
			} else if exitCode > 0 {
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

			for _, flag := range flags {
				status, msg := submitTestFlag(httpClient, cfg, flag)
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
				case "ERROR":
					statusEmoji = "⚠️"
					statusText = "ERROR"
					errorFlags++
				case "UNKNOWN":
					statusEmoji = "⚠️"
					statusText = "UNKNOWN"
					queuedFlags++
				default:
					statusEmoji = "⏳"
					statusText = "QUEUED"
					queuedFlags++
				}
				fmt.Printf("  %s %s [%s]\n", statusEmoji, flag, statusText)
				if msg != "" {
					fmt.Printf("     %s\n", msg)
				}
			}
		}

		fmt.Printf("\033[31m  Output:\033[0m\n")
		if output != "" {
			for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
				fmt.Printf("\033[31m    %s\033[0m\n", line)
			}
		} else {
			fmt.Printf("    (no output)\n")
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
	fmt.Printf("  ⏳ Queued: %d\n", queuedFlags)
	fmt.Printf("  ⚠️  Errors: %d\n", errorFlags)
	if totalLinesNoFlags > 0 {
		fmt.Printf("\n⚠️  Total lines without flags: %d\n", totalLinesNoFlags)
	}

	return nil
}

// submitTestFlag отправляет один флаг и возвращает его статус (VALID, INVALID,
// SENT, UNKNOWN) либо ERROR, а также сообщение checksystem.
func submitTestFlag(client *http.Client, cfg *config.Config, flag string) (string, string) {
	responses, err := submitter.SubmitFlags(context.Background(), client, cfg, []string{flag})
	if err != nil {
		slog.Error("failed to submit flag", "flag", flag, "error", err)
		return "ERROR", ""
	}
	if len(responses) == 0 {
		return "ERROR", ""
	}

	return submitter.DetermineStatus(cfg, responses[0].Msg), responses[0].Msg
}

func runTestScript(ctx context.Context, scriptPath, targetIP string, flagRegex *regexp.Regexp) (string, []string, int, int, error) {
	var flags []string
	stdout := runner.NewOutputScanner(flagRegex, func(_ string, found []string) {
		flags = append(flags, found...)
	})
	var stderrBuf bytes.Buffer

	cmd := runner.BuildCommand(ctx, scriptPath, targetIP)
	cmd.Stdout = stdout
	cmd.Stderr = &stderrBuf

	err := cmd.Run()
	stdout.Flush()
	output := stdout.Output() + stderrBuf.String()

	// Скрипт завершился успешно, но его каналы ввода-вывода держат порождённые им процессы
	if errors.Is(err, exec.ErrWaitDelay) {
		err = nil
	}

	if err != nil {
		exitCode := 0
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		}
		return output, nil, 0, exitCode, err
	}

	return output, flags, stdout.LinesNoFlags(), 0, nil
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

	var stderrBuf bytes.Buffer
	cmd := runner.BuildCommand(scriptCtx, scriptPath, targetIP)
	cmd.Stderr = &stderrBuf

	if err := cmd.Run(); err != nil {
		stderr := strings.TrimSpace(stderrBuf.String())
		if stderr != "" {
			slog.Error("script error", "target", targetIP, "stderr", stderr)
		}
	}
}
