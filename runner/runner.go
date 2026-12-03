package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/JJlokidoki/ADF/database"
)

// waitDelay ограничивает ожидание закрытия каналов ввода-вывода после завершения
// скрипта: их могут удерживать порождённые скриптом процессы.
// Переменная, а не константа, чтобы тесты могли её уменьшить.
var waitDelay = 2 * time.Second

// flushWait ограничивает ожидание вердиктов checksystem в конце раунда.
// Переменная, а не константа, чтобы тесты могли её уменьшить.
var flushWait = 15 * time.Second

// flushRetries - сколько раз флаги раунда отправляются повторно, если checksystem
// не отвечает за flushWait.
const flushRetries = 3

// ErrIneffective показывает, что скрипт остановлен, потому что перестал приносить флаги.
var ErrIneffective = errors.New("script is not effective")

// IneffectiveError сообщает, что контроль эффективности отключил все цели скрипта:
// последней была Target, за Rounds раундов подряд без принятых флагов.
type IneffectiveError struct {
	Rounds int
	Target string
}

func (e *IneffectiveError) Error() string {
	return fmt.Sprintf("all targets stopped, last %s after %d rounds without accepted flags", e.Target, e.Rounds)
}

func (e *IneffectiveError) Unwrap() error {
	return ErrIneffective
}

type Runner struct {
	db            *database.DB
	scriptPath    string
	ips           []string
	timeout       time.Duration
	maxConcurrent int
	roundTime     time.Duration
	flagRegex     *regexp.Regexp
	flagChan      chan<- string
	alertRounds   int
	stopRounds    int

	// roundFlush отправляет найденные за раунд флаги в checksystem и ждёт ответа
	roundFlush func(ctx context.Context) error
	// roundStatus получает состояние скрипта после каждого раунда
	roundStatus func(RoundStatus)

	// Состояние контроля эффективности живёт только в рамках одного запуска Run
	targets        map[string]*targetState // по каждой цели конфига
	stoppedTargets []string                // отключённые цели в порядке отключения
}

// targetState - счётчик эффективности одной цели.
type targetState struct {
	stopped            bool
	validCount         int // сколько флагов цели было принято на прошлой проверке
	roundsWithoutFlags int // раундов подряд без принятых флагов цели
}

// log возвращает логгер запуска: каждая строка называет скрипт, чтобы вывод
// нескольких ферм можно было различить в одном журнале.
func (r *Runner) log() *slog.Logger {
	return slog.Default().With("script", filepath.Base(r.scriptPath))
}

func New(db *database.DB, scriptPath string, ips []string, timeout time.Duration, maxConcurrent int, roundTime time.Duration, flagRegex *regexp.Regexp, flagChan chan<- string, alertRounds int) *Runner {
	return &Runner{
		db:            db,
		scriptPath:    scriptPath,
		ips:           ips,
		timeout:       timeout,
		maxConcurrent: maxConcurrent,
		roundTime:     roundTime,
		flagRegex:     flagRegex,
		flagChan:      flagChan,
		alertRounds:   alertRounds,
		stopRounds:    stopRoundsFor(alertRounds),
	}
}

// WithRoundFlush задаёт функцию, которая в конце раунда немедленно отправляет
// найденные флаги в checksystem и ждёт ответа. Без неё вердикты не успевают
// прийти до проверки эффективности, и каждый раунд считается бесполезным.
func (r *Runner) WithRoundFlush(flush func(ctx context.Context) error) *Runner {
	r.roundFlush = flush
	return r
}

// WithRoundStatus задаёт функцию, которая вызывается после каждого раунда
// с состоянием скрипта. Используется сервером фермы для удалённой статистики.
func (r *Runner) WithRoundStatus(report func(RoundStatus)) *Runner {
	r.roundStatus = report
	return r
}

// RoundStatus описывает состояние скрипта после очередного раунда.
type RoundStatus struct {
	Round         int `json:"round"`
	Targets       int `json:"targets"`
	ActiveTargets int `json:"active_targets"`
	// RoundsWithoutFlags - худшая серия бесполезных раундов среди активных целей;
	// когда активных целей не остаётся - порог остановки, по нему надзиратель
	// узнаёт остановленный скрипт после перезапуска сервера
	RoundsWithoutFlags int       `json:"rounds_without_flags"`
	StoppedTargets     []string  `json:"stopped_targets,omitempty"`
	AlertAfter         int       `json:"alert_after"`
	StopAfter          int       `json:"stop_after"`
	UpdatedAt          time.Time `json:"updated_at"`
}

func (r *Runner) reportStatus(round int) {
	if r.roundStatus == nil {
		return
	}
	r.roundStatus(RoundStatus{
		Round:              round,
		Targets:            len(r.ips),
		ActiveTargets:      len(r.ips) - len(r.stoppedTargets),
		RoundsWithoutFlags: r.worstStreak(),
		StoppedTargets:     append([]string(nil), r.stoppedTargets...),
		AlertAfter:         r.alertRounds,
		StopAfter:          r.stopRounds,
		UpdatedAt:          time.Now(),
	})
}

// worstStreak возвращает самую длинную серию бесполезных раундов среди активных
// целей; когда все цели отключены - порог остановки.
func (r *Runner) worstStreak() int {
	worst, active := 0, false
	for _, st := range r.targets {
		if st.stopped {
			continue
		}
		active = true
		if st.roundsWithoutFlags > worst {
			worst = st.roundsWithoutFlags
		}
	}
	if !active {
		return r.stopRounds
	}
	return worst
}

// resetTargets включает все цели конфига и обнуляет их счётчики.
func (r *Runner) resetTargets() {
	r.targets = make(map[string]*targetState, len(r.ips))
	for _, ip := range r.ips {
		r.targets[ip] = &targetState{}
	}
	r.stoppedTargets = nil
}

// activeTargets возвращает в порядке конфига цели, против которых скрипт ещё запускается.
func (r *Runner) activeTargets() []string {
	var active []string
	for _, ip := range r.ips {
		if st := r.targets[ip]; st != nil && !st.stopped {
			active = append(active, ip)
		}
	}
	return active
}

// stopRoundsFor вычисляет, после скольких раундов без флагов цель отключается:
// в полтора раза больше порога предупреждения, с округлением вверх (5 → 8).
func stopRoundsFor(alertRounds int) int {
	return (alertRounds*3 + 1) / 2
}

// BuildCommand создаёт команду запуска скрипта против цели.
func BuildCommand(ctx context.Context, scriptPath, targetIP string) *exec.Cmd {
	var cmd *exec.Cmd
	if strings.HasSuffix(scriptPath, ".py") {
		cmd = exec.CommandContext(ctx, "python3", scriptPath, targetIP)
	} else if strings.HasSuffix(scriptPath, ".sh") {
		cmd = exec.CommandContext(ctx, "bash", scriptPath, targetIP)
	} else {
		cmd = exec.CommandContext(ctx, scriptPath, targetIP)
	}

	cmd.WaitDelay = waitDelay
	setupProcessGroup(cmd)
	return cmd
}

func (r *Runner) Run(ctx context.Context) error {
	sem := make(chan struct{}, r.maxConcurrent)
	roundNum := 0
	log := r.log()

	// Состояние контроля не переносится из прошлых запусков: каждый запуск снова
	// атакует все цели
	r.resetTargets()
	if r.alertRounds > 0 {
		counts, err := r.db.CountValidFlagsPerTarget(r.scriptPath)
		if err != nil {
			log.Error("failed to count accepted flags", "error", err)
		}
		for target, st := range r.targets {
			st.validCount = counts[target]
		}
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		roundNum++
		roundStart := time.Now()
		targets := r.activeTargets()
		log.Info("starting round", "round", roundNum, "targets", len(targets))

		if err := r.resendUnsentFlags(ctx, roundNum == 1); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Error("failed to resend unsent flags", "error", err)
		}

		done := make(chan struct{})
		var activeJobs int

		for _, ip := range targets {
			select {
			case <-ctx.Done():
				r.waitJobs(done, activeJobs)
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
					log.Error("script execution failed", "target", targetIP, "error", err)
				}
			}(ip)
		}

		r.waitJobs(done, activeJobs)

		// Раунд, прерванный остановкой фермы, не оценивается: его скрипты убиты
		// и он остался бы без флагов
		if ctx.Err() != nil {
			return ctx.Err()
		}

		// Флаги раунда засчитываются только после вердикта checksystem
		if err := r.flushRound(ctx); err != nil {
			return err
		}

		elapsed := time.Since(roundStart)
		log.Info("round completed", "round", roundNum, "duration", elapsed.Round(time.Second))

		stopErr := r.checkTargets()
		r.reportStatus(roundNum)
		if stopErr != nil {
			return stopErr
		}

		if r.roundTime > 0 {
			waitTime := r.roundTime - elapsed
			if waitTime > 0 {
				log.Info("waiting for next round", "wait_time", waitTime.Round(time.Second))
				select {
				case <-time.After(waitTime):
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
	}
}

// waitJobs дожидается окончания всех запущенных заданий раунда.
func (r *Runner) waitJobs(done chan struct{}, count int) {
	for i := 0; i < count; i++ {
		<-done
	}
}

// flushRound добивается ответа checksystem на флаги раунда. Если за flushWait ответа
// нет, флаги отправляются ещё flushRetries раз. Если ответа нет и после этого, флаги
// раунда считаются непринятыми; сама отправка будет повторена в следующем раунде.
func (r *Runner) flushRound(ctx context.Context) error {
	if r.roundFlush == nil || r.alertRounds <= 0 {
		return nil
	}
	log := r.log()

	for attempt := 0; ; attempt++ {
		flushCtx, cancel := context.WithTimeout(ctx, flushWait)
		err := r.roundFlush(flushCtx)
		cancel()

		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if attempt >= flushRetries {
			log.Warn("checksystem did not answer, flags of the round count as not accepted", "attempts", attempt+1, "error", err)
			return nil
		}
		log.Warn("checksystem did not answer in time, sending the flags of the round again", "retry", attempt+1, "of", flushRetries, "error", err)
	}
}

// checkTargets следит за эффективностью скрипта по каждой цели отдельно. Раунд
// бесполезен для цели, если checksystem не принял за него ни одного нового флага
// этой цели: дубликаты, отклонённые и не отправленные флаги приравниваются к их
// отсутствию. После alertRounds бесполезных раундов подряд цель получает
// предупреждение, после stopRounds - отключается: скрипт против неё больше не
// запускается. Когда отключены все цели, требует остановки, возвращая IneffectiveError.
func (r *Runner) checkTargets() error {
	if r.alertRounds <= 0 {
		return nil
	}
	log := r.log()

	counts, err := r.db.CountValidFlagsPerTarget(r.scriptPath)
	if err != nil {
		log.Error("failed to count accepted flags", "error", err)
		return nil
	}

	var lastStopped string
	for _, target := range r.ips {
		st := r.targets[target]
		if st.stopped {
			continue
		}

		if counts[target] > st.validCount {
			st.validCount = counts[target]
			st.roundsWithoutFlags = 0
			continue
		}
		st.validCount = counts[target]
		st.roundsWithoutFlags++

		// Начисление видно в логе: за раунд оно происходит один раз, уже после всех
		// попыток отправки
		log.Info("no flags accepted in the round", "target", target, "rounds_in_a_row", st.roundsWithoutFlags, "alert_after", r.alertRounds)

		switch {
		case st.roundsWithoutFlags >= r.stopRounds:
			st.stopped = true
			r.stoppedTargets = append(r.stoppedTargets, target)
			lastStopped = target
			left := len(r.ips) - len(r.stoppedTargets)
			log.Warn("target stopped by the effectiveness control", "target", target, "rounds_in_a_row", st.roundsWithoutFlags, "active_targets", left)
			fmt.Fprintf(os.Stderr, "\033[31m🛑 [STOPPED] %s — target %s: no new flags accepted for %d rounds in a row; the script no longer runs against it (%d of %d targets left)\033[0m\n",
				filepath.Base(r.scriptPath), target, st.roundsWithoutFlags, left, len(r.ips))
		case st.roundsWithoutFlags >= r.alertRounds:
			log.Warn("target brings no accepted flags", "target", target, "rounds_in_a_row", st.roundsWithoutFlags, "stop_after", r.stopRounds)
			fmt.Fprintf(os.Stderr, "\033[33m⚠️  [ALERT] %s — target %s: no new flags accepted for %d rounds in a row, the script will stop against it after %d\033[0m\n",
				filepath.Base(r.scriptPath), target, st.roundsWithoutFlags, r.stopRounds)
		}
	}

	if len(r.stoppedTargets) == len(r.ips) {
		return &IneffectiveError{Rounds: r.stopRounds, Target: lastStopped}
	}
	return nil
}

// resendUnsentFlags ставит в очередь на отправку флаги, которые не дошли
// до checksystem. В первом раунде это все такие флаги из базы, включая оставшиеся
// от прошлых запусков; дальше - только новые (submitter не успел их принять),
// потому что неудачные отправки submitter повторяет сам.
func (r *Runner) resendUnsentFlags(ctx context.Context, firstRound bool) error {
	if len(r.flagChan) > 0 {
		// Submitter ещё разбирает предыдущие флаги - не дублируем
		return nil
	}

	statuses := []string{"NEW"}
	if firstRound {
		statuses = append(statuses, "ERROR")
	}
	flags, err := r.db.GetFlagsWithStatus(r.scriptPath, statuses...)
	if err != nil {
		return err
	}
	if len(flags) == 0 {
		return nil
	}

	r.log().Warn("retrying unsent flags", "count", len(flags))
	for _, flag := range flags {
		select {
		case r.flagChan <- flag:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (r *Runner) executeScript(ctx context.Context, targetIP string) error {
	scriptCtx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()

	deferred := 0
	log := r.log()
	stdout := NewOutputScanner(r.flagRegex, func(line string, flags []string) {
		if len(flags) == 0 {
			log.Warn("no flag found in output", "target", targetIP, "line", line)
			return
		}

		for _, flag := range flags {
			isDuplicate, err := r.db.AddFlag(flag, r.scriptPath, targetIP)
			if err != nil {
				log.Error("failed to add flag", "target", targetIP, "error", err)
				continue
			}
			if isDuplicate {
				log.Info("duplicate flag found", "target", targetIP, "flag", flag)
				continue
			}

			// Только новые флаги отправляем в канал на сабмит
			select {
			case r.flagChan <- flag:
			default:
				// Submitter не успевает: флаг останется NEW и будет отправлен в следующем раунде
				deferred++
			}
		}
	})

	var stderrBuf bytes.Buffer
	cmd := BuildCommand(scriptCtx, r.scriptPath, targetIP)
	cmd.Stdout = stdout
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting script: %w", err)
	}

	runID, err := r.db.CreateScriptRun(r.scriptPath, targetIP, cmd.Process.Pid)
	if err != nil {
		log.Error("failed to create script run", "error", err)
	}

	err = cmd.Wait()
	stdout.Flush()
	if deferred > 0 {
		log.Warn("flag queue is full, flags will be sent in the next round", "target", targetIP, "count", deferred)
	}

	exitStatus := "COMPLETED"
	exitCode := 0
	// ErrWaitDelay означает, что скрипт завершился успешно, но его каналы ввода-вывода
	// всё ещё держат порождённые им процессы
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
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

	output := stdout.Output() + stderrBuf.String()

	// Выводим вывод в консоль если скрипт упал сам: остановленный по таймауту
	// или при завершении фермы скрипт ошибкой не считается
	if exitCode != 0 && scriptCtx.Err() == nil {
		fmt.Printf("\033[31m[ERROR] %s: script exited with code %d for target %s\033[0m\n", filepath.Base(r.scriptPath), exitCode, targetIP)
		if output != "" {
			fmt.Printf("=== Output ===\n\033[31m%s\n\033[0m", output)
		}
	}

	if runID > 0 {
		if err := r.db.FinishScriptRun(runID, exitStatus, output, stdout.LinesNoFlags()); err != nil {
			log.Error("failed to finish script run", "error", err)
		}
	}

	return nil
}

// OutputScanner разбирает stdout скрипта по мере его появления: собирает вывод,
// извлекает флаги и считает строки без флагов. Используется как cmd.Stdout.
type OutputScanner struct {
	flagRegex    *regexp.Regexp
	handleLine   func(line string, flags []string)
	output       bytes.Buffer
	pending      []byte
	linesNoFlags int
}

// NewOutputScanner создаёт сканер. handleLine вызывается для каждой непустой
// строки вывода вместе с найденными в ней флагами.
func NewOutputScanner(flagRegex *regexp.Regexp, handleLine func(line string, flags []string)) *OutputScanner {
	return &OutputScanner{flagRegex: flagRegex, handleLine: handleLine}
}

// Write реализует io.Writer и обрабатывает только завершённые строки.
func (s *OutputScanner) Write(p []byte) (int, error) {
	s.pending = append(s.pending, p...)
	for {
		i := bytes.IndexByte(s.pending, '\n')
		if i < 0 {
			break
		}
		s.handlePending(s.pending[:i])
		s.pending = s.pending[i+1:]
	}
	return len(p), nil
}

// Flush обрабатывает последнюю строку, если она не заканчивается переводом строки.
// Вызывать после завершения процесса.
func (s *OutputScanner) Flush() {
	if len(s.pending) > 0 {
		s.handlePending(s.pending)
		s.pending = nil
	}
}

// Output возвращает собранный вывод.
func (s *OutputScanner) Output() string {
	return s.output.String()
}

// LinesNoFlags возвращает количество непустых строк без флагов.
func (s *OutputScanner) LinesNoFlags() int {
	return s.linesNoFlags
}

func (s *OutputScanner) handlePending(line []byte) {
	line = bytes.TrimSpace(line)
	s.output.Write(line)
	s.output.WriteByte('\n')
	if len(line) == 0 {
		return
	}

	found := s.flagRegex.FindAll(line, -1)
	if len(found) == 0 {
		s.linesNoFlags++
	}

	flags := make([]string, len(found))
	for i, flag := range found {
		flags[i] = string(flag)
	}
	s.handleLine(string(line), flags)
}
