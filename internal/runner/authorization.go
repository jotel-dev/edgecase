// Package runner executes local Edgecase verification scenarios in disposable workspaces.
package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gnolang/gno/gnovm/pkg/parser"
	"github.com/jotel-dev/edgecase/internal/analysis"
	"github.com/jotel-dev/edgecase/internal/scenarios"
)

const (
	pinnedGnoVersionOutput = "gno version: v1.8.1"
	defaultTimeout         = 30 * time.Second

	vulnPackage     = "gno.land/r/edgecase/vulnerableconfig"
	vulnManifest    = "module = \"" + vulnPackage + "\"\ngno = \"0.9\""
	controlPackage  = "gno.land/r/edgecase/config"
	controlManifest = "module = \"" + controlPackage + "\"\ngno = \"0.9\""
)

// Outcome classifies what local execution established.
type Outcome string

const (
	OutcomeConfirmedVulnerability Outcome = "ConfirmedVulnerability"
	OutcomeRejectedByControl      Outcome = "RejectedByControl"
	OutcomeIncomplete             Outcome = "Incomplete"
)

// Config configures the local Gno v1.8.1 evidence runner.
type Config struct {
	GnoBin                  string
	GnoRootDir              string
	Timeout                 time.Duration
	DisableNetworkIsolation bool
	beforeCopyHook          func()   // test-only hook to simulate TOCTOU source mutation
	unsharePaths            []string // test-only override for trusted unshare binary locations
	allowNonRootUnshare     bool     // test-only override to exercise failing fake unshare scripts as non-root
}

// IsolationInfo records what execution isolation was actually applied.
type IsolationInfo struct {
	DisposableWorkspace      bool
	ScrubbedEnvironment      bool
	NetworkNamespaceIsolated bool
	FilesystemIsolated       bool
	Details                  string
}

// AuthorizationObservation records runtime values observed from the executed probe.
type AuthorizationObservation struct {
	Complete             bool
	InitialBaseline      string
	OwnerRejected        bool
	OwnerPanic           string
	AfterOwnerUpdate     string
	UnauthorizedRejected bool
	UnauthorizedPanic    string
	FinalState           string
}

// AuthorizationReport preserves expected behavior separately from actual runtime evidence.
type AuthorizationReport struct {
	Kind             string
	ScenarioID       string
	Fixture          string
	Package          string
	SourceSHA256     string
	Policy           analysis.Policy
	Outcome          Outcome
	Classification   string
	IncompleteReason string

	// Expected behavior (from scenario/control specification, never overwritten by runtime).
	ExpectedState     string
	ExpectedRejection string

	// Runtime execution metadata and observations.
	Command     []string
	ToolVersion string
	ExitCode    int
	TimedOut    bool
	Duration    time.Duration
	RawOutput   string
	Isolation   IsolationInfo
	Observed    AuthorizationObservation
}

// RunAuthorization verifies the scenario snapshot and executes the vulnerable-config
// authorization probe in a disposable temporary workspace using pinned Gno v1.8.1.
func RunAuthorization(ctx context.Context, cfg Config, dir string, scenario scenarios.AuthorizationScenario) (AuthorizationReport, error) {
	report := AuthorizationReport{
		Kind:              "vulnerability",
		ScenarioID:        scenario.ID,
		Fixture:           scenario.Fixture,
		Package:           scenario.Package,
		SourceSHA256:      scenario.SourceSHA256,
		Policy:            scenario.Policy,
		Outcome:           OutcomeIncomplete,
		Classification:    scenario.Classification,
		ExpectedState:     scenario.ExpectedState,
		ExpectedRejection: scenario.ExpectedRejection,
	}

	if err := validateAuthorizationScenario(scenario); err != nil {
		report.IncompleteReason = err.Error()
		return report, err
	}
	digest, err := scenarios.AuthorizationDigest(dir)
	if err != nil {
		report.IncompleteReason = fmt.Sprintf("fixture snapshot verification failed: %v", err)
		return report, err
	}
	if digest != scenario.SourceSHA256 {
		err := fmt.Errorf("fixture digest mismatch: got %s, want %s", digest, scenario.SourceSHA256)
		report.IncompleteReason = err.Error()
		return report, err
	}

	if cfg.beforeCopyHook != nil {
		cfg.beforeCopyHook()
	}

	report, err = executeProbe(ctx, cfg, dir, "vulnerableconfig", vulnManifest, scenario.SourceSHA256, scenario.Baseline, scenario.RequestedValue, report)
	if err != nil {
		return report, err
	}

	if !report.Observed.Complete {
		report.Outcome = OutcomeIncomplete
		report.IncompleteReason = "missing, duplicated, malformed, or out-of-order runtime observations from probe output"
		return report, errors.New(report.IncompleteReason)
	}
	if report.Observed.InitialBaseline != "" {
		report.Outcome = OutcomeIncomplete
		report.IncompleteReason = fmt.Sprintf("unexpected initial baseline %q (want empty string)", report.Observed.InitialBaseline)
		return report, errors.New(report.IncompleteReason)
	}
	if report.Observed.OwnerRejected || report.Observed.AfterOwnerUpdate != "owner-value" {
		report.Outcome = OutcomeIncomplete
		report.IncompleteReason = fmt.Sprintf("authorized owner update did not establish baseline %q (rejected=%t, state=%q)",
			"owner-value", report.Observed.OwnerRejected, report.Observed.AfterOwnerUpdate)
		return report, errors.New(report.IncompleteReason)
	}
	if !report.Observed.UnauthorizedRejected &&
		report.Observed.FinalState == "attacker-value" &&
		report.Observed.FinalState != scenario.ExpectedState {
		report.Outcome = OutcomeConfirmedVulnerability
		report.Classification = "Confirmed"
		return report, nil
	}

	report.Outcome = OutcomeIncomplete
	report.IncompleteReason = fmt.Sprintf("runtime evidence did not confirm unauthorized state change (unauthorized_rejected=%t, final_state=%q)",
		report.Observed.UnauthorizedRejected, report.Observed.FinalState)
	return report, errors.New(report.IncompleteReason)
}

// RunAuthorizationControl executes the secure reference realm (gno/realms/config)
// as a control case using the same disposable workspace and Gno v1.8.1 probe.
func RunAuthorizationControl(ctx context.Context, cfg Config, dir string, policy analysis.Policy) (AuthorizationReport, error) {
	want := analysis.Policy{Function: "UpdateConfig", Protected: "configValue", Owner: "owner"}
	report := AuthorizationReport{
		Kind:              "control",
		Fixture:           "gno/realms/config",
		Package:           controlPackage,
		Policy:            policy,
		Outcome:           OutcomeIncomplete,
		Classification:    "Control",
		ExpectedState:     "owner-value",
		ExpectedRejection: "The non-owner update must panic and preserve the baseline.",
	}
	if policy != want {
		err := fmt.Errorf("unsupported control policy")
		report.IncompleteReason = err.Error()
		return report, err
	}
	digest, err := controlDigest(dir)
	if err != nil {
		report.IncompleteReason = fmt.Sprintf("control fixture verification failed: %v", err)
		return report, err
	}
	report.SourceSHA256 = digest

	res, err := analysis.Check(dir, policy)
	if err != nil {
		report.IncompleteReason = fmt.Sprintf("control static analysis failed: %v", err)
		return report, err
	}
	if len(res.Incomplete) != 0 || len(res.Findings) != 0 {
		err := fmt.Errorf("control fixture did not pass clean static check (findings=%d, incomplete=%d)", len(res.Findings), len(res.Incomplete))
		report.IncompleteReason = err.Error()
		return report, err
	}

	if cfg.beforeCopyHook != nil {
		cfg.beforeCopyHook()
	}

	report, err = executeProbe(ctx, cfg, dir, "config", controlManifest, digest, "owner-value", "attacker-value", report)
	if err != nil {
		return report, err
	}

	if !report.Observed.Complete {
		report.Outcome = OutcomeIncomplete
		report.IncompleteReason = "missing, duplicated, malformed, or out-of-order runtime observations from control probe output"
		return report, errors.New(report.IncompleteReason)
	}
	if report.Observed.InitialBaseline != "" {
		report.Outcome = OutcomeIncomplete
		report.IncompleteReason = fmt.Sprintf("unexpected control initial baseline %q (want empty string)", report.Observed.InitialBaseline)
		return report, errors.New(report.IncompleteReason)
	}
	if report.Observed.OwnerRejected || report.Observed.AfterOwnerUpdate != "owner-value" {
		report.Outcome = OutcomeIncomplete
		report.IncompleteReason = fmt.Sprintf("control owner update failed (rejected=%t, state=%q)",
			report.Observed.OwnerRejected, report.Observed.AfterOwnerUpdate)
		return report, errors.New(report.IncompleteReason)
	}
	if report.Observed.UnauthorizedRejected &&
		report.Observed.UnauthorizedPanic == "unauthorized" &&
		report.Observed.FinalState == "owner-value" {
		report.Outcome = OutcomeRejectedByControl
		return report, nil
	}

	report.Outcome = OutcomeIncomplete
	report.IncompleteReason = fmt.Sprintf("control fixture did not reject unauthorized update with expected panic and preserved baseline (rejected=%t, panic=%q, final_state=%q)",
		report.Observed.UnauthorizedRejected, report.Observed.UnauthorizedPanic, report.Observed.FinalState)
	return report, errors.New(report.IncompleteReason)
}

func validateAuthorizationScenario(s scenarios.AuthorizationScenario) error {
	wantPolicy := analysis.Policy{Function: "UpdateConfig", Protected: "configValue", Owner: "owner"}
	if s.SourceSHA256 == "" || s.ID != "owner-only-config-v1:"+s.SourceSHA256 {
		return fmt.Errorf("unsupported scenario identity")
	}
	if s.Fixture != "testdata/fixtures/vulnerable-config" || s.Package != vulnPackage {
		return fmt.Errorf("unsupported scenario fixture or package")
	}
	if s.Policy != wantPolicy || s.Classification != "Potential" {
		return fmt.Errorf("unsupported scenario policy or classification")
	}
	if s.OwnerActor != "alice" || s.UnauthorizedActor != "bob" ||
		s.Baseline != "owner-value" || s.RequestedValue != "attacker-value" || s.ExpectedState != "owner-value" {
		return fmt.Errorf("unsupported scenario actors or values")
	}
	return nil
}

func controlDigest(dir string) (string, error) {
	return fixtureDigest(dir, "config", controlManifest)
}

func fixtureDigest(dir, wantPkg, wantManifest string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		switch entry.Name() {
		case "config.gno", "config_test.gno", "gnomod.toml":
			if !entry.Type().IsRegular() {
				return "", fmt.Errorf("expected regular file %s", entry.Name())
			}
		default:
			if strings.HasSuffix(entry.Name(), ".gno") {
				return "", fmt.Errorf("unexpected fixture source %s", entry.Name())
			}
		}
	}
	files := make(map[string][]byte, 3)
	for _, name := range []string{"config.gno", "config_test.gno", "gnomod.toml"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return "", err
		}
		files[name] = data
	}
	return hashCopiedFixture(files, wantPkg, wantManifest)
}

func hashCopiedFixture(files map[string][]byte, wantPkg, wantManifest string) (string, error) {
	h := sha256.New()
	for _, name := range []string{"config.gno", "config_test.gno", "gnomod.toml"} {
		data, ok := files[name]
		if !ok {
			return "", fmt.Errorf("missing fixture file %s", name)
		}
		switch name {
		case "config.gno":
			file, err := parser.ParseFile(token.NewFileSet(), name, data, parser.PackageClauseOnly)
			if err != nil {
				return "", err
			}
			if file.Name.Name != wantPkg {
				return "", fmt.Errorf("unexpected Gno package %q (want %q)", file.Name.Name, wantPkg)
			}
		case "gnomod.toml":
			if strings.TrimSpace(strings.ReplaceAll(string(data), "\r\n", "\n")) != wantManifest {
				return "", fmt.Errorf("unexpected fixture manifest")
			}
		}
		fmt.Fprintf(h, "%s\x00%x\n", name, sha256.Sum256(data))
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func executeProbe(ctx context.Context, cfg Config, srcDir, pkgName, wantManifest, expectedDigest, baseline, requested string, report AuthorizationReport) (AuthorizationReport, error) {
	gnoBin, gnoRootDir, timeout, err := resolveConfig(cfg)
	if err != nil {
		report.IncompleteReason = err.Error()
		return report, err
	}

	tmpBase, err := os.MkdirTemp("", "edgecase-runner-*")
	if err != nil {
		report.IncompleteReason = err.Error()
		return report, err
	}
	defer os.RemoveAll(tmpBase)

	workspace := filepath.Join(tmpBase, "workspace")
	homeDir := filepath.Join(tmpBase, "home")
	tmpDir := filepath.Join(tmpBase, "tmp")
	for _, d := range []string{workspace, homeDir, tmpDir} {
		if err := os.MkdirAll(d, 0700); err != nil {
			report.IncompleteReason = err.Error()
			return report, err
		}
	}

	copied := make(map[string][]byte, 3)
	for _, name := range []string{"config.gno", "config_test.gno", "gnomod.toml"} {
		data, err := os.ReadFile(filepath.Join(srcDir, name))
		if err != nil {
			report.IncompleteReason = err.Error()
			return report, err
		}
		copied[name] = data
		if err := os.WriteFile(filepath.Join(workspace, name), data, 0600); err != nil {
			report.IncompleteReason = err.Error()
			return report, err
		}
	}

	// Verify the exact bytes copied into the disposable workspace match the assessed snapshot.
	copiedDigest, err := hashCopiedFixture(copied, pkgName, wantManifest)
	if err != nil {
		report.IncompleteReason = fmt.Sprintf("copied fixture verification failed: %v", err)
		return report, err
	}
	if copiedDigest != expectedDigest {
		err := fmt.Errorf("copied fixture digest mismatch: got %s, want %s", copiedDigest, expectedDigest)
		report.IncompleteReason = err.Error()
		return report, err
	}

	probeSrc := renderProbeTest(pkgName, baseline, requested)
	if err := os.WriteFile(filepath.Join(workspace, "edgecase_probe_test.gno"), []byte(probeSrc), 0600); err != nil {
		report.IncompleteReason = err.Error()
		return report, err
	}

	env := []string{
		"PATH=" + filepath.Dir(gnoBin) + ":/usr/bin:/bin",
		"HOME=" + homeDir,
		"TMPDIR=" + tmpDir,
	}

	isolation := IsolationInfo{
		DisposableWorkspace: true,
		ScrubbedEnvironment: true,
		FilesystemIsolated:  false,
	}
	unshareBin := ""
	if !cfg.DisableNetworkIsolation {
		var isoErr error
		unshareBin, isoErr = probeNetworkIsolation(ctx, env, cfg.unsharePaths, cfg.allowNonRootUnshare)
		if isoErr != nil {
			isolation.Details = isoErr.Error()
			report.Isolation = isolation
			report.Outcome = OutcomeIncomplete
			report.IncompleteReason = isoErr.Error()
			return report, isoErr
		}
		isolation.NetworkNamespaceIsolated = true
		isolation.Details = "Linux user+network namespace via unshare --kill-child -Urn with process-group kill; filesystem is not jailed (read access to gno-src and disposable workspace)."
	} else {
		isolation.Details = "network namespace isolation disabled by configuration; running without network namespace isolation."
	}
	report.Isolation = isolation

	// Verify pinned Gno v1.8.1 toolchain before executing tests.
	verCtx, verCancel := context.WithTimeout(ctx, timeout)
	defer verCancel()
	verOut, verExit, verTimedOut, verErr := runCommand(verCtx, unshareBin, gnoBin, []string{"version"}, env)
	report.ToolVersion = strings.TrimSpace(verOut)
	if verTimedOut {
		report.TimedOut = true
		report.ExitCode = verExit
		report.RawOutput = verOut
		err := fmt.Errorf("gno version timed out after %s", timeout)
		report.IncompleteReason = err.Error()
		return report, err
	}
	if verErr != nil || report.ToolVersion != pinnedGnoVersionOutput {
		report.ExitCode = verExit
		report.RawOutput = verOut
		err := fmt.Errorf("unexpected gno version %q (want %q): %v", report.ToolVersion, pinnedGnoVersionOutput, verErr)
		report.IncompleteReason = err.Error()
		return report, err
	}

	testArgs := []string{
		"test",
		"-C", workspace,
		"--root-dir", gnoRootDir,
		"-v",
		"-timeout", timeout.String(),
		".",
	}
	if unshareBin != "" {
		report.Command = append([]string{unshareBin, "--kill-child", "-Urn", "--", gnoBin}, testArgs...)
	} else {
		report.Command = append([]string{gnoBin}, testArgs...)
	}

	runCtx, runCancel := context.WithTimeout(ctx, timeout)
	defer runCancel()
	start := time.Now()
	rawOut, exitCode, timedOut, runErr := runCommand(runCtx, unshareBin, gnoBin, testArgs, env)
	report.Duration = time.Since(start)
	report.ExitCode = exitCode
	report.TimedOut = timedOut
	report.RawOutput = rawOut

	if timedOut {
		err := fmt.Errorf("gno test timed out after %s", timeout)
		report.IncompleteReason = err.Error()
		return report, err
	}
	if runErr != nil || exitCode != 0 {
		err := fmt.Errorf("gno test failed with exit code %d: %v", exitCode, runErr)
		report.IncompleteReason = err.Error()
		return report, err
	}

	report.Observed = parseProbeOutput(rawOut)
	return report, nil
}

func resolveConfig(cfg Config) (gnoBin, gnoRootDir string, timeout time.Duration, err error) {
	home, _ := os.UserHomeDir()
	gnoBin = cfg.GnoBin
	if gnoBin == "" {
		if p, lookErr := exec.LookPath("gno"); lookErr == nil {
			gnoBin = p
		} else if home != "" {
			candidate := filepath.Join(home, ".gno", "bin", "gno")
			if _, statErr := os.Stat(candidate); statErr == nil {
				gnoBin = candidate
			}
		}
	}
	if gnoBin == "" {
		return "", "", 0, fmt.Errorf("gno binary not found")
	}

	gnoRootDir = cfg.GnoRootDir
	if gnoRootDir == "" && home != "" {
		gnoRootDir = filepath.Join(home, "gno-src")
	}
	info, statErr := os.Stat(gnoRootDir)
	if statErr != nil || !info.IsDir() {
		return "", "", 0, fmt.Errorf("gno root directory unavailable: %q", gnoRootDir)
	}

	timeout = cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return gnoBin, gnoRootDir, timeout, nil
}

var defaultTrustedUnsharePaths = []string{"/usr/bin/unshare", "/bin/unshare"}

func resolveTrustedUnshare(candidates []string, allowNonRoot bool) (string, error) {
	if len(candidates) == 0 {
		candidates = defaultTrustedUnsharePaths
	}
	reasons := make([]string, 0, len(candidates))
	for _, candidate := range candidates {
		info, err := os.Stat(candidate)
		if err != nil {
			reasons = append(reasons, fmt.Sprintf("%s: %v", candidate, err))
			continue
		}
		if !info.Mode().IsRegular() {
			reasons = append(reasons, fmt.Sprintf("%s: not a regular file", candidate))
			continue
		}
		perm := info.Mode().Perm()
		if perm&0111 == 0 {
			reasons = append(reasons, fmt.Sprintf("%s: not executable (mode %04o)", candidate, perm))
			continue
		}
		if perm&0022 != 0 {
			reasons = append(reasons, fmt.Sprintf("%s: writable by group or others (mode %04o)", candidate, perm))
			continue
		}
		if runtime.GOOS == "linux" && !allowNonRoot {
			stat, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				reasons = append(reasons, fmt.Sprintf("%s: cannot verify ownership", candidate))
				continue
			}
			if stat.Uid != 0 {
				reasons = append(reasons, fmt.Sprintf("%s: not owned by root (uid=%d)", candidate, stat.Uid))
				continue
			}
		}
		return candidate, nil
	}
	return "", fmt.Errorf("no valid trusted unshare binary in %v (%s)", candidates, strings.Join(reasons, "; "))
}

func probeNetworkIsolation(ctx context.Context, env []string, candidates []string, allowNonRoot bool) (string, error) {
	unshareBin, err := resolveTrustedUnshare(candidates, allowNonRoot)
	if err != nil {
		return "", fmt.Errorf("network namespace isolation required: %w", err)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	probeCmd := exec.CommandContext(probeCtx, unshareBin, "--kill-child", "-Urn", "true")
	probeCmd.Env = env
	if err := probeCmd.Run(); err != nil {
		return "", fmt.Errorf("network namespace isolation required but %s --kill-child -Urn failed: %w", unshareBin, err)
	}
	return unshareBin, nil
}

func runCommand(ctx context.Context, unshareBin, bin string, args []string, env []string) (string, int, bool, error) {
	var cmd *exec.Cmd
	if unshareBin != "" {
		full := append([]string{"--kill-child", "-Urn", "--", bin}, args...)
		cmd = exec.CommandContext(ctx, unshareBin, full...)
	} else {
		cmd = exec.CommandContext(ctx, bin, args...)
	}
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second

	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf

	err := cmd.Run()
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return buf.String(), exitCode, timedOut, err
}

func renderProbeTest(pkgName, baseline, requested string) string {
	return fmt.Sprintf(`package %s

import "testing"

func edgecasePanicText(r interface{}) string {
	if r == nil {
		return ""
	}
	if s, ok := r.(string); ok {
		return s
	}
	return "non-string-panic"
}

func TestEdgecaseAuthorizationProbe(cur realm, t *testing.T) {
	owner = alice
	configValue = ""
	t.Logf("EDGECASE_OBS_INIT initial_baseline=%%q", Config())

	testing.SetRealm(testing.NewUserRealm(alice))
	ownerPanic := revive(func() {
		func(cur realm) {
			UpdateConfig(cur, %q)
		}(cross(cur))
	})
	t.Logf("EDGECASE_OBS_OWNER owner_rejected=%%t owner_panic=%%q after_owner_update=%%q",
		ownerPanic != nil, edgecasePanicText(ownerPanic), Config())

	testing.SetRealm(testing.NewUserRealm(bob))
	unauthPanic := revive(func() {
		func(cur realm) {
			UpdateConfig(cur, %q)
		}(cross(cur))
	})
	t.Logf("EDGECASE_OBS_UNAUTH unauthorized_rejected=%%t unauthorized_panic=%%q final_state=%%q",
		unauthPanic != nil, edgecasePanicText(unauthPanic), Config())
}
`, pkgName, baseline, requested)
}

func parseProbeOutput(raw string) AuthorizationObservation {
	var obs AuthorizationObservation
	inProbeBlock := false
	probePassed := false
	probeBlockCount := 0
	stage := 0

	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "=== RUN   TestEdgecaseAuthorizationProbe":
			if inProbeBlock || probeBlockCount > 0 {
				return AuthorizationObservation{}
			}
			inProbeBlock = true
			probeBlockCount++
		case strings.HasPrefix(line, "=== RUN   "):
			if inProbeBlock {
				return AuthorizationObservation{}
			}
		case line == "--- PASS: TestEdgecaseAuthorizationProbe" || strings.HasPrefix(line, "--- PASS: TestEdgecaseAuthorizationProbe "):
			if !inProbeBlock {
				return AuthorizationObservation{}
			}
			inProbeBlock = false
			probePassed = true
		case strings.HasPrefix(line, "--- FAIL: TestEdgecaseAuthorizationProbe") || strings.HasPrefix(line, "--- SKIP: TestEdgecaseAuthorizationProbe"):
			return AuthorizationObservation{}
		case strings.HasPrefix(line, "EDGECASE_OBS_"):
			if !inProbeBlock {
				return AuthorizationObservation{}
			}
			switch stage {
			case 0:
				initVal, ok := parseInitRecord(line)
				if !ok {
					return AuthorizationObservation{}
				}
				obs.InitialBaseline = initVal
				stage = 1
			case 1:
				rej, pan, after, ok := parseOwnerRecord(line)
				if !ok {
					return AuthorizationObservation{}
				}
				obs.OwnerRejected = rej
				obs.OwnerPanic = pan
				obs.AfterOwnerUpdate = after
				stage = 2
			case 2:
				rej, pan, fin, ok := parseUnauthRecord(line)
				if !ok {
					return AuthorizationObservation{}
				}
				obs.UnauthorizedRejected = rej
				obs.UnauthorizedPanic = pan
				obs.FinalState = fin
				stage = 3
			default:
				return AuthorizationObservation{}
			}
		}
	}

	if probeBlockCount != 1 || inProbeBlock || !probePassed || stage != 3 {
		return AuthorizationObservation{}
	}
	obs.Complete = true
	return obs
}

func parseInitRecord(line string) (string, bool) {
	rest, ok := strings.CutPrefix(line, "EDGECASE_OBS_INIT ")
	if !ok {
		return "", false
	}
	val, rest, ok := consumeQuotedField(rest, "initial_baseline=")
	if !ok || rest != "" {
		return "", false
	}
	return val, true
}

func parseOwnerRecord(line string) (bool, string, string, bool) {
	rest, ok := strings.CutPrefix(line, "EDGECASE_OBS_OWNER ")
	if !ok {
		return false, "", "", false
	}
	rej, rest, ok := consumeBoolField(rest, "owner_rejected=")
	if !ok {
		return false, "", "", false
	}
	rest, ok = strings.CutPrefix(rest, " ")
	if !ok {
		return false, "", "", false
	}
	pan, rest, ok := consumeQuotedField(rest, "owner_panic=")
	if !ok {
		return false, "", "", false
	}
	rest, ok = strings.CutPrefix(rest, " ")
	if !ok {
		return false, "", "", false
	}
	after, rest, ok := consumeQuotedField(rest, "after_owner_update=")
	if !ok || rest != "" {
		return false, "", "", false
	}
	return rej, pan, after, true
}

func parseUnauthRecord(line string) (bool, string, string, bool) {
	rest, ok := strings.CutPrefix(line, "EDGECASE_OBS_UNAUTH ")
	if !ok {
		return false, "", "", false
	}
	rej, rest, ok := consumeBoolField(rest, "unauthorized_rejected=")
	if !ok {
		return false, "", "", false
	}
	rest, ok = strings.CutPrefix(rest, " ")
	if !ok {
		return false, "", "", false
	}
	pan, rest, ok := consumeQuotedField(rest, "unauthorized_panic=")
	if !ok {
		return false, "", "", false
	}
	rest, ok = strings.CutPrefix(rest, " ")
	if !ok {
		return false, "", "", false
	}
	fin, rest, ok := consumeQuotedField(rest, "final_state=")
	if !ok || rest != "" {
		return false, "", "", false
	}
	return rej, pan, fin, true
}

func consumeBoolField(s, key string) (bool, string, bool) {
	rest, ok := strings.CutPrefix(s, key)
	if !ok {
		return false, "", false
	}
	if after, ok := strings.CutPrefix(rest, "true"); ok {
		return true, after, true
	}
	if after, ok := strings.CutPrefix(rest, "false"); ok {
		return false, after, true
	}
	return false, "", false
}

func consumeQuotedField(s, key string) (string, string, bool) {
	rest, ok := strings.CutPrefix(s, key)
	if !ok || len(rest) == 0 || rest[0] != '"' {
		return "", "", false
	}
	prefix, err := strconv.QuotedPrefix(rest)
	if err != nil {
		return "", "", false
	}
	v, err := strconv.Unquote(prefix)
	if err != nil {
		return "", "", false
	}
	return v, rest[len(prefix):], true
}
