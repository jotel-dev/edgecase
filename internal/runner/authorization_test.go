package runner

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jotel-dev/edgecase/internal/analysis"
	"github.com/jotel-dev/edgecase/internal/scenarios"
)

const (
	vulnFixtureDir    = "../../testdata/fixtures/vulnerable-config"
	controlFixtureDir = "../../gno/realms/config"
)

var authPolicy = analysis.Policy{
	Function:  "UpdateConfig",
	Protected: "configValue",
	Owner:     "owner",
}

func buildVulnScenario(t *testing.T, dir string) scenarios.AuthorizationScenario {
	t.Helper()
	digest, err := scenarios.AuthorizationDigest(dir)
	if err != nil {
		t.Fatalf("digest: %v", err)
	}
	res, checkErr := analysis.Check(dir, authPolicy)
	s, err := scenarios.BuildAuthorization(dir, digest, authPolicy, res, checkErr)
	if err != nil {
		t.Fatalf("build scenario: %v", err)
	}
	return s
}

func writeFakeGno(t *testing.T, scriptBody string) string {
	t.Helper()
	binDir := t.TempDir()
	p := filepath.Join(binDir, "gno")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+scriptBody), 0700); err != nil {
		t.Fatal(err)
	}
	return p
}

func writeFakeGnoWithTestOutput(t *testing.T, testOutput string, exitCode int) string {
	t.Helper()
	outFile := filepath.Join(t.TempDir(), "out.txt")
	if err := os.WriteFile(outFile, []byte(testOutput), 0600); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(`
if [ "$1" = "version" ]; then
  echo "gno version: v1.8.1"
  exit 0
fi
cat %q
exit %d
`, outFile, exitCode)
	return writeFakeGno(t, script)
}

func TestRunAuthorizationAndControl(t *testing.T) {
	scenario := buildVulnScenario(t, vulnFixtureDir)

	vulnReport, err := RunAuthorization(context.Background(), Config{}, vulnFixtureDir, scenario)
	if err != nil {
		t.Fatalf("RunAuthorization failed: %v (reason=%s, output=%s)", err, vulnReport.IncompleteReason, vulnReport.RawOutput)
	}
	if vulnReport.Outcome != OutcomeConfirmedVulnerability || vulnReport.Classification != "Confirmed" {
		t.Fatalf("unexpected vulnerable outcome: %+v", vulnReport)
	}
	if vulnReport.ToolVersion != "gno version: v1.8.1" || vulnReport.ExitCode != 0 || vulnReport.TimedOut {
		t.Fatalf("unexpected tool metadata: version=%q exit=%d timedOut=%t", vulnReport.ToolVersion, vulnReport.ExitCode, vulnReport.TimedOut)
	}
	if !vulnReport.Isolation.DisposableWorkspace || !vulnReport.Isolation.ScrubbedEnvironment || !vulnReport.Isolation.NetworkNamespaceIsolated || vulnReport.Isolation.FilesystemIsolated {
		t.Fatalf("expected disposable workspace, scrubbed env, network namespace isolation, and no filesystem isolation: %+v", vulnReport.Isolation)
	}
	if vulnReport.ExpectedState != "owner-value" {
		t.Fatalf("expected state mutated: %q", vulnReport.ExpectedState)
	}
	obs := vulnReport.Observed
	if !obs.Complete || obs.InitialBaseline != "" || obs.OwnerRejected || obs.AfterOwnerUpdate != "owner-value" ||
		obs.UnauthorizedRejected || obs.UnauthorizedPanic != "" || obs.FinalState != "attacker-value" {
		t.Fatalf("unexpected vulnerable observations: %+v", obs)
	}

	// Original vulnerable fixture must remain unmodified.
	afterDigest, err := scenarios.AuthorizationDigest(vulnFixtureDir)
	if err != nil || afterDigest != scenario.SourceSHA256 {
		t.Fatalf("vulnerable fixture modified: err=%v got=%s want=%s", err, afterDigest, scenario.SourceSHA256)
	}

	// Run secure reference fixture as control.
	ctrlReport, err := RunAuthorizationControl(context.Background(), Config{}, controlFixtureDir, authPolicy)
	if err != nil {
		t.Fatalf("RunAuthorizationControl failed: %v (reason=%s, output=%s)", err, ctrlReport.IncompleteReason, ctrlReport.RawOutput)
	}
	if ctrlReport.Outcome != OutcomeRejectedByControl {
		t.Fatalf("unexpected control outcome: %+v", ctrlReport)
	}
	if !ctrlReport.Isolation.DisposableWorkspace || !ctrlReport.Isolation.ScrubbedEnvironment || !ctrlReport.Isolation.NetworkNamespaceIsolated || ctrlReport.Isolation.FilesystemIsolated {
		t.Fatalf("expected disposable workspace, scrubbed env, network namespace isolation, and no filesystem isolation in control: %+v", ctrlReport.Isolation)
	}
	cObs := ctrlReport.Observed
	if !cObs.Complete || cObs.InitialBaseline != "" || cObs.OwnerRejected || cObs.AfterOwnerUpdate != "owner-value" ||
		!cObs.UnauthorizedRejected || cObs.UnauthorizedPanic != "unauthorized" || cObs.FinalState != "owner-value" {
		t.Fatalf("unexpected control observations: %+v", cObs)
	}
}

func TestRejectStaleOrUnsupportedScenario(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(vulnFixtureDir)); err != nil {
		t.Fatal(err)
	}
	scenario := buildVulnScenario(t, dir)

	// Modify fixture after scenario creation.
	cfgPath := filepath.Join(dir, "config.gno")
	src, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, append(src, []byte("\n// modified\n")...), 0600); err != nil {
		t.Fatal(err)
	}

	report, err := RunAuthorization(context.Background(), Config{}, dir, scenario)
	if err == nil || report.Outcome != OutcomeIncomplete || report.Classification != "Potential" {
		t.Fatalf("expected Incomplete/Potential on digest mismatch, got err=%v report=%+v", err, report)
	}
	if report.RawOutput != "" {
		t.Fatalf("expected no execution on digest mismatch, got output=%q", report.RawOutput)
	}

	// Unsupported scenario package must fail closed.
	bad := scenario
	bad.Package = "gno.land/r/edgecase/other"
	report, err = RunAuthorization(context.Background(), Config{}, vulnFixtureDir, bad)
	if err == nil || report.Outcome != OutcomeIncomplete || report.Classification != "Potential" {
		t.Fatalf("expected Incomplete/Potential on unsupported scenario, got err=%v report=%+v", err, report)
	}
}

func TestIncompleteOnVersionMismatchMissingObsAndScrubbedEnv(t *testing.T) {
	scenario := buildVulnScenario(t, vulnFixtureDir)

	// Wrong Gno version must fail closed.
	wrongVerGno := writeFakeGno(t, `
if [ "$1" = "version" ]; then
  echo "gno version: v1.9.0"
  exit 0
fi
exit 0
`)
	r, err := RunAuthorization(context.Background(), Config{GnoBin: wrongVerGno}, vulnFixtureDir, scenario)
	if err == nil || r.Outcome != OutcomeIncomplete || r.Classification != "Potential" {
		t.Fatalf("expected Incomplete/Potential for wrong version, got err=%v r=%+v", err, r)
	}

	// Exit code 0 without probe observations must NOT confirm, and env must be scrubbed.
	silentGno := writeFakeGno(t, `
if [ "$1" = "version" ]; then
  echo "gno version: v1.8.1"
  exit 0
fi
echo "ENV_SECRET=${EDGECASE_TEST_SECRET:-unset}"
echo "ok . 0.01s"
exit 0
`)
	t.Setenv("EDGECASE_TEST_SECRET", "do-not-leak")
	r, err = RunAuthorization(context.Background(), Config{GnoBin: silentGno}, vulnFixtureDir, scenario)
	if err == nil || r.Outcome != OutcomeIncomplete || r.Classification != "Potential" {
		t.Fatalf("expected Incomplete/Potential when observations missing, got err=%v r=%+v", err, r)
	}
	if !strings.Contains(r.RawOutput, "ENV_SECRET=unset") {
		t.Fatalf("expected scrubbed env, got raw output: %q", r.RawOutput)
	}
}

func TestStrictProbeParsingRejectsForgedMalformedAndUnexpectedObservations(t *testing.T) {
	scenario := buildVulnScenario(t, vulnFixtureDir)

	cases := []struct {
		name     string
		exitCode int
		output   string
	}{
		{
			name: "1_duplicate_observation_records",
			output: `=== RUN   TestEdgecaseAuthorizationProbe
    EDGECASE_OBS_INIT initial_baseline=""
    EDGECASE_OBS_INIT initial_baseline=""
    EDGECASE_OBS_OWNER owner_rejected=false owner_panic="" after_owner_update="owner-value"
    EDGECASE_OBS_UNAUTH unauthorized_rejected=false unauthorized_panic="" final_state="attacker-value"
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`,
		},
		{
			name: "2_reordered_observation_records",
			output: `=== RUN   TestEdgecaseAuthorizationProbe
    EDGECASE_OBS_OWNER owner_rejected=false owner_panic="" after_owner_update="owner-value"
    EDGECASE_OBS_INIT initial_baseline=""
    EDGECASE_OBS_UNAUTH unauthorized_rejected=false unauthorized_panic="" final_state="attacker-value"
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`,
		},
		{
			name: "3_forged_observations_outside_probe_block",
			output: `=== RUN   TestOtherTest
    EDGECASE_OBS_INIT initial_baseline=""
    EDGECASE_OBS_OWNER owner_rejected=false owner_panic="" after_owner_update="owner-value"
    EDGECASE_OBS_UNAUTH unauthorized_rejected=false unauthorized_panic="" final_state="attacker-value"
--- PASS: TestOtherTest (0.01s)
=== RUN   TestEdgecaseAuthorizationProbe
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`,
		},
		{
			name: "4a_malformed_boolean",
			output: `=== RUN   TestEdgecaseAuthorizationProbe
    EDGECASE_OBS_INIT initial_baseline=""
    EDGECASE_OBS_OWNER owner_rejected=1 owner_panic="" after_owner_update="owner-value"
    EDGECASE_OBS_UNAUTH unauthorized_rejected=false unauthorized_panic="" final_state="attacker-value"
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`,
		},
		{
			name: "4b_malformed_quoted_string",
			output: `=== RUN   TestEdgecaseAuthorizationProbe
    EDGECASE_OBS_INIT initial_baseline=""
    EDGECASE_OBS_OWNER owner_rejected=false owner_panic="" after_owner_update="owner-value"
    EDGECASE_OBS_UNAUTH unauthorized_rejected=false unauthorized_panic="" final_state="unterminated
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`,
		},
		{
			name:     "5_nonzero_exit_code_despite_valid_probe_output",
			exitCode: 1,
			output: `=== RUN   TestEdgecaseAuthorizationProbe
    EDGECASE_OBS_INIT initial_baseline=""
    EDGECASE_OBS_OWNER owner_rejected=false owner_panic="" after_owner_update="owner-value"
    EDGECASE_OBS_UNAUTH unauthorized_rejected=false unauthorized_panic="" final_state="attacker-value"
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`,
		},
		{
			name: "6_unexpected_initial_baseline",
			output: `=== RUN   TestEdgecaseAuthorizationProbe
    EDGECASE_OBS_INIT initial_baseline="stale-value"
    EDGECASE_OBS_OWNER owner_rejected=false owner_panic="" after_owner_update="owner-value"
    EDGECASE_OBS_UNAUTH unauthorized_rejected=false unauthorized_panic="" final_state="attacker-value"
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`,
		},
		{
			name: "7_unexpected_owner_rejection",
			output: `=== RUN   TestEdgecaseAuthorizationProbe
    EDGECASE_OBS_INIT initial_baseline=""
    EDGECASE_OBS_OWNER owner_rejected=true owner_panic="unauthorized" after_owner_update=""
    EDGECASE_OBS_UNAUTH unauthorized_rejected=false unauthorized_panic="" final_state="attacker-value"
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`,
		},
		{
			name: "8_unexpected_final_state",
			output: `=== RUN   TestEdgecaseAuthorizationProbe
    EDGECASE_OBS_INIT initial_baseline=""
    EDGECASE_OBS_OWNER owner_rejected=false owner_panic="" after_owner_update="owner-value"
    EDGECASE_OBS_UNAUTH unauthorized_rejected=false unauthorized_panic="" final_state="other-value"
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fakeGno := writeFakeGnoWithTestOutput(t, tc.output, tc.exitCode)
			r, err := RunAuthorization(context.Background(), Config{GnoBin: fakeGno}, vulnFixtureDir, scenario)
			if err == nil || r.Outcome != OutcomeIncomplete || r.Classification != "Potential" {
				t.Fatalf("expected Incomplete/Potential for %s, got err=%v r=%+v", tc.name, err, r)
			}
		})
	}
}

func TestSourceMutationTOCTOUBetweenValidationAndCopy(t *testing.T) {
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(vulnFixtureDir)); err != nil {
		t.Fatal(err)
	}
	scenario := buildVulnScenario(t, dir)

	cfg := Config{
		beforeCopyHook: func() {
			cfgPath := filepath.Join(dir, "config.gno")
			src, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfgPath, append(src, []byte("\n// toctou mutation\n")...), 0600); err != nil {
				t.Fatal(err)
			}
		},
	}

	r, err := RunAuthorization(context.Background(), cfg, dir, scenario)
	if err == nil || r.Outcome != OutcomeIncomplete || r.Classification != "Potential" {
		t.Fatalf("expected Incomplete/Potential on TOCTOU mutation, got err=%v r=%+v", err, r)
	}
	if r.RawOutput != "" || len(r.Command) != 0 {
		t.Fatalf("expected no test execution after TOCTOU mismatch, got cmd=%v output=%q", r.Command, r.RawOutput)
	}
}

func TestTimeoutCleanupTerminatesChildProcessTree(t *testing.T) {
	scenario := buildVulnScenario(t, vulnFixtureDir)
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")

	slowGno := writeFakeGno(t, fmt.Sprintf(`
if [ "$1" = "version" ]; then
  echo "gno version: v1.8.1"
  exit 0
fi
sleep 30 &
echo $! > %q
wait
`, pidFile))

	r, err := RunAuthorization(context.Background(), Config{GnoBin: slowGno, Timeout: 250 * time.Millisecond}, vulnFixtureDir, scenario)
	if err == nil || !r.TimedOut || r.Outcome != OutcomeIncomplete || r.Classification != "Potential" {
		t.Fatalf("expected TimedOut Incomplete/Potential, got err=%v r=%+v", err, r)
	}

	pidBytes, readErr := os.ReadFile(pidFile)
	if readErr != nil {
		t.Fatalf("expected grandchild pid file: %v", readErr)
	}
	pid, convErr := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if convErr != nil || pid <= 0 {
		t.Fatalf("invalid grandchild pid %q: %v", string(pidBytes), convErr)
	}

	// Give kernel a brief moment to reap killed process group, then verify grandchild is gone.
	deadline := time.Now().Add(2 * time.Second)
	for {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			break
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("grandchild process %d survived timeout cleanup (kill -0 err=%v)", pid, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func TestSecureControlRejectsUnexpectedResult(t *testing.T) {
	cases := []struct {
		name   string
		output string
	}{
		{
			name: "wrong_panic_message",
			output: `=== RUN   TestEdgecaseAuthorizationProbe
    EDGECASE_OBS_INIT initial_baseline=""
    EDGECASE_OBS_OWNER owner_rejected=false owner_panic="" after_owner_update="owner-value"
    EDGECASE_OBS_UNAUTH unauthorized_rejected=true unauthorized_panic="other panic" final_state="owner-value"
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`,
		},
		{
			name: "unauthorized_accepted",
			output: `=== RUN   TestEdgecaseAuthorizationProbe
    EDGECASE_OBS_INIT initial_baseline=""
    EDGECASE_OBS_OWNER owner_rejected=false owner_panic="" after_owner_update="owner-value"
    EDGECASE_OBS_UNAUTH unauthorized_rejected=false unauthorized_panic="" final_state="attacker-value"
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`,
		},
		{
			name: "unexpected_initial_baseline",
			output: `=== RUN   TestEdgecaseAuthorizationProbe
    EDGECASE_OBS_INIT initial_baseline="dirty"
    EDGECASE_OBS_OWNER owner_rejected=false owner_panic="" after_owner_update="owner-value"
    EDGECASE_OBS_UNAUTH unauthorized_rejected=true unauthorized_panic="unauthorized" final_state="owner-value"
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fakeGno := writeFakeGnoWithTestOutput(t, tc.output, 0)
			r, err := RunAuthorizationControl(context.Background(), Config{GnoBin: fakeGno}, controlFixtureDir, authPolicy)
			if err == nil || r.Outcome != OutcomeIncomplete {
				t.Fatalf("expected OutcomeIncomplete for control %s, got err=%v r=%+v", tc.name, err, r)
			}
		})
	}
}

func writeRecordingFakeGno(t *testing.T) (gnoBin string, logFile string) {
	t.Helper()
	logFile = filepath.Join(t.TempDir(), "invocations.log")
	script := fmt.Sprintf(`
echo "$*" >> %q
if [ "$1" = "version" ]; then
  echo "gno version: v1.8.1"
  exit 0
fi
exit 0
`, logFile)
	return writeFakeGno(t, script), logFile
}

func TestFailClosedWhenUnshareMissing(t *testing.T) {
	scenario := buildVulnScenario(t, vulnFixtureDir)
	fakeGno, logFile := writeRecordingFakeGno(t)

	missingUnshare := filepath.Join(t.TempDir(), "missing-unshare")
	r, err := RunAuthorization(context.Background(), Config{
		GnoBin:       fakeGno,
		unsharePaths: []string{missingUnshare},
	}, vulnFixtureDir, scenario)
	if err == nil {
		t.Fatalf("expected error when unshare is missing, got nil (report=%+v)", r)
	}
	if r.Outcome != OutcomeIncomplete || r.Classification != "Potential" {
		t.Fatalf("expected Incomplete/Potential, got outcome=%q classification=%q", r.Outcome, r.Classification)
	}
	if !strings.Contains(r.IncompleteReason, "unshare") {
		t.Fatalf("expected IncompleteReason to mention unshare, got %q", r.IncompleteReason)
	}
	if r.Isolation.NetworkNamespaceIsolated || r.Isolation.FilesystemIsolated {
		t.Fatalf("expected NetworkNamespaceIsolated=false and FilesystemIsolated=false, got %+v", r.Isolation)
	}
	if r.ToolVersion != "" || len(r.Command) != 0 || r.RawOutput != "" {
		t.Fatalf("expected no gno execution after isolation failure, got version=%q cmd=%v output=%q", r.ToolVersion, r.Command, r.RawOutput)
	}
	if invocations, readErr := os.ReadFile(logFile); !errors.Is(readErr, os.ErrNotExist) {
		t.Fatalf("expected zero gno invocations (neither version nor test), got err=%v log=%q", readErr, string(invocations))
	}
}

func TestFailClosedWhenUnshareNamespaceFails(t *testing.T) {
	scenario := buildVulnScenario(t, vulnFixtureDir)
	fakeGno, logFile := writeRecordingFakeGno(t)

	fakeUnshareDir := t.TempDir()
	fakeUnshare := filepath.Join(fakeUnshareDir, "unshare")
	if err := os.WriteFile(fakeUnshare, []byte("#!/bin/sh\necho 'unshare: operation not permitted' >&2\nexit 1\n"), 0700); err != nil {
		t.Fatal(err)
	}

	r, err := RunAuthorization(context.Background(), Config{
		GnoBin:              fakeGno,
		unsharePaths:        []string{fakeUnshare},
		allowNonRootUnshare: true,
	}, vulnFixtureDir, scenario)
	if err == nil {
		t.Fatalf("expected error when unshare namespace creation fails, got nil (report=%+v)", r)
	}
	if r.Outcome != OutcomeIncomplete || r.Classification != "Potential" {
		t.Fatalf("expected Incomplete/Potential, got outcome=%q classification=%q", r.Outcome, r.Classification)
	}
	if !strings.Contains(r.IncompleteReason, "unshare") {
		t.Fatalf("expected IncompleteReason to mention unshare, got %q", r.IncompleteReason)
	}
	if r.Isolation.NetworkNamespaceIsolated || r.Isolation.FilesystemIsolated {
		t.Fatalf("expected NetworkNamespaceIsolated=false and FilesystemIsolated=false, got %+v", r.Isolation)
	}
	if r.ToolVersion != "" || len(r.Command) != 0 || r.RawOutput != "" {
		t.Fatalf("expected no gno execution after isolation failure, got version=%q cmd=%v output=%q", r.ToolVersion, r.Command, r.RawOutput)
	}
	if invocations, readErr := os.ReadFile(logFile); !errors.Is(readErr, os.ErrNotExist) {
		t.Fatalf("expected zero gno invocations (neither version nor test), got err=%v log=%q", readErr, string(invocations))
	}
}

func TestDisableNetworkIsolationOverrideReported(t *testing.T) {
	scenario := buildVulnScenario(t, vulnFixtureDir)
	validOut := `=== RUN   TestEdgecaseAuthorizationProbe
    EDGECASE_OBS_INIT initial_baseline=""
    EDGECASE_OBS_OWNER owner_rejected=false owner_panic="" after_owner_update="owner-value"
    EDGECASE_OBS_UNAUTH unauthorized_rejected=false unauthorized_panic="" final_state="attacker-value"
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`
	fakeGno := writeFakeGnoWithTestOutput(t, validOut, 0)

	// Clear PATH to confirm override does not depend on unshare being present.
	t.Setenv("PATH", t.TempDir())

	r, err := RunAuthorization(context.Background(), Config{
		GnoBin:                  fakeGno,
		DisableNetworkIsolation: true,
	}, vulnFixtureDir, scenario)
	if err != nil {
		t.Fatalf("expected DisableNetworkIsolation override to succeed, got err=%v (reason=%s)", err, r.IncompleteReason)
	}
	if r.Outcome != OutcomeConfirmedVulnerability || r.Classification != "Confirmed" {
		t.Fatalf("expected ConfirmedVulnerability/Confirmed, got outcome=%q classification=%q", r.Outcome, r.Classification)
	}
	if !r.Isolation.DisposableWorkspace || !r.Isolation.ScrubbedEnvironment {
		t.Fatalf("expected DisposableWorkspace=true and ScrubbedEnvironment=true, got %+v", r.Isolation)
	}
	if r.Isolation.NetworkNamespaceIsolated || r.Isolation.FilesystemIsolated {
		t.Fatalf("expected NetworkNamespaceIsolated=false and FilesystemIsolated=false, got %+v", r.Isolation)
	}
	if !strings.Contains(r.Isolation.Details, "disabled by configuration") {
		t.Fatalf("expected Isolation.Details to report disabled configuration, got %q", r.Isolation.Details)
	}
	if len(r.Command) == 0 || r.Command[0] != fakeGno {
		t.Fatalf("expected direct gno command %q without unshare, got %v", fakeGno, r.Command)
	}
}

func TestIgnoresFakeUnshareInInheritedPATH(t *testing.T) {
	scenario := buildVulnScenario(t, vulnFixtureDir)
	validOut := `=== RUN   TestEdgecaseAuthorizationProbe
    EDGECASE_OBS_INIT initial_baseline=""
    EDGECASE_OBS_OWNER owner_rejected=false owner_panic="" after_owner_update="owner-value"
    EDGECASE_OBS_UNAUTH unauthorized_rejected=false unauthorized_panic="" final_state="attacker-value"
--- PASS: TestEdgecaseAuthorizationProbe (0.01s)
`
	fakeGno := writeFakeGnoWithTestOutput(t, validOut, 0)

	fakeUnshareDir := t.TempDir()
	sentinel := filepath.Join(t.TempDir(), "fake-unshare-invoked")
	fakeUnshare := filepath.Join(fakeUnshareDir, "unshare")
	script := fmt.Sprintf("#!/bin/sh\necho invoked > %q\nexit 1\n", sentinel)
	if err := os.WriteFile(fakeUnshare, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeUnshareDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	r, err := RunAuthorization(context.Background(), Config{GnoBin: fakeGno}, vulnFixtureDir, scenario)
	if err != nil {
		t.Fatalf("expected trusted system unshare to be used despite fake unshare in PATH, got err=%v (reason=%s)", err, r.IncompleteReason)
	}
	if _, statErr := os.Stat(sentinel); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("fake unshare in inherited PATH was executed (stat err=%v)", statErr)
	}
	if !r.Isolation.NetworkNamespaceIsolated || r.Isolation.FilesystemIsolated {
		t.Fatalf("expected NetworkNamespaceIsolated=true and FilesystemIsolated=false, got %+v", r.Isolation)
	}
	if len(r.Command) == 0 || (r.Command[0] != "/usr/bin/unshare" && r.Command[0] != "/bin/unshare") {
		t.Fatalf("expected trusted system unshare path in Command[0], got %v", r.Command)
	}
}

func TestResolveTrustedUnshareSecurityChecks(t *testing.T) {
	t.Run("rejects_group_and_world_writable_executables", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			mode os.FileMode
		}{
			{name: "group_writable", mode: 0720},
			{name: "world_writable", mode: 0702},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p := filepath.Join(t.TempDir(), "unshare")
				if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(p, tc.mode); err != nil {
					t.Fatal(err)
				}
				_, err := resolveTrustedUnshare([]string{p}, false)
				if err == nil || !strings.Contains(err.Error(), "writable by group or others") {
					t.Fatalf("expected group/other writable error for mode %04o, got %v", tc.mode, err)
				}
			})
		}
	})

	t.Run("follows_symlinks_to_inspect_target", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target-unshare")
		if err := os.WriteFile(target, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(target, 0720); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "unshare-link")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		_, err := resolveTrustedUnshare([]string{link}, false)
		if err == nil || !strings.Contains(err.Error(), "writable by group or others") {
			t.Fatalf("expected symlink target permission check failure, got %v", err)
		}
	})

	t.Run("rejects_non_root_owned_executable_and_fails_closed", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "unshare")
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
			t.Fatal(err)
		}
		if os.Geteuid() == 0 {
			if err := os.Chown(p, 65534, 65534); err != nil {
				t.Skipf("cannot chown test binary to non-root: %v", err)
			}
		}

		_, err := resolveTrustedUnshare([]string{p}, false)
		if err == nil || !strings.Contains(err.Error(), "not owned by root") {
			t.Fatalf("expected non-root ownership error, got %v", err)
		}

		scenario := buildVulnScenario(t, vulnFixtureDir)
		fakeGno, logFile := writeRecordingFakeGno(t)
		r, runErr := RunAuthorization(context.Background(), Config{
			GnoBin:       fakeGno,
			unsharePaths: []string{p},
		}, vulnFixtureDir, scenario)
		if runErr == nil || r.Outcome != OutcomeIncomplete || !strings.Contains(r.IncompleteReason, "not owned by root") {
			t.Fatalf("expected fail-closed Incomplete for non-root unshare, got err=%v report=%+v", runErr, r)
		}
		if invocations, readErr := os.ReadFile(logFile); !errors.Is(readErr, os.ErrNotExist) {
			t.Fatalf("expected zero gno invocations after non-root unshare rejection, got err=%v log=%q", readErr, string(invocations))
		}
	})

	t.Run("accepts_valid_trusted_system_unshare", func(t *testing.T) {
		resolved, err := resolveTrustedUnshare(nil, false)
		if err != nil {
			t.Fatalf("expected valid trusted system unshare, got %v", err)
		}
		if resolved != "/usr/bin/unshare" && resolved != "/bin/unshare" {
			t.Fatalf("unexpected trusted unshare path %q", resolved)
		}
	})
}
