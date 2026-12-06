// Package scenarios describes expected security behavior for reviewed local fixtures.
package scenarios

import (
	"crypto/sha256"
	"fmt"
	"go/token"
	"os"
	"path/filepath"
	"strings"

	"github.com/gnolang/gno/gnovm/pkg/parser"
	"github.com/jotel-dev/edgecase/internal/analysis"
)

const fixturePackage = "gno.land/r/edgecase/vulnerableconfig"

// AuthorizationScenario is a specification. The span is relative to Fixture,
// and End is exclusive, as in the source finding.
type AuthorizationScenario struct {
	ID, Fixture, Package, SourceSHA256             string
	Policy                                         analysis.Policy
	Classification                                 string
	Start, End                                     token.Position
	OwnerActor, UnauthorizedActor                  string
	Precondition, Baseline, Action, RequestedValue string
	ExpectedState, ExpectedRejection               string
}

// AuthorizationDigest captures the fixture snapshot before analysis.Check.
// Hash file names and individual content hashes in fixed order to preserve
// boundaries. The test source is included because it defines the seeded setup.
func AuthorizationDigest(dir string) (string, error) {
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
	h := sha256.New()
	for _, name := range []string{"config.gno", "config_test.gno", "gnomod.toml"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return "", err
		}
		switch name {
		case "config.gno":
			file, err := parser.ParseFile(token.NewFileSet(), name, data, parser.PackageClauseOnly)
			if err != nil {
				return "", err
			}
			if file.Name.Name != "vulnerableconfig" {
				return "", fmt.Errorf("unexpected Gno package %q", file.Name.Name)
			}
		case "gnomod.toml":
			const manifest = "module = \"" + fixturePackage + "\"\ngno = \"0.9\""
			if strings.TrimSpace(strings.ReplaceAll(string(data), "\r\n", "\n")) != manifest {
				return "", fmt.Errorf("expected vulnerable configuration fixture manifest")
			}
		}
		fmt.Fprintf(h, "%s\x00%x\n", name, sha256.Sum256(data))
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

// BuildAuthorization consumes the digest captured before Check and its full
// result/error. Rechecking the current source validates detector provenance
// without treating the human-readable reason as a rule identifier.
func BuildAuthorization(dir, digest string, policy analysis.Policy, result analysis.Result, checkErr error) (AuthorizationScenario, error) {
	var zero AuthorizationScenario
	if checkErr != nil {
		return zero, fmt.Errorf("authorization analysis: %w", checkErr)
	}
	want := analysis.Policy{Function: "UpdateConfig", Protected: "configValue", Owner: "owner"}
	if policy != want {
		return zero, fmt.Errorf("unsupported fixture policy")
	}
	if len(result.Incomplete) != 0 || len(result.Findings) != 1 {
		return zero, fmt.Errorf("expected complete analysis with one authorization finding")
	}
	f := result.Findings[0]
	if f.Classification != "Potential" || f.Function != policy.Function || f.Protected != policy.Protected {
		return zero, fmt.Errorf("finding does not match the Potential authorization policy")
	}
	current, err := analysis.Check(dir, policy)
	if err != nil {
		return zero, err
	}
	if len(current.Incomplete) != 0 || len(current.Findings) != 1 {
		return zero, fmt.Errorf("current source does not support finding")
	}
	match := current.Findings[0]
	if match.Start != f.Start || match.End != f.End || match.Classification != f.Classification ||
		match.Function != f.Function || match.Protected != f.Protected {
		return zero, fmt.Errorf("finding does not match current analysis")
	}
	currentDigest, err := AuthorizationDigest(dir)
	if err != nil {
		return zero, err
	}
	if digest != currentDigest {
		return zero, fmt.Errorf("fixture changed since snapshot")
	}

	start, end := f.Start, f.End
	start.Filename, end.Filename = "config.gno", "config.gno"
	return AuthorizationScenario{
		ID: "owner-only-config-v1:" + digest, Fixture: "testdata/fixtures/vulnerable-config",
		Package: fixturePackage, SourceSHA256: digest, Policy: policy, Classification: f.Classification,
		Start: start, End: end, OwnerActor: "alice", UnauthorizedActor: "bob",
		Precondition: "The fixture manually seeds alice as owner and establishes the configuration baseline.",
		Baseline:     "owner-value", Action: "The non-owner bob invokes UpdateConfig with a distinct configuration value.",
		RequestedValue: "attacker-value", ExpectedState: "owner-value", ExpectedRejection: "The non-owner update must panic and preserve the baseline.",
	}, nil
}
