package scenarios

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/jotel-dev/edgecase/internal/analysis"
)

const fixture = "../../testdata/fixtures/vulnerable-config"

var policy = analysis.Policy{Function: "UpdateConfig", Protected: "configValue", Owner: "owner"}

func copyFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS(fixture)); err != nil {
		t.Fatal(err)
	}
	return dir
}

func build(t *testing.T, dir string) AuthorizationScenario {
	t.Helper()
	digest, err := AuthorizationDigest(dir)
	if err != nil {
		t.Fatal(err)
	}
	result, checkErr := analysis.Check(dir, policy)
	s, err := BuildAuthorization(dir, digest, policy, result, checkErr)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAuthorizationScenario(t *testing.T) {
	s := build(t, fixture)
	if s != build(t, copyFixture(t)) {
		t.Fatal("record depends on checkout location")
	}
	if s.Fixture != "testdata/fixtures/vulnerable-config" || s.Package != "gno.land/r/edgecase/vulnerableconfig" ||
		s.Policy != policy || s.Classification != "Potential" || len(s.SourceSHA256) != sha256.Size*2 ||
		s.ID != "owner-only-config-v1:"+s.SourceSHA256 {
		t.Fatalf("wrong identity: %+v", s)
	}
	if s.Start.Filename != "config.gno" || s.End.Filename != "config.gno" || s.Start.Line != 18 || s.End.Line != 18 ||
		s.Start.Column != 5 || s.End.Column != 27 {
		t.Fatalf("wrong span: %v .. %v", s.Start, s.End)
	}
	if s.OwnerActor != "alice" || s.UnauthorizedActor != "bob" || s.Baseline != "owner-value" || s.RequestedValue != "attacker-value" || s.ExpectedState != s.Baseline ||
		s.Precondition != "The fixture manually seeds alice as owner and establishes the configuration baseline." ||
		s.Action != "The non-owner bob invokes UpdateConfig with a distinct configuration value." ||
		s.ExpectedRejection != "The non-owner update must panic and preserve the baseline." {
		t.Fatalf("wrong specification: %+v", s)
	}
}

func TestRejectUnusableAnalysis(t *testing.T) {
	digest, err := AuthorizationDigest(fixture)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := analysis.Check(fixture, policy)
	if err != nil || len(valid.Findings) != 1 {
		t.Fatalf("fixture analysis: %+v, %v", valid, err)
	}
	f := valid.Findings[0]
	confirmed, shifted, other := f, f, f
	confirmed.Classification = "Confirmed"
	shifted.Start.Column++
	other.Protected = "other"
	for _, tc := range []struct {
		name   string
		p      analysis.Policy
		result analysis.Result
		err    error
	}{
		{"analysis error", policy, valid, errors.New("intake failed")},
		{"incomplete", policy, analysis.Result{Findings: valid.Findings, Incomplete: []analysis.Evidence{f.Evidence}}, nil},
		{"missing", policy, analysis.Result{}, nil},
		{"ambiguous", policy, analysis.Result{Findings: []analysis.Finding{f, f}}, nil},
		{"confirmed", policy, analysis.Result{Findings: []analysis.Finding{confirmed}}, nil},
		{"wrong span", policy, analysis.Result{Findings: []analysis.Finding{shifted}}, nil},
		{"wrong finding", policy, analysis.Result{Findings: []analysis.Finding{other}}, nil},
		{"wrong owner", analysis.Policy{Function: policy.Function, Protected: policy.Protected, Owner: "other"}, valid, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := BuildAuthorization(fixture, digest, tc.p, tc.result, tc.err)
			if err == nil || s != (AuthorizationScenario{}) {
				t.Fatalf("unexpected scenario %+v, err %v", s, err)
			}
		})
	}
	valid.Findings[0].Reason = "Different diagnostic wording"
	if _, err := BuildAuthorization(fixture, digest, policy, valid, nil); err != nil {
		t.Fatal(err)
	}
}

func TestSnapshotChangeWithUnchangedSpan(t *testing.T) {
	dir := copyFixture(t)
	before := build(t, dir)
	result, err := analysis.Check(dir, policy)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.gno")
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(src, []byte("\n// source revision\n")...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildAuthorization(dir, before.SourceSHA256, policy, result, nil); err == nil {
		t.Fatal("accepted stale snapshot")
	}
	after := build(t, dir)
	if after.Start != before.Start || after.End != before.End || after.SourceSHA256 == before.SourceSHA256 || after.ID == before.ID {
		t.Fatalf("unexpected revised record: %+v", after)
	}
}

func TestRejectOtherRealm(t *testing.T) {
	if _, err := AuthorizationDigest("../../gno/realms/config"); err == nil {
		t.Fatal("accepted reference realm as vulnerable fixture")
	}
}

// Keep the generation-only schema explicit so a new observation or status
// field cannot silently appear with a misleading zero value.
func TestScenarioFieldsAreSpecificationOnly(t *testing.T) {
	want := []string{"ID", "Fixture", "Package", "SourceSHA256", "Policy", "Classification", "Start", "End", "OwnerActor", "UnauthorizedActor", "Precondition", "Baseline", "Action", "RequestedValue", "ExpectedState", "ExpectedRejection"}
	fields := reflect.VisibleFields(reflect.TypeOf(AuthorizationScenario{}))
	var got []string
	for _, field := range fields {
		got = append(got, field.Name)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scenario schema: %v", got)
	}
}
