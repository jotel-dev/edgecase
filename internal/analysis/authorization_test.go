package analysis

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jotel-dev/edgecase/internal/intake"
)

var configPolicy = Policy{"UpdateConfig", "configValue", "owner"}

func TestConfigRealms(t *testing.T) {
	for _, tc := range []struct {
		dir  string
		want int
	}{
		{"../../gno/realms/config", 0},
		{"../../testdata/fixtures/vulnerable-config", 1},
	} {
		result, err := Check(tc.dir, configPolicy)
		if err != nil || len(result.Incomplete) != 0 || len(result.Findings) != tc.want {
			t.Fatalf("%s: %+v, %v", tc.dir, result, err)
		}
		if tc.want == 0 {
			continue
		}
		f := result.Findings[0]
		if f.Function != "UpdateConfig" || f.Protected != "configValue" || f.Classification != "Potential" || f.Reason == "" ||
			f.Start.Filename != filepath.Join(tc.dir, "config.gno") || f.Start.Line != 18 || f.Start.Column != 5 || f.End.Line != 18 || f.End.Column != 27 {
			t.Fatalf("unexpected evidence: %+v", f)
		}
	}
}

func TestSupportedBoundary(t *testing.T) {
	const frame = "if !cur.IsCurrent() { panic(\"invalid\") }\n"
	const bind = "caller := cur.Previous().Address()\n"
	const guard = "if caller != owner { panic(\"unauthorized\") }\n"
	const write = "configValue = v\n"
	for _, tc := range []struct {
		name, body string
		hits, gaps int
	}{
		{"missing comparison", frame + bind + write, 1, 0},
		{"context only", frame + write, 1, 0},
		{"guard in comment", "/* " + frame + bind + guard + " */\n" + write, 1, 0},
		{"misleading comment on guarded write", frame + bind + guard + "// no authorization\n" + write, 0, 0},
		{"late guard", frame + bind + write + guard, 1, 0},
		{"ambiguous alias", frame + bind + "other := caller\n" + write, 0, 1},
		{"reassigned caller", frame + bind + "caller = owner\n" + guard + write, 0, 1},
		{"caller reassigned after authorization", frame + bind + guard + "caller = owner\n" + guard + write, 0, 1},
		{"unchecked frame", bind + guard + write, 0, 1},
		{"local shadow", "configValue := v\n" + write, 0, 1},
		{"nested guard", frame + bind + "if v == \"\" { " + guard + " }\n" + write, 0, 1},
		{"helper call", "setValue(v)", 0, 1},
		{"pointer write", "*ptr = v", 0, 1},
		{"unknown rhs", "configValue = getValue()", 0, 1},
		{"nonterminating mismatch", frame + bind + "if caller != owner {}\n" + write, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{
				"state.gno":        "package config\nvar owner address\nvar configValue string\n",
				"setter.gno":       "package config\nfunc UpdateConfig(cur realm, v string) {\n" + tc.body + "\n}\n",
				"ignored_test.gno": "intentionally invalid",
			}
			for name, src := range files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0600); err != nil {
					t.Fatal(err)
				}
			}
			result, err := Check(dir, configPolicy)
			if err != nil || len(result.Findings) != tc.hits || len(result.Incomplete) != tc.gaps {
				t.Fatalf("result %+v, err %v", result, err)
			}
		})
	}
}

func TestConflictingPackageBindings(t *testing.T) {
	for _, tc := range []struct{ name, declaration string }{
		{"owner", "var owner string"},
		{"configValue", "var configValue address"},
		{"configValue", "const configValue = 1"},
	} {
		t.Run(tc.declaration, func(t *testing.T) {
			dir := t.TempDir()
			// Put the expected types last: overwriting the first binding would
			// otherwise make this package look like an ordinary unguarded setter.
			files := map[string]string{
				"a.gno": "package config\n" + tc.declaration,
				"b.gno": "package config\nvar owner address\nvar configValue string\nfunc UpdateConfig(cur realm, v string) { configValue = v }",
			}
			for name, src := range files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0600); err != nil {
					t.Fatal(err)
				}
			}
			_, err := Check(dir, configPolicy)
			if err == nil || !strings.Contains(err.Error(), "duplicate package declaration "+strconv.Quote(tc.name)) {
				t.Fatalf("expected duplicate declaration error for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestSetterParameterShadowsProtectedBinding(t *testing.T) {
	dir := t.TempDir()
	const src = `package config
var owner address
var configValue string
func UpdateConfig(cur realm, configValue string) {
	configValue = "local"
}`
	if err := os.WriteFile(filepath.Join(dir, "config.gno"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := Check(dir, configPolicy)
	if err != nil || len(result.Findings) != 0 || len(result.Incomplete) != 1 || result.Incomplete[0].Reason != "parameter shadows a required binding" {
		t.Fatalf("expected incomplete coverage for the shadowed parameter, got %+v, %v", result, err)
	}
}

func TestCheckSnapshotFixtures(t *testing.T) {
	for _, tc := range []struct {
		name     string
		dir      string
		wantHits int
	}{
		{"reference", "../../gno/realms/config", 0},
		{"vulnerable", "../../testdata/fixtures/vulnerable-config", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dirRes, err := Check(tc.dir, configPolicy)
			if err != nil {
				t.Fatalf("Check(%s): %v", tc.dir, err)
			}
			snap, err := intake.LoadLocal(tc.dir)
			if err != nil {
				t.Fatalf("LoadLocal(%s): %v", tc.dir, err)
			}
			snapRes, err := CheckSnapshot(snap, configPolicy)
			if err != nil {
				t.Fatalf("CheckSnapshot(%s): %v", tc.dir, err)
			}
			if len(snapRes.Incomplete) != len(dirRes.Incomplete) || len(snapRes.Findings) != tc.wantHits || len(snapRes.Findings) != len(dirRes.Findings) {
				t.Fatalf("mismatch: dir=%+v snap=%+v", dirRes, snapRes)
			}
			if tc.wantHits == 1 {
				df, sf := dirRes.Findings[0], snapRes.Findings[0]
				if sf.Function != df.Function || sf.Protected != df.Protected || sf.Classification != "Potential" ||
					sf.Start.Filename != "config.gno" || sf.Start.Line != df.Start.Line || sf.Start.Column != df.Start.Column ||
					sf.End.Line != df.End.Line || sf.End.Column != df.End.Column {
					t.Fatalf("finding mismatch: dir=%+v snap=%+v", df, sf)
				}
			}
		})
	}
}

func TestCheckSnapshotDeployedMultiFileAndExclusion(t *testing.T) {
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)

	stateFile, err := intake.NewFile("state.gno", []byte("package config\nvar owner address\nvar configValue string\n"))
	if err != nil {
		t.Fatal(err)
	}
	setterFile, err := intake.NewFile("setter.gno", []byte("package config\nfunc UpdateConfig(cur realm, v string) {\n\tif !cur.IsCurrent() { panic(\"invalid\") }\n\tconfigValue = v\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	testFile, err := intake.NewFile("setter_test.gno", []byte("package config\n// intentionally invalid gno test syntax {{{"))
	if err != nil {
		t.Fatal(err)
	}
	filetestFile, err := intake.NewFile("z0_filetest.gno", []byte("package main\n// intentionally invalid {{{"))
	if err != nil {
		t.Fatal(err)
	}
	modFile, err := intake.NewFile("gnomod.toml", []byte("module = \"gno.land/r/demo/cfg\"\ngno = \"0.9\"\n"))
	if err != nil {
		t.Fatal(err)
	}

	snap, err := intake.BuildSnapshot(
		intake.OriginDeployed,
		"testnet",
		"onyx-1",
		"https://rpc.example:443",
		12345,
		"gno.land/r/demo/cfg",
		now,
		[]intake.File{stateFile, setterFile, testFile, filetestFile, modFile},
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}

	res, err := CheckSnapshot(snap, configPolicy)
	if err != nil {
		t.Fatalf("CheckSnapshot: %v", err)
	}
	if len(res.Incomplete) != 0 || len(res.Findings) != 1 {
		t.Fatalf("expected 1 finding and 0 incomplete, got %+v", res)
	}
	f := res.Findings[0]
	if f.Start.Filename != "setter.gno" || f.Start.Line != 4 || f.Classification != "Potential" {
		t.Fatalf("unexpected finding span/metadata: %+v", f)
	}
}

func TestCheckSnapshotRejectsTamperingAndPropagatesGaps(t *testing.T) {
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)

	t.Run("mutated_bytes_or_digest_rejected", func(t *testing.T) {
		snap, err := intake.LoadLocal("../../testdata/fixtures/vulnerable-config")
		if err != nil {
			t.Fatal(err)
		}
		mutatedBytes := snap
		mutatedBytes.Files = append([]intake.File(nil), snap.Files...)
		mutatedBytes.Files[0].Data = append([]byte(nil), snap.Files[0].Data...)
		mutatedBytes.Files[0].Data[0] = 'X'
		if _, err := CheckSnapshot(mutatedBytes, configPolicy); err == nil {
			t.Fatal("expected CheckSnapshot to reject mutated file bytes")
		}

		badDigest := snap
		badDigest.Digest = "0000"
		if _, err := CheckSnapshot(badDigest, configPolicy); err == nil {
			t.Fatal("expected CheckSnapshot to reject bad digest")
		}
	})

	t.Run("coverage_gaps_and_unresolved_imports_produce_incomplete", func(t *testing.T) {
		f, err := intake.NewFile("config.gno", []byte("package config\nimport \"gno.land/p/nt/ufmt/v0\"\nvar owner address\nvar configValue string\nfunc UpdateConfig(cur realm, v string) {\n\t_ = ufmt.Sprintf\n\tconfigValue = v\n}\n"))
		if err != nil {
			t.Fatal(err)
		}
		extImports, parseGaps := intake.ExtractExternalImports([]intake.File{f}, intake.DefaultChainDomain)
		var gaps []string
		gaps = append(gaps, parseGaps...)
		for _, imp := range extImports {
			gaps = append(gaps, "unresolved external import: "+imp)
		}

		snap, err := intake.BuildSnapshot(intake.OriginDeployed, "testnet", "onyx-1", "https://rpc.example:443", 500, "gno.land/r/demo/cfg", now, []intake.File{f}, gaps)
		if err != nil {
			t.Fatal(err)
		}
		res, err := CheckSnapshot(snap, configPolicy)
		if err != nil {
			t.Fatalf("CheckSnapshot: %v", err)
		}
		if len(res.Incomplete) < 2 {
			t.Fatalf("expected both import-incompleteness and propagated snapshot coverage gap, got %+v", res.Incomplete)
		}
		foundGap := false
		for _, inc := range res.Incomplete {
			if strings.Contains(inc.Reason, "unresolved external import: gno.land/p/nt/ufmt/v0") {
				foundGap = true
			}
		}
		if !foundGap {
			t.Fatalf("expected propagated snapshot coverage gap in Incomplete, got %+v", res.Incomplete)
		}
	})
}

func TestCheckSnapshotEdgeCasesAndPolicyPrecedence(t *testing.T) {
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)

	t.Run("empty_snapshot_no_prod_gno_is_incomplete", func(t *testing.T) {
		mod, _ := intake.NewFile("gnomod.toml", []byte("module = \"gno.land/r/demo/empty\"\ngno = \"0.9\"\n"))
		snap, err := intake.BuildSnapshot(intake.OriginDeployed, "testnet", "onyx-1", "https://rpc.example:443", 10, "gno.land/r/demo/empty", now, []intake.File{mod}, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := CheckSnapshot(snap, configPolicy)
		if err != nil {
			t.Fatalf("CheckSnapshot: %v", err)
		}
		if len(res.Findings) != 0 || len(res.Incomplete) != 1 || res.Incomplete[0].Reason != "target receiverless function unavailable" {
			t.Fatalf("expected incomplete coverage for empty snapshot, got %+v", res)
		}
	})

	t.Run("mixed_production_packages_rejected", func(t *testing.T) {
		a, _ := intake.NewFile("a.gno", []byte("package alpha\n"))
		b, _ := intake.NewFile("b.gno", []byte("package beta\n"))
		snap, err := intake.BuildSnapshot(intake.OriginDeployed, "testnet", "onyx-1", "https://rpc.example:443", 10, "gno.land/r/demo/mixed", now, []intake.File{a, b}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CheckSnapshot(snap, configPolicy); err == nil || !strings.Contains(err.Error(), "mixed production packages") {
			t.Fatalf("expected mixed production packages error, got %v", err)
		}
	})

	t.Run("malformed_gno_source_returns_parse_error", func(t *testing.T) {
		bad, _ := intake.NewFile("bad.gno", []byte("package demo\nfunc Broken( {{{"))
		snap, err := intake.BuildSnapshot(intake.OriginDeployed, "testnet", "onyx-1", "https://rpc.example:443", 10, "gno.land/r/demo/bad", now, []intake.File{bad}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := CheckSnapshot(snap, configPolicy); err == nil {
			t.Fatal("expected parse error for malformed .gno source")
		}
	})

	t.Run("unsupported_pattern_with_coverage_gaps", func(t *testing.T) {
		f, _ := intake.NewFile("config.gno", []byte("package config\nvar owner address\nvar configValue string\nfunc UpdateConfig(cur realm, v string) {\n\tsetValue(v)\n}\n"))
		snap, err := intake.BuildSnapshot(intake.OriginDeployed, "testnet", "onyx-1", "https://rpc.example:443", 10, "gno.land/r/demo/cfg", now, []intake.File{f}, []string{"missing test file"})
		if err != nil {
			t.Fatal(err)
		}
		res, err := CheckSnapshot(snap, configPolicy)
		if err != nil {
			t.Fatalf("CheckSnapshot: %v", err)
		}
		if len(res.Findings) != 0 || len(res.Incomplete) != 2 {
			t.Fatalf("expected 2 incomplete entries (unsupported stmt + coverage gap), got %+v", res)
		}
	})

	t.Run("nil_file_data_does_not_read_cwd", func(t *testing.T) {
		tmp := t.TempDir()
		vulnBytes, err := os.ReadFile("../../testdata/fixtures/vulnerable-config/config.gno")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tmp, "config.gno"), vulnBytes, 0600); err != nil {
			t.Fatal(err)
		}
		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(tmp); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })

		emptyFile, err := intake.NewFile("config.gno", nil)
		if err != nil {
			t.Fatal(err)
		}
		snap, err := intake.BuildSnapshot(intake.OriginDeployed, "testnet", "onyx-1", "https://rpc.example:443", 10, "gno.land/r/demo/empty", now, []intake.File{emptyFile}, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Force nil Data while keeping valid empty SHA-256 so Verify() passes.
		snap.Files[0].Data = nil
		if err := snap.Verify(); err != nil {
			t.Fatalf("expected nil Data with empty SHA-256 to verify: %v", err)
		}

		res, err := CheckSnapshot(snap, configPolicy)
		if err == nil {
			t.Fatalf("expected parse error from empty bytes, not disk fallback result %+v", res)
		}
	})

	t.Run("check_validates_policy_before_reading_dir", func(t *testing.T) {
		_, err := Check(filepath.Join(t.TempDir(), "does-not-exist"), Policy{Function: "unexported", Protected: "configValue", Owner: "owner"})
		if err == nil || !strings.Contains(err.Error(), "exported function") {
			t.Fatalf("expected policy validation error before ReadDir error, got %v", err)
		}
	})
}
