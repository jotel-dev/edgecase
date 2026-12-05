package analysis

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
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
