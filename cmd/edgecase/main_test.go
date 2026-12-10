package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gnolang/gno/gnovm/pkg/gnolang"
	rpcclient "github.com/gnolang/gno/tm2/pkg/bft/rpc/client"
	ctypes "github.com/gnolang/gno/tm2/pkg/bft/rpc/core/types"
	"github.com/jotel-dev/edgecase/internal/analysis"
	"github.com/jotel-dev/edgecase/internal/assessment"
	"github.com/jotel-dev/edgecase/internal/intake"
	"github.com/jotel-dev/edgecase/internal/report"
)

type fakeQueryRPC struct {
	chainID string
	height  int64
	paths   []string
	meta    map[string]assessment.PackageMeta
	files   map[string]map[string]string
	err     error
}

func (f *fakeQueryRPC) Status(context.Context, *int64) (*ctypes.ResultStatus, error) {
	if f.err != nil {
		return nil, f.err
	}
	var st ctypes.ResultStatus
	st.NodeInfo.Network = f.chainID
	st.SyncInfo.LatestBlockHeight = f.height
	return &st, nil
}

func (f *fakeQueryRPC) ABCIQueryWithOptions(_ context.Context, path string, data []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
	if f.err != nil {
		return nil, f.err
	}
	res := &ctypes.ResultABCIQuery{}
	switch {
	case strings.HasPrefix(path, "vm/qpaths"):
		prefix := string(data)
		var out []string
		for _, p := range f.paths {
			if strings.HasPrefix(p, prefix) {
				out = append(out, p)
			}
		}
		res.Response.Data = []byte(strings.Join(out, "\n"))
	case strings.HasPrefix(path, "vm/qinertpaths"):
		res.Response.Data = []byte("")
	case path == "vm/qpkgmeta_json":
		pkgPath := string(data)
		m, ok := f.meta[pkgPath]
		if !ok {
			m = assessment.PackageMeta{Path: pkgPath, Status: assessment.StatusAbsent}
		}
		b, _ := json.Marshal(m)
		res.Response.Data = b
	case path == "vm/qfile":
		q := string(data)
		if idx := strings.LastIndex(q, "/"); idx > 0 {
			pkgPath := q[:idx]
			fileName := q[idx+1:]
			if pkgFiles, ok := f.files[pkgPath]; ok {
				if content, exists := pkgFiles[fileName]; exists {
					res.Response.Data = []byte(content)
					return res, nil
				}
			}
		}
		res.Response.Data = []byte("")
		if pkgFiles, ok := f.files[q]; ok {
			names := make([]string, 0, len(pkgFiles))
			for name := range pkgFiles {
				names = append(names, name)
			}
			res.Response.Data = []byte(strings.Join(names, "\n"))
		}
	default:
		return nil, errors.New("unsupported query: " + path)
	}
	return res, nil
}

func noEnv(string) string { return "" }

func writeLocalRealmFixture(t *testing.T, withAuth bool) string {
	t.Helper()
	dir := t.TempDir()
	vaultSrc := `package vault

import (
	"chain/runtime/unsafe"
	"gno.land/p/nt/avl/v0"
)

var balances = avl.NewTree()

func Deposit(cur realm) {
	_ = unsafe.OriginSend()
}

func GetBalances() *avl.Tree {
	return balances
}
`
	if err := os.WriteFile(filepath.Join(dir, "vault.gno"), []byte(vaultSrc), 0600); err != nil {
		t.Fatal(err)
	}
	if withAuth {
		configSrc := `package vault

var (
	owner       address
	configValue string
)

func UpdateConfig(cur realm, next string) {
	if !cur.IsCurrent() {
		panic("invalid realm context")
	}
	configValue = next
}
`
		if err := os.WriteFile(filepath.Join(dir, "config.gno"), []byte(configSrc), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "gnomod.toml"), []byte("module = \"gno.land/r/local/vault\"\ngno = \"0.9\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRunLocalDirectoryAuditTextAndJSON(t *testing.T) {
	dir := writeLocalRealmFixture(t, true)

	t.Run("text_output_and_exit_zero_with_findings", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{
			"audit",
			"--auth-func", "UpdateConfig",
			"--auth-protected", "configValue",
			"--auth-owner", "owner",
			dir,
		}, &stdout, &stderr, assessment.NewClient, noEnv)

		if code != exitOK {
			t.Fatalf("expected exit 0 even with findings, got %d (stderr=%s)", code, stderr.String())
		}
		out := stdout.String()
		for _, want := range []string{
			"Target: gno.land/r/local/vault (local)",
			"Coverage: Incomplete",
			"WARNING: Coverage is incomplete",
			analysis.DetectorUnsafeOriginSend,
			analysis.DetectorMutablePointerLeak,
			analysis.DetectorAuthorization,
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("expected text output to contain %q, got:\n%s", want, out)
			}
		}
	})

	t.Run("json_output_preserves_provenance_and_findings", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{
			"audit",
			"--format", "json",
			"--auth-func", "UpdateConfig",
			"--auth-protected", "configValue",
			"--auth-owner", "owner",
			dir,
		}, &stdout, &stderr, assessment.NewClient, noEnv)

		if code != exitOK {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var rep report.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal json report: %v\n%s", err, stdout.String())
		}
		if rep.Target.Origin != intake.OriginLocal || rep.PackageMeta != nil || rep.Target.PackagePath != "gno.land/r/local/vault" {
			t.Fatalf("unexpected provenance: %+v meta=%+v", rep.Target, rep.PackageMeta)
		}
		if rep.CoverageStatus != report.CoverageIncomplete {
			t.Fatalf("expected CoverageIncomplete, got %q", rep.CoverageStatus)
		}
		if len(rep.Findings) != 3 {
			t.Fatalf("expected 3 findings, got %d: %+v", len(rep.Findings), rep.Findings)
		}
	})
}

func TestRunDeployedAssessmentWithFakeRPC(t *testing.T) {
	pkgPath := "gno.land/r/demo/vault"
	pkgAddr := gnolang.DerivePkgCryptoAddr(pkgPath).Bech32().String()
	fake := &fakeQueryRPC{
		chainID: "test4",
		height:  100,
		paths:   []string{pkgPath},
		meta: map[string]assessment.PackageMeta{
			pkgPath: {
				Path:    pkgPath,
				Status:  assessment.StatusLive,
				Creator: "g1creator000000000000000000000000000000",
				Height:  55,
			},
		},
		files: map[string]map[string]string{
			pkgPath: {
				"vault.gno": `package vault
import "chain/runtime/unsafe"
func Deposit(cur realm) {
	_ = unsafe.OriginSend()
}
`,
			},
		},
	}
	factory := func(cfg assessment.Config) (*assessment.Client, error) {
		return assessment.NewClientWithRPC(cfg, fake)
	}

	t.Run("deployed_package_path", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{
			"audit",
			"--rpc", "https://rpc.example:443",
			"--network", "testnet",
			"--format", "json",
			pkgPath,
		}, &stdout, &stderr, factory, noEnv)

		if code != exitOK {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var rep report.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal json: %v", err)
		}
		if rep.Target.Origin != intake.OriginDeployed || rep.Target.Network != "testnet" || rep.Target.ChainID != "test4" || rep.Target.BlockHeight != 100 {
			t.Fatalf("unexpected deployed provenance: %+v", rep.Target)
		}
		if rep.PackageMeta == nil || rep.PackageMeta.Status != assessment.StatusLive || rep.PackageMeta.Path != pkgPath {
			t.Fatalf("unexpected package meta: %+v", rep.PackageMeta)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].Detector != analysis.DetectorUnsafeOriginSend {
			t.Fatalf("unexpected findings: %+v", rep.Findings)
		}
	})

	t.Run("deployed_address_and_env_rpc_fallback", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		getenv := func(k string) string {
			if k == "EDGECASE_RPC" {
				return "https://env-rpc.example:443"
			}
			return ""
		}
		code := run(context.Background(), []string{
			"audit",
			"--format", "json",
			pkgAddr,
		}, &stdout, &stderr, factory, getenv)

		if code != exitOK {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var rep report.Report
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("unmarshal json: %v", err)
		}
		if rep.Target.PackagePath != pkgPath || rep.Target.RPCEndpoint != "https://env-rpc.example:443" {
			t.Fatalf("unexpected resolved target: %+v", rep.Target)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].Detector != analysis.DetectorUnsafeOriginSend {
			t.Fatalf("unexpected findings: %+v", rep.Findings)
		}
	})
}

func TestRunIncompleteCoverageWithZeroFindingsWarns(t *testing.T) {
	dir := t.TempDir()
	src := `package clean
import "gno.land/p/nt/ufmt/v0"
func Greet() string {
	return ufmt.Sprintf("hi")
}
`
	if err := os.WriteFile(filepath.Join(dir, "clean.gno"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}

	var textOut, textErr bytes.Buffer
	code := run(context.Background(), []string{"audit", dir}, &textOut, &textErr, assessment.NewClient, noEnv)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, textErr.String())
	}
	if !strings.Contains(textOut.String(), "Coverage: Incomplete") || !strings.Contains(textOut.String(), "WARNING: Coverage is incomplete") {
		t.Fatalf("expected incomplete coverage warning in text output:\n%s", textOut.String())
	}
	if !strings.Contains(textOut.String(), "Findings: 0") {
		t.Fatalf("expected 0 findings in text output:\n%s", textOut.String())
	}

	var jsonOut, jsonErr bytes.Buffer
	code = run(context.Background(), []string{"audit", "--format", "json", dir}, &jsonOut, &jsonErr, assessment.NewClient, noEnv)
	if code != exitOK {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, jsonErr.String())
	}
	var rep report.Report
	if err := json.Unmarshal(jsonOut.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if rep.CoverageStatus != report.CoverageIncomplete || len(rep.Findings) != 0 || len(rep.CoverageGaps) != 1 {
		t.Fatalf("unexpected incomplete report: %+v", rep)
	}
}

func TestRunValidationAndErrorExitCodes(t *testing.T) {
	dir := writeLocalRealmFixture(t, false)

	cases := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		{
			name:     "missing_rpc_for_package_path",
			args:     []string{"audit", "gno.land/r/demo/vault"},
			wantCode: exitUsageErr,
			wantErr:  "--rpc or EDGECASE_RPC is required",
		},
		{
			name:     "missing_rpc_for_address",
			args:     []string{"audit", "g1jg8mtutu9khhfwc4nxmuhcpftf0pajdhfvsqf5"},
			wantCode: exitUsageErr,
			wantErr:  "--rpc or EDGECASE_RPC is required",
		},
		{
			name:     "reject_p_package_path",
			args:     []string{"audit", "--rpc", "https://rpc.example:443", "gno.land/p/nt/avl/v0"},
			wantCode: exitUsageErr,
			wantErr:  "/p/ package",
		},
		{
			name:     "invalid_target",
			args:     []string{"audit", "not-a-valid-target"},
			wantCode: exitUsageErr,
			wantErr:  "invalid target",
		},
		{
			name:     "nonexistent_filesystem_path_rejected_as_local",
			args:     []string{"audit", "./does-not-exist"},
			wantCode: exitUsageErr,
			wantErr:  "does not exist",
		},
		{
			name:     "invalid_format",
			args:     []string{"audit", "--format", "yaml", dir},
			wantCode: exitUsageErr,
			wantErr:  "invalid --format",
		},
		{
			name:     "partial_auth_flags",
			args:     []string{"audit", "--auth-func", "UpdateConfig", dir},
			wantCode: exitUsageErr,
			wantErr:  "must all be provided together",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tc.args, &stdout, &stderr, assessment.NewClient, noEnv)
			if code != tc.wantCode {
				t.Fatalf("got exit code %d, want %d (stderr=%s)", code, tc.wantCode, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.wantErr) {
				t.Fatalf("expected stderr to contain %q, got %q", tc.wantErr, stderr.String())
			}
		})
	}

	t.Run("deployed_rpc_failure_returns_exit_1", func(t *testing.T) {
		factory := func(cfg assessment.Config) (*assessment.Client, error) {
			return assessment.NewClientWithRPC(cfg, &fakeQueryRPC{err: errors.New("connection refused")})
		}
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"audit", "--rpc", "https://rpc.example:443", "gno.land/r/demo/vault"}, &stdout, &stderr, factory, noEnv)
		if code != exitFailure {
			t.Fatalf("expected exit 1, got %d", code)
		}
		if !strings.Contains(stderr.String(), "deployed assessment failed") {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
	})

	t.Run("analysis_parse_error_returns_exit_1", func(t *testing.T) {
		badDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(badDir, "bad.gno"), []byte("package bad\nfunc Broken(\n"), 0600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := run(context.Background(), []string{"audit", badDir}, &stdout, &stderr, assessment.NewClient, noEnv)
		if code != exitFailure {
			t.Fatalf("expected exit 1, got %d (stderr=%s)", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "static analysis failed") {
			t.Fatalf("unexpected stderr: %q", stderr.String())
		}
	})
}
