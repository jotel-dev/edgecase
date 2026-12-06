package assessment

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/gnolang/gno/gnovm/pkg/gnolang"
	abci "github.com/gnolang/gno/tm2/pkg/bft/abci/types"
	rpcclient "github.com/gnolang/gno/tm2/pkg/bft/rpc/client"
	ctypes "github.com/gnolang/gno/tm2/pkg/bft/rpc/core/types"
	"github.com/gnolang/gno/tm2/pkg/std"
)

type recordedQuery struct {
	path   string
	data   string
	height int64
}

type mockRPC struct {
	chainID     string
	height      int64
	statusErr   error
	queries     []recordedQuery
	abciHandler func(ctx context.Context, path string, data []byte, opts rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error)
}

func (m *mockRPC) Status(ctx context.Context, _ *int64) (*ctypes.ResultStatus, error) {
	if m.statusErr != nil {
		return nil, m.statusErr
	}
	res := &ctypes.ResultStatus{
		SyncInfo: ctypes.SyncInfo{LatestBlockHeight: m.height},
	}
	res.NodeInfo.Network = m.chainID
	return res, nil
}

func (m *mockRPC) ABCIQueryWithOptions(ctx context.Context, path string, data []byte, opts rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
	m.queries = append(m.queries, recordedQuery{
		path:   path,
		data:   string(data),
		height: opts.Height,
	})
	return m.abciHandler(ctx, path, data, opts)
}

func okABCI(data string) *ctypes.ResultABCIQuery {
	return &ctypes.ResultABCIQuery{
		Response: abci.ResponseQuery{
			ResponseBase: abci.ResponseBase{
				Data: []byte(data),
			},
		},
	}
}

func errABCI(errMsg string, log string) *ctypes.ResultABCIQuery {
	return &ctypes.ResultABCIQuery{
		Response: abci.ResponseQuery{
			ResponseBase: abci.ResponseBase{
				Error: abci.StringError(errMsg),
				Log:   log,
			},
		},
	}
}

func TestAssessPackagePathLiveAndPinnedHeight(t *testing.T) {
	const pkg = "gno.land/r/gnoland/wugnot"
	mock := &mockRPC{
		chainID: "onyx-1",
		height:  1665965,
		abciHandler: func(_ context.Context, path string, data []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
			switch path {
			case "vm/qpkgmeta_json":
				return okABCI(`{"path":"gno.land/r/gnoland/wugnot","status":"live","creator":"g1edq4dugw0sgat4zxcw9xardvuydqf6cgleuc8p"}`), nil
			case "vm/qfile":
				switch string(data) {
				case pkg:
					return okABCI("gnomod.toml\nwugnot.gno"), nil
				case pkg + "/gnomod.toml":
					return okABCI("module = \"gno.land/r/gnoland/wugnot\"\ngno = \"0.9\"\n"), nil
				case pkg + "/wugnot.gno":
					return okABCI("package wugnot\n\nfunc BalanceOf() int64 { return 0 }\n"), nil
				}
			}
			return nil, fmt.Errorf("unexpected query %s %q", path, string(data))
		},
	}

	c, err := NewClientWithRPC(Config{Network: "testnet", RPCEndpoint: "https://rpc.example:443"}, mock)
	if err != nil {
		t.Fatal(err)
	}

	res, err := c.AssessPackagePath(context.Background(), pkg)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.FullyRetrieved || res.Meta.Status != StatusLive {
		t.Fatalf("expected FullyRetrieved live result, got %+v", res)
	}
	if res.Snapshot.ChainID != "onyx-1" || res.Snapshot.BlockHeight != 1665965 || res.Snapshot.Digest == "" {
		t.Fatalf("unexpected snapshot metadata: %+v", res.Snapshot)
	}
	if len(res.Snapshot.Files) != 2 || res.Snapshot.Files[0].Name != "gnomod.toml" || res.Snapshot.Files[1].Name != "wugnot.gno" {
		t.Fatalf("unexpected files: %+v", res.Snapshot.Files)
	}
	if len(mock.queries) != 4 {
		t.Fatalf("expected 4 ABCI queries, got %d", len(mock.queries))
	}
	for i, q := range mock.queries {
		if q.height != 1665965 {
			t.Fatalf("query %d (%s %s) used height %d, want 1665965", i, q.path, q.data, q.height)
		}
	}
}

func TestAssessPackagePathStatusesAndFailures(t *testing.T) {
	const pkg = "gno.land/r/demo/testpkg"

	t.Run("absent_package", func(t *testing.T) {
		mock := &mockRPC{
			chainID: "onyx-1",
			height:  10,
			abciHandler: func(_ context.Context, path string, _ []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
				return okABCI(`{"path":"gno.land/r/demo/testpkg","status":"absent"}`), nil
			},
		}
		c, _ := NewClientWithRPC(Config{}, mock)
		res, err := c.AssessPackagePath(context.Background(), pkg)
		if !errors.Is(err, ErrPackageAbsent) || res.Meta.Status != StatusAbsent || res.FullyRetrieved {
			t.Fatalf("expected ErrPackageAbsent, got err=%v res=%+v", err, res)
		}
	})

	t.Run("inert_package", func(t *testing.T) {
		mock := &mockRPC{
			chainID: "onyx-1",
			height:  10,
			abciHandler: func(_ context.Context, path string, _ []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
				return okABCI(`{"path":"gno.land/r/demo/testpkg","status":"inert","pending":true,"reason":"awaiting approver"}`), nil
			},
		}
		c, _ := NewClientWithRPC(Config{}, mock)
		res, err := c.AssessPackagePath(context.Background(), pkg)
		if !errors.Is(err, ErrPackageInert) || res.Meta.Status != StatusInert || len(res.Snapshot.CoverageGaps) == 0 {
			t.Fatalf("expected ErrPackageInert with coverage gap, got err=%v res=%+v", err, res)
		}
	})

	t.Run("empty_file_list", func(t *testing.T) {
		mock := &mockRPC{
			chainID: "onyx-1",
			height:  10,
			abciHandler: func(_ context.Context, path string, _ []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
				if path == "vm/qpkgmeta_json" {
					return okABCI(`{"path":"gno.land/r/demo/testpkg","status":"live"}`), nil
				}
				return okABCI(""), nil
			},
		}
		c, _ := NewClientWithRPC(Config{}, mock)
		res, err := c.AssessPackagePath(context.Background(), pkg)
		if err == nil || res.FullyRetrieved || len(res.Snapshot.CoverageGaps) == 0 {
			t.Fatalf("expected error on empty file list, got err=%v res=%+v", err, res)
		}
	})

	t.Run("duplicate_filename", func(t *testing.T) {
		mock := &mockRPC{
			chainID: "onyx-1",
			height:  10,
			abciHandler: func(_ context.Context, path string, _ []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
				if path == "vm/qpkgmeta_json" {
					return okABCI(`{"path":"gno.land/r/demo/testpkg","status":"live"}`), nil
				}
				return okABCI("a.gno\na.gno"), nil
			},
		}
		c, _ := NewClientWithRPC(Config{}, mock)
		res, err := c.AssessPackagePath(context.Background(), pkg)
		if err == nil || !strings.Contains(err.Error(), "duplicate filename") || len(res.Snapshot.CoverageGaps) == 0 {
			t.Fatalf("expected duplicate filename error, got err=%v res=%+v", err, res)
		}
	})

	t.Run("unsafe_filename", func(t *testing.T) {
		mock := &mockRPC{
			chainID: "onyx-1",
			height:  10,
			abciHandler: func(_ context.Context, path string, _ []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
				if path == "vm/qpkgmeta_json" {
					return okABCI(`{"path":"gno.land/r/demo/testpkg","status":"live"}`), nil
				}
				return okABCI("../escape.gno"), nil
			},
		}
		c, _ := NewClientWithRPC(Config{}, mock)
		res, err := c.AssessPackagePath(context.Background(), pkg)
		if err == nil || !strings.Contains(err.Error(), "unsafe filename") || len(res.Snapshot.CoverageGaps) == 0 {
			t.Fatalf("expected unsafe filename error, got err=%v res=%+v", err, res)
		}
	})

	t.Run("individual_file_retrieval_failure", func(t *testing.T) {
		mock := &mockRPC{
			chainID: "onyx-1",
			height:  10,
			abciHandler: func(_ context.Context, path string, data []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
				if path == "vm/qpkgmeta_json" {
					return okABCI(`{"path":"gno.land/r/demo/testpkg","status":"live"}`), nil
				}
				if string(data) == pkg {
					return okABCI("gnomod.toml\na.gno"), nil
				}
				if string(data) == pkg+"/gnomod.toml" {
					return okABCI("module = \"gno.land/r/demo/testpkg\"\ngno = \"0.9\"\n"), nil
				}
				return errABCI("file unavailable", "not found"), nil
			},
		}
		c, _ := NewClientWithRPC(Config{}, mock)
		res, err := c.AssessPackagePath(context.Background(), pkg)
		if err == nil || res.FullyRetrieved || len(res.Snapshot.CoverageGaps) == 0 {
			t.Fatalf("expected file retrieval failure with coverage gap, got err=%v res=%+v", err, res)
		}
	})

	t.Run("oversized_file_query_error", func(t *testing.T) {
		mock := &mockRPC{
			chainID: "onyx-1",
			height:  10,
			abciHandler: func(_ context.Context, path string, data []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
				if path == "vm/qpkgmeta_json" {
					return okABCI(`{"path":"gno.land/r/demo/testpkg","status":"live"}`), nil
				}
				if string(data) == pkg {
					return okABCI("big.gno"), nil
				}
				return errABCI("response size 2097153 exceeds 2097152 bytes", "export size exceeded"), nil
			},
		}
		c, _ := NewClientWithRPC(Config{}, mock)
		res, err := c.AssessPackagePath(context.Background(), pkg)
		if err == nil || !strings.Contains(err.Error(), "exceeds") || len(res.Snapshot.CoverageGaps) == 0 {
			t.Fatalf("expected oversized query error with coverage gap, got err=%v res=%+v", err, res)
		}
	})

	t.Run("rpc_timeout", func(t *testing.T) {
		mock := &mockRPC{
			chainID: "onyx-1",
			height:  10,
			abciHandler: func(ctx context.Context, _ string, _ []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
				<-ctx.Done()
				return nil, ctx.Err()
			},
		}
		c, _ := NewClientWithRPC(Config{Timeout: 50 * time.Millisecond}, mock)
		_, err := c.AssessPackagePath(context.Background(), pkg)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("expected context.DeadlineExceeded, got %v", err)
		}
	})

	t.Run("unresolved_external_imports_recorded_as_gap", func(t *testing.T) {
		mock := &mockRPC{
			chainID: "onyx-1",
			height:  10,
			abciHandler: func(_ context.Context, path string, data []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
				if path == "vm/qpkgmeta_json" {
					return okABCI(`{"path":"gno.land/r/demo/testpkg","status":"live"}`), nil
				}
				if string(data) == pkg {
					return okABCI("a.gno"), nil
				}
				return okABCI("package testpkg\nimport \"gno.land/p/nt/ufmt/v0\"\n"), nil
			},
		}
		c, _ := NewClientWithRPC(Config{}, mock)
		res, err := c.AssessPackagePath(context.Background(), pkg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.FullyRetrieved || len(res.Snapshot.CoverageGaps) != 1 || !strings.Contains(res.Snapshot.CoverageGaps[0], "gno.land/p/nt/ufmt/v0") {
			t.Fatalf("expected unresolved external import gap, got %+v", res)
		}
	})

	t.Run("invalid_realm_address", func(t *testing.T) {
		mock := &mockRPC{chainID: "onyx-1", height: 10}
		c, _ := NewClientWithRPC(Config{}, mock)
		validLower := "g1wymu47drhr0kuq2098m792lytgtj2nyx77yrsm"
		upper := strings.ToUpper(validLower)
		mixed := "g1W" + validLower[3:]
		for _, bad := range []string{
			"",
			"   ",
			" " + validLower,
			validLower + " ",
			upper,
			mixed,
			"gno.land/r/demo/testpkg",
			"g1notavalidbech32address",
			"g1wymu47drhr0kuq2098m792lytgtj2nyx77yrxx", // bad checksum
			"cosmos1wymu47drhr0kuq2098m792lytgtj2nyx77yrsm",
			"g2wymu47drhr0kuq2098m792lytgtj2nyx77yrsm",
		} {
			_, err := c.AssessAddress(context.Background(), bad)
			if !errors.Is(err, ErrInvalidAddress) {
				t.Fatalf("expected ErrInvalidAddress for %q, got %v", bad, err)
			}
		}
		if len(mock.queries) != 0 {
			t.Fatalf("expected 0 RPC queries for invalid addresses, got %d", len(mock.queries))
		}
	})

	t.Run("qfile_leading_trailing_whitespace_and_crlf_rejected", func(t *testing.T) {
		for _, badList := range []string{" a.gno\n", "a.gno \n", "a.gno\r\nb.gno"} {
			mock := &mockRPC{
				chainID: "onyx-1",
				height:  10,
				abciHandler: func(_ context.Context, path string, _ []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
					if path == "vm/qpkgmeta_json" {
						return okABCI(`{"path":"gno.land/r/demo/testpkg","status":"live"}`), nil
					}
					return okABCI(badList), nil
				},
			}
			c, _ := NewClientWithRPC(Config{}, mock)
			res, err := c.AssessPackagePath(context.Background(), pkg)
			if err == nil || res.FullyRetrieved || len(res.Snapshot.CoverageGaps) == 0 {
				t.Fatalf("expected unsafe filename error for %q, got err=%v res=%+v", badList, err, res)
			}
		}
	})

	t.Run("metadata_path_empty_or_mismatched", func(t *testing.T) {
		for _, metaJSON := range []string{
			`{"status":"live"}`,
			`{"path":"gno.land/r/demo/other","status":"live"}`,
		} {
			mock := &mockRPC{
				chainID: "onyx-1",
				height:  10,
				abciHandler: func(_ context.Context, _ string, _ []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
					return okABCI(metaJSON), nil
				},
			}
			c, _ := NewClientWithRPC(Config{}, mock)
			_, err := c.AssessPackagePath(context.Background(), pkg)
			if err == nil || !strings.Contains(err.Error(), "metadata path mismatch") {
				t.Fatalf("expected metadata path mismatch for %s, got %v", metaJSON, err)
			}
		}
	})

	t.Run("live_pending_redeploy_not_fully_retrieved", func(t *testing.T) {
		mock := &mockRPC{
			chainID: "onyx-1",
			height:  10,
			abciHandler: func(_ context.Context, path string, data []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
				if path == "vm/qpkgmeta_json" {
					return okABCI(`{"path":"gno.land/r/demo/testpkg","status":"live","pending":true,"reason":"awaiting approver"}`), nil
				}
				if string(data) == pkg {
					return okABCI("a.gno\n"), nil
				}
				return okABCI("package testpkg\n"), nil
			},
		}
		c, _ := NewClientWithRPC(Config{}, mock)
		res, err := c.AssessPackagePath(context.Background(), pkg)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.FullyRetrieved || !res.Meta.Pending || res.Meta.Reason != "awaiting approver" || len(res.Snapshot.CoverageGaps) == 0 {
			t.Fatalf("expected pending metadata preserved and FullyRetrieved=false, got %+v", res)
		}
	})

	t.Run("unknown_status_and_malformed_metadata_json", func(t *testing.T) {
		for _, metaJSON := range []string{
			`{"path":"gno.land/r/demo/testpkg","status":"mystery"}`,
			`{not valid json`,
		} {
			mock := &mockRPC{
				chainID: "onyx-1",
				height:  10,
				abciHandler: func(_ context.Context, _ string, _ []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
					return okABCI(metaJSON), nil
				},
			}
			c, _ := NewClientWithRPC(Config{}, mock)
			if _, err := c.AssessPackagePath(context.Background(), pkg); err == nil {
				t.Fatalf("expected error for %s", metaJSON)
			}
		}
	})

	t.Run("invalid_node_status", func(t *testing.T) {
		for _, tc := range []struct {
			chainID string
			height  int64
		}{
			{"", 10},
			{"onyx-1", 0},
			{"onyx-1", -1},
		} {
			mock := &mockRPC{chainID: tc.chainID, height: tc.height}
			c, _ := NewClientWithRPC(Config{}, mock)
			if _, err := c.AssessPackagePath(context.Background(), pkg); err == nil {
				t.Fatalf("expected invalid node status error for %+v", tc)
			}
		}
	})
}

func makeFakePathsHandler(livePaths, inertPaths []string, fileHandler func(path string, data []byte) (*ctypes.ResultABCIQuery, error)) func(context.Context, string, []byte, rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
	sortedLive := append([]string(nil), livePaths...)
	sort.Strings(sortedLive)
	sortedInert := append([]string(nil), inertPaths...)
	sort.Strings(sortedInert)

	filterAndJoin := func(all []string, prefix string) string {
		var matched []string
		size := -1
		for _, p := range all {
			if !strings.HasPrefix(p, prefix) {
				continue
			}
			if len(matched) >= qpathsMaxLimit {
				break
			}
			if size+len(p)+1 > qpathsMaxOutputBytes {
				break
			}
			size += len(p) + 1
			matched = append(matched, p)
		}
		return strings.Join(matched, "\n")
	}

	return func(ctx context.Context, path string, data []byte, opts rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		switch path {
		case qpathsEndpoint:
			return okABCI(filterAndJoin(sortedLive, string(data))), nil
		case qinertpathsEndpoint:
			return okABCI(filterAndJoin(sortedInert, string(data))), nil
		default:
			if fileHandler != nil {
				return fileHandler(path, data)
			}
			return nil, fmt.Errorf("unexpected query %s %q", path, string(data))
		}
	}
}

func TestAssessAddressSuccessAndPinnedHeight(t *testing.T) {
	const pkg = "gno.land/r/demo/hello-world_1"
	targetAddr := string(gnolang.DerivePkgBech32Addr(pkg))

	mock := &mockRPC{
		chainID: "onyx-1",
		height:  424242,
		abciHandler: makeFakePathsHandler(
			[]string{"gno.land/r/alpha/one", pkg, "gno.land/r/zeta/two"},
			nil,
			func(path string, data []byte) (*ctypes.ResultABCIQuery, error) {
				switch path {
				case "vm/qpkgmeta_json":
					return okABCI(`{"path":"` + pkg + `","status":"live","creator":"g1edq4dugw0sgat4zxcw9xardvuydqf6cgleuc8p"}`), nil
				case "vm/qfile":
					switch string(data) {
					case pkg:
						return okABCI("gnomod.toml\nhello.gno"), nil
					case pkg + "/gnomod.toml":
						return okABCI("module = \"" + pkg + "\"\ngno = \"0.9\"\n"), nil
					case pkg + "/hello.gno":
						return okABCI("package hello_world_1\n\nfunc Render(_ string) string { return \"hi\" }\n"), nil
					}
				}
				return nil, fmt.Errorf("unexpected query %s %q", path, string(data))
			},
		),
	}

	c, err := NewClientWithRPC(Config{Network: "testnet", RPCEndpoint: "https://rpc.example:443"}, mock)
	if err != nil {
		t.Fatal(err)
	}

	res, err := c.AssessAddress(context.Background(), targetAddr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.FullyRetrieved || res.Meta.Status != StatusLive {
		t.Fatalf("expected FullyRetrieved live result, got %+v", res)
	}
	if res.Snapshot.PackagePath != pkg || res.Snapshot.PackageAddress != targetAddr {
		t.Fatalf("unexpected package identity: %+v", res.Snapshot)
	}
	if res.Snapshot.BlockHeight != 424242 || res.Snapshot.ChainID != "onyx-1" {
		t.Fatalf("unexpected provenance: %+v", res.Snapshot)
	}
	if len(res.Snapshot.Files) != 2 {
		t.Fatalf("expected 2 files, got %d", len(res.Snapshot.Files))
	}
	if len(mock.queries) != 5 {
		t.Fatalf("expected 5 ABCI queries (1 qpaths + 1 qpkgmeta + 3 qfile), got %d", len(mock.queries))
	}
	for i, q := range mock.queries {
		if q.height != 424242 {
			t.Fatalf("query %d (%s %s) used height %d, want 424242", i, q.path, q.data, q.height)
		}
	}
}

func TestAssessAddressNotFoundAfterExhaustiveEnumeration(t *testing.T) {
	missingAddr := string(gnolang.DerivePkgBech32Addr("gno.land/r/demo/does_not_exist"))
	mock := &mockRPC{
		chainID:     "onyx-1",
		height:      100,
		abciHandler: makeFakePathsHandler([]string{"gno.land/r/demo/a", "gno.land/r/demo/b"}, []string{"gno.land/r/demo/inert_a"}, nil),
	}
	c, _ := NewClientWithRPC(Config{}, mock)
	_, err := c.AssessAddress(context.Background(), missingAddr)
	if !errors.Is(err, ErrAddressNotFound) {
		t.Fatalf("expected ErrAddressNotFound, got %v", err)
	}
	if len(mock.queries) != 2 || mock.queries[0].path != qpathsEndpoint || mock.queries[1].path != qinertpathsEndpoint {
		t.Fatalf("expected 1 qpaths + 1 qinertpaths query, got %+v", mock.queries)
	}
}

func TestAssessAddressOver10000PathsAndLexicographicalPruning(t *testing.T) {
	// Generate 10,005 paths under gno.land/r/m... and gno.land/r/z...
	// None start with '-', '/', '0'-'9', '_', or 'a'-'l', so after the root query
	// returns last = gno.land/r/m..., lexicographical pruning must skip all chars < 'm'.
	paths := make([]string, 0, 10005)
	for i := range 10002 {
		paths = append(paths, fmt.Sprintf("gno.land/r/m%05d/pkg", i))
	}
	targetPkg := "gno.land/r/ztarget/realm"
	paths = append(paths, targetPkg)
	targetAddr := string(gnolang.DerivePkgBech32Addr(targetPkg))

	mock := &mockRPC{
		chainID: "onyx-1",
		height:  555,
		abciHandler: makeFakePathsHandler(paths, nil, func(path string, data []byte) (*ctypes.ResultABCIQuery, error) {
			if path == "vm/qpkgmeta_json" {
				return okABCI(`{"path":"` + targetPkg + `","status":"live"}`), nil
			}
			if string(data) == targetPkg {
				return okABCI("realm.gno"), nil
			}
			return okABCI("package realm\n"), nil
		}),
	}

	c, _ := NewClientWithRPC(Config{}, mock)
	res, err := c.AssessAddress(context.Background(), targetAddr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Snapshot.PackagePath != targetPkg || !res.FullyRetrieved {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Verify pruning: no query should have prefix gno.land/r/a through gno.land/r/l or digits.
	for _, q := range mock.queries {
		if q.path == qpathsEndpoint && len(q.data) == len("gno.land/r/x") {
			ch := q.data[len(q.data)-1]
			if ch < 'm' {
				t.Fatalf("expected lexicographical pruning to skip prefix %q", q.data)
			}
		}
		if q.height != 555 {
			t.Fatalf("expected pinned height 555, got %d", q.height)
		}
	}
}

func TestAssessAddressByteCapTruncationBefore10000Paths(t *testing.T) {
	// Each path is ~250 bytes, so ~4,190 paths fit in 1 MiB (< 10,000 paths).
	// Put 4,300 paths under gno.land/r/p..., with the target at the tail (gno.land/r/q...).
	pad := strings.Repeat("x", 225)
	paths := make([]string, 0, 4301)
	for i := range 4300 {
		paths = append(paths, fmt.Sprintf("gno.land/r/p%05d/%s", i, pad))
	}
	targetPkg := "gno.land/r/qtail/app"
	paths = append(paths, targetPkg)
	targetAddr := string(gnolang.DerivePkgBech32Addr(targetPkg))

	mock := &mockRPC{
		chainID: "onyx-1",
		height:  777,
		abciHandler: makeFakePathsHandler(paths, nil, func(path string, data []byte) (*ctypes.ResultABCIQuery, error) {
			if path == "vm/qpkgmeta_json" {
				return okABCI(`{"path":"` + targetPkg + `","status":"live"}`), nil
			}
			if string(data) == targetPkg {
				return okABCI("app.gno"), nil
			}
			return okABCI("package app\n"), nil
		}),
	}

	c, _ := NewClientWithRPC(Config{}, mock)
	res, err := c.AssessAddress(context.Background(), targetAddr)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.Snapshot.PackagePath != targetPkg {
		t.Fatalf("expected %s, got %s", targetPkg, res.Snapshot.PackagePath)
	}
	// Root query should have returned < 10,000 paths yet still triggered subdivision.
	if len(mock.queries) < 5 {
		t.Fatalf("expected prefix subdivision after byte-cap truncation, got %d queries", len(mock.queries))
	}
}

func TestValidNextPkgPathBytes(t *testing.T) {
	if got := string(validNextPkgPathBytes('/')); got != "abcdefghijklmnopqrstuvwxyz" {
		t.Fatalf("unexpected bytes after '/': %q", got)
	}
	for _, sep := range []byte{'-', '_'} {
		if got := string(validNextPkgPathBytes(sep)); got != "0123456789abcdefghijklmnopqrstuvwxyz" {
			t.Fatalf("unexpected bytes after %q: %q", sep, got)
		}
	}
	for _, alnum := range []byte{'a', 'z', '0', '9'} {
		if got := string(validNextPkgPathBytes(alnum)); got != "-/0123456789_abcdefghijklmnopqrstuvwxyz" {
			t.Fatalf("unexpected bytes after %q: %q", alnum, got)
		}
	}
}

func TestAssessAddressMaxPathLength(t *testing.T) {
	t.Run("exact_256_byte_path_resolves", func(t *testing.T) {
		prefix := "gno.land/r/demo/"
		pkg := prefix + strings.Repeat("a", std.PkgPathLimit-len(prefix))
		if len(pkg) != std.PkgPathLimit {
			t.Fatalf("expected len %d, got %d", std.PkgPathLimit, len(pkg))
		}
		targetAddr := string(gnolang.DerivePkgBech32Addr(pkg))
		mock := &mockRPC{
			chainID: "onyx-1",
			height:  88,
			abciHandler: makeFakePathsHandler([]string{pkg}, nil, func(path string, data []byte) (*ctypes.ResultABCIQuery, error) {
				if path == "vm/qpkgmeta_json" {
					return okABCI(`{"path":"` + pkg + `","status":"live"}`), nil
				}
				if string(data) == pkg {
					return okABCI("a.gno"), nil
				}
				return okABCI("package a\n"), nil
			}),
		}
		c, _ := NewClientWithRPC(Config{}, mock)
		res, err := c.AssessAddress(context.Background(), targetAddr)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if res.Snapshot.PackagePath != pkg {
			t.Fatalf("got %q, want %q", res.Snapshot.PackagePath, pkg)
		}
	})

	t.Run("truncated_at_256_byte_prefix_is_inconclusive", func(t *testing.T) {
		// Use a 253-byte ChainDomain so basePrefix (domain + "/r/") is 256 bytes (std.PkgPathLimit).
		// Returning 4,096 sorted 261-byte paths triggers byte-cap truncation on the very first query
		// and hits len(prefix) >= std.PkgPathLimit in milliseconds.
		longDomain := strings.Repeat("a", 249) + ".gno"
		basePrefix := longDomain + "/r/"
		if len(basePrefix) != std.PkgPathLimit {
			t.Fatalf("expected basePrefix len %d, got %d", std.PkgPathLimit, len(basePrefix))
		}
		missingAddr := string(gnolang.DerivePkgBech32Addr("gno.land/r/other/pkg"))

		var b strings.Builder
		for i := range 4096 {
			fmt.Fprintf(&b, "%sa%04d\n", basePrefix, i)
		}
		payload := b.String()

		mock := &mockRPC{
			chainID: "onyx-1",
			height:  88,
			abciHandler: func(_ context.Context, _ string, _ []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
				return okABCI(payload), nil
			},
		}
		c, err := NewClientWithRPC(Config{ChainDomain: longDomain, MaxAddressResolutionQueries: 10}, mock)
		if err != nil {
			t.Fatal(err)
		}
		_, err = c.AssessAddress(context.Background(), missingAddr)
		if !errors.Is(err, ErrAddressResolutionInconclusive) || !strings.Contains(err.Error(), "max package path length") {
			t.Fatalf("expected ErrAddressResolutionInconclusive with max package path length, got %v", err)
		}
		if len(mock.queries) != 1 {
			t.Fatalf("expected 1 RPC query, got %d", len(mock.queries))
		}
	})
}

func TestConfigMaxAddressResolutionQueries(t *testing.T) {
	mock := &mockRPC{chainID: "onyx-1", height: 10}

	c, err := NewClientWithRPC(Config{}, mock)
	if err != nil || c.cfg.MaxAddressResolutionQueries != defaultMaxAddressResolutionQueries {
		t.Fatalf("expected default %d, got %d (err=%v)", defaultMaxAddressResolutionQueries, c.cfg.MaxAddressResolutionQueries, err)
	}

	c, err = NewClientWithRPC(Config{MaxAddressResolutionQueries: 42}, mock)
	if err != nil || c.cfg.MaxAddressResolutionQueries != 42 {
		t.Fatalf("expected custom 42, got %d (err=%v)", c.cfg.MaxAddressResolutionQueries, err)
	}

	c, err = NewClientWithRPC(Config{MaxAddressResolutionQueries: maxAddressResolutionQueriesLimit}, mock)
	if err != nil || c.cfg.MaxAddressResolutionQueries != maxAddressResolutionQueriesLimit {
		t.Fatalf("expected max %d, got %d (err=%v)", maxAddressResolutionQueriesLimit, c.cfg.MaxAddressResolutionQueries, err)
	}

	for _, invalid := range []int{-1, maxAddressResolutionQueriesLimit + 1} {
		if _, err := NewClientWithRPC(Config{MaxAddressResolutionQueries: invalid}, mock); err == nil {
			t.Fatalf("expected error for MaxAddressResolutionQueries=%d", invalid)
		}
	}
}

func TestAssessAddressInconclusiveConditions(t *testing.T) {
	missingAddr := string(gnolang.DerivePkgBech32Addr("gno.land/r/demo/missing"))

	t.Run("status_rpc_failure", func(t *testing.T) {
		mock := &mockRPC{statusErr: errors.New("connection refused")}
		c, _ := NewClientWithRPC(Config{}, mock)
		_, err := c.AssessAddress(context.Background(), missingAddr)
		if !errors.Is(err, ErrAddressResolutionInconclusive) || !strings.Contains(err.Error(), "query node status") {
			t.Fatalf("expected ErrAddressResolutionInconclusive wrapping status error, got %v", err)
		}
	})

	t.Run("query_budget_exhausted", func(t *testing.T) {
		paths := make([]string, 0, 10001)
		for i := range 10001 {
			paths = append(paths, fmt.Sprintf("gno.land/r/a%05d", i))
		}
		mock := &mockRPC{
			chainID:     "onyx-1",
			height:      10,
			abciHandler: makeFakePathsHandler(paths, nil, nil),
		}
		c, _ := NewClientWithRPC(Config{MaxAddressResolutionQueries: 2}, mock)
		_, err := c.AssessAddress(context.Background(), missingAddr)
		if !errors.Is(err, ErrAddressResolutionInconclusive) || !strings.Contains(err.Error(), "query budget exhausted") {
			t.Fatalf("expected ErrAddressResolutionInconclusive (query budget exhausted), got %v", err)
		}
		if len(mock.queries) != 2 {
			t.Fatalf("expected exactly 2 queries before budget exhaustion, got %d", len(mock.queries))
		}
	})

	t.Run("inert_enumeration_budget_exhausted", func(t *testing.T) {
		inertPaths := make([]string, 0, 10001)
		for i := range 10001 {
			inertPaths = append(inertPaths, fmt.Sprintf("gno.land/r/a%05d", i))
		}
		mock := &mockRPC{
			chainID:     "onyx-1",
			height:      10,
			abciHandler: makeFakePathsHandler([]string{"gno.land/r/demo/live"}, inertPaths, nil),
		}
		// 1 query for vm/qpaths (completes), 1 query for vm/qinertpaths (truncated, then budget exhausted).
		c, _ := NewClientWithRPC(Config{MaxAddressResolutionQueries: 2}, mock)
		_, err := c.AssessAddress(context.Background(), missingAddr)
		if !errors.Is(err, ErrAddressResolutionInconclusive) || !strings.Contains(err.Error(), "query budget exhausted") {
			t.Fatalf("expected ErrAddressResolutionInconclusive on inert budget exhaustion, got %v", err)
		}
		if errors.Is(err, ErrAddressNotFound) {
			t.Fatalf("must not return ErrAddressNotFound on incomplete inert scan")
		}
	})

	t.Run("inert_rpc_failure", func(t *testing.T) {
		mock := &mockRPC{
			chainID: "onyx-1",
			height:  10,
			abciHandler: func(_ context.Context, path string, _ []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
				if path == qpathsEndpoint {
					return okABCI("gno.land/r/demo/live"), nil
				}
				return errABCI("inert query failed", "internal error"), nil
			},
		}
		c, _ := NewClientWithRPC(Config{}, mock)
		_, err := c.AssessAddress(context.Background(), missingAddr)
		if !errors.Is(err, ErrAddressResolutionInconclusive) || !strings.Contains(err.Error(), qinertpathsEndpoint) {
			t.Fatalf("expected ErrAddressResolutionInconclusive for qinertpaths failure, got %v", err)
		}
	})

	t.Run("context_cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		mock := &mockRPC{chainID: "onyx-1", height: 10}
		c, _ := NewClientWithRPC(Config{}, mock)
		_, err := c.AssessAddress(ctx, missingAddr)
		if !errors.Is(err, ErrAddressResolutionInconclusive) || !errors.Is(err, context.Canceled) {
			t.Fatalf("expected ErrAddressResolutionInconclusive wrapping context.Canceled, got %v", err)
		}
	})

	t.Run("rpc_failure_during_enumeration", func(t *testing.T) {
		mock := &mockRPC{
			chainID: "onyx-1",
			height:  10,
			abciHandler: func(_ context.Context, _ string, _ []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
				return errABCI("query timeout", "deadline exceeded"), nil
			},
		}
		c, _ := NewClientWithRPC(Config{}, mock)
		_, err := c.AssessAddress(context.Background(), missingAddr)
		if !errors.Is(err, ErrAddressResolutionInconclusive) || !strings.Contains(err.Error(), qpathsEndpoint) {
			t.Fatalf("expected ErrAddressResolutionInconclusive for qpaths failure, got %v", err)
		}
	})

	t.Run("malformed_rpc_path_responses_are_inconclusive", func(t *testing.T) {
		cases := []struct {
			name    string
			payload string
			wantSub string
		}{
			{"unsorted_paths", "gno.land/r/demo/b\ngno.land/r/demo/a", "unsorted or duplicate"},
			{"duplicate_paths", "gno.land/r/demo/a\ngno.land/r/demo/a", "unsorted or duplicate"},
			{"empty_middle_line", "gno.land/r/demo/a\n\ngno.land/r/demo/b", "empty path"},
			{"single_newline_empty_path", "\n", "empty path"},
			{"p_package_path", "gno.land/p/demo/lib", "non-realm path"},
			{"foreign_domain_path", "evil.land/r/demo/app", "invalid package path"},
			{"out_of_prefix_path", "gno.land/r/other/app", "out-of-prefix"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				// Even if the target address matches the malicious path, it must be rejected.
				firstLine := strings.Split(strings.TrimSuffix(tc.payload, "\n"), "\n")[0]
				target := missingAddr
				if firstLine != "" && tc.name != "unsorted_paths" && tc.name != "duplicate_paths" {
					target = string(gnolang.DerivePkgBech32Addr(firstLine))
				}
				mock := &mockRPC{
					chainID: "onyx-1",
					height:  10,
					abciHandler: func(_ context.Context, _ string, data []byte, _ rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error) {
						if tc.name == "out_of_prefix_path" && string(data) == "gno.land/r/" {
							// Trigger subdivision to gno.land/r/a... then return out-of-prefix.
							var b strings.Builder
							for i := range qpathsMaxLimit {
								fmt.Fprintf(&b, "gno.land/r/a%05d\n", i)
							}
							return okABCI(b.String()), nil
						}
						return okABCI(tc.payload), nil
					},
				}
				c, _ := NewClientWithRPC(Config{}, mock)
				_, err := c.AssessAddress(context.Background(), target)
				if !errors.Is(err, ErrAddressResolutionInconclusive) || !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("expected ErrAddressResolutionInconclusive (%q), got %v", tc.wantSub, err)
				}
				if errors.Is(err, ErrAddressNotFound) {
					t.Fatalf("must not return ErrAddressNotFound for %s", tc.name)
				}
			})
		}
	})
}

func TestAssessAddressInertPackage(t *testing.T) {
	const inertPkg = "gno.land/r/demo/pending_realm"
	targetAddr := string(gnolang.DerivePkgBech32Addr(inertPkg))

	mock := &mockRPC{
		chainID: "onyx-1",
		height:  321,
		abciHandler: makeFakePathsHandler(
			[]string{"gno.land/r/demo/live_realm"},
			[]string{inertPkg},
			func(path string, _ []byte) (*ctypes.ResultABCIQuery, error) {
				if path == "vm/qpkgmeta_json" {
					return okABCI(`{"path":"` + inertPkg + `","status":"inert","pending":true,"reason":"awaiting approver"}`), nil
				}
				return nil, fmt.Errorf("unexpected query %s", path)
			},
		),
	}

	c, _ := NewClientWithRPC(Config{}, mock)
	res, err := c.AssessAddress(context.Background(), targetAddr)
	if !errors.Is(err, ErrPackageInert) {
		t.Fatalf("expected ErrPackageInert, got err=%v", err)
	}
	if res.Meta.Status != StatusInert || res.Snapshot.PackagePath != inertPkg || res.Snapshot.BlockHeight != 321 {
		t.Fatalf("unexpected inert result: %+v", res)
	}
	for _, q := range mock.queries {
		if q.height != 321 {
			t.Fatalf("expected pinned height 321, got %d", q.height)
		}
	}
}
