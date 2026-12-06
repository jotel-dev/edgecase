package assessment

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	abci "github.com/gnolang/gno/tm2/pkg/bft/abci/types"
	rpcclient "github.com/gnolang/gno/tm2/pkg/bft/rpc/client"
	ctypes "github.com/gnolang/gno/tm2/pkg/bft/rpc/core/types"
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

	t.Run("address_resolution_explicitly_unsupported", func(t *testing.T) {
		mock := &mockRPC{chainID: "onyx-1", height: 10}
		c, _ := NewClientWithRPC(Config{}, mock)
		_, err := c.AssessAddress(context.Background(), "g1wymu47drhr0kuq2098m792lytgtj2nyx77yrsm")
		if !errors.Is(err, ErrAddressResolutionUnsupported) {
			t.Fatalf("expected ErrAddressResolutionUnsupported, got %v", err)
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
