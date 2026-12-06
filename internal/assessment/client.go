// Package assessment provides read-only retrieval of deployed Gno packages over RPC.
package assessment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	rpcclient "github.com/gnolang/gno/tm2/pkg/bft/rpc/client"
	ctypes "github.com/gnolang/gno/tm2/pkg/bft/rpc/core/types"
	"github.com/jotel-dev/edgecase/internal/intake"
)

const defaultRPCTimeout = 15 * time.Second

var (
	// ErrAddressResolutionUnsupported is returned when an arbitrary g1... address
	// is supplied; vm/qpaths is capped at 10,000 paths without pagination in v1.8.1.
	ErrAddressResolutionUnsupported = errors.New("address-to-path resolution is unsupported in this milestone: vm/qpaths is capped at 10,000 paths without pagination")
	ErrPackageAbsent                = errors.New("deployed package is absent")
	ErrPackageInert                 = errors.New("deployed package is inert and unreadable via vm/qfile")
)

// PackageStatus mirrors the status field returned by vm/qpkgmeta_json.
type PackageStatus string

const (
	StatusLive   PackageStatus = "live"
	StatusInert  PackageStatus = "inert"
	StatusAbsent PackageStatus = "absent"
)

// PackageMeta is the JSON payload returned by vm/qpkgmeta_json.
type PackageMeta struct {
	Path       string        `json:"path"`
	Status     PackageStatus `json:"status"`
	Creator    string        `json:"creator,omitempty"`
	Height     int           `json:"height,omitempty"`
	MaxDeposit string        `json:"max_deposit,omitempty"`
	Reason     string        `json:"reason,omitempty"`
	Pending    bool          `json:"pending,omitempty"`
}

// QueryClient is the minimal read-only subset of tm2/pkg/bft/rpc/client.Client.
type QueryClient interface {
	Status(ctx context.Context, heightGte *int64) (*ctypes.ResultStatus, error)
	ABCIQueryWithOptions(ctx context.Context, path string, data []byte, opts rpcclient.ABCIQueryOptions) (*ctypes.ResultABCIQuery, error)
}

// Config configures the read-only deployed Realm assessment client.
type Config struct {
	Network     string
	RPCEndpoint string
	ChainDomain string
	Timeout     time.Duration
}

// Client performs read-only deployed package assessments over Gno RPC.
type Client struct {
	cfg Config
	rpc QueryClient
}

// Result contains the retrieved snapshot, lifecycle metadata, and completeness flag.
type Result struct {
	Snapshot       intake.Snapshot
	Meta           PackageMeta
	FullyRetrieved bool
}

// NewClient creates a read-only assessment client connected to cfg.RPCEndpoint.
func NewClient(cfg Config) (*Client, error) {
	if cfg.RPCEndpoint == "" {
		return nil, fmt.Errorf("RPC endpoint is required")
	}
	rpc, err := rpcclient.NewHTTPClient(cfg.RPCEndpoint)
	if err != nil {
		return nil, fmt.Errorf("connect RPC %q: %w", cfg.RPCEndpoint, err)
	}
	return NewClientWithRPC(cfg, rpc)
}

// NewClientWithRPC creates an assessment client using an existing QueryClient (useful for tests).
func NewClientWithRPC(cfg Config, rpc QueryClient) (*Client, error) {
	if rpc == nil {
		return nil, fmt.Errorf("RPC query client is required")
	}
	if cfg.ChainDomain == "" {
		cfg.ChainDomain = intake.DefaultChainDomain
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = defaultRPCTimeout
	}
	return &Client{cfg: cfg, rpc: rpc}, nil
}

// AssessAddress explicitly rejects arbitrary g1... address resolution in this milestone.
func (c *Client) AssessAddress(_ context.Context, addr string) (Result, error) {
	return Result{}, fmt.Errorf("%w (address=%q)", ErrAddressResolutionUnsupported, addr)
}

// AssessPackagePath validates pkgPath, pins a single block height from node Status,
// checks vm/qpkgmeta_json, retrieves all listed files via vm/qfile at that height,
// and computes deterministic snapshot provenance.
func (c *Client) AssessPackagePath(ctx context.Context, pkgPath string) (Result, error) {
	if err := intake.ValidatePackagePath(pkgPath, c.cfg.ChainDomain); err != nil {
		return Result{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()

	status, err := c.rpc.Status(ctx, nil)
	if err != nil {
		return Result{}, fmt.Errorf("query node status: %w", err)
	}
	if status == nil {
		return Result{}, fmt.Errorf("node status returned nil")
	}
	chainID := status.NodeInfo.Network
	height := status.SyncInfo.LatestBlockHeight
	if chainID == "" || height <= 0 {
		return Result{}, fmt.Errorf("invalid node status (chain_id=%q, height=%d)", chainID, height)
	}

	opts := rpcclient.ABCIQueryOptions{Height: height}
	now := time.Now().UTC()

	metaBytes, err := c.abciQuery(ctx, "vm/qpkgmeta_json", []byte(pkgPath), opts)
	if err != nil {
		return Result{}, fmt.Errorf("query vm/qpkgmeta_json: %w", err)
	}
	var meta PackageMeta
	if err := json.Unmarshal(metaBytes, &meta); err != nil {
		return Result{}, fmt.Errorf("decode vm/qpkgmeta_json: %w", err)
	}
	if meta.Path != pkgPath {
		return Result{Meta: meta}, fmt.Errorf("metadata path mismatch: got %q, want %q", meta.Path, pkgPath)
	}

	var gaps []string
	switch meta.Status {
	case StatusAbsent:
		snap, _ := intake.BuildSnapshot(intake.OriginDeployed, c.cfg.Network, chainID, c.cfg.RPCEndpoint, height, pkgPath, now, nil, []string{"package is absent on chain"})
		return Result{Snapshot: snap, Meta: meta}, fmt.Errorf("%w: %s at height %d", ErrPackageAbsent, pkgPath, height)
	case StatusInert:
		gap := fmt.Sprintf("package is inert (pending approval, reason=%q) and source cannot be retrieved via vm/qfile", meta.Reason)
		snap, _ := intake.BuildSnapshot(intake.OriginDeployed, c.cfg.Network, chainID, c.cfg.RPCEndpoint, height, pkgPath, now, nil, []string{gap})
		return Result{Snapshot: snap, Meta: meta}, fmt.Errorf("%w: %s", ErrPackageInert, pkgPath)
	case StatusLive:
		if meta.Pending {
			gaps = append(gaps, fmt.Sprintf("live package has a pending redeploy (reason=%q); retrieved currently live source only", meta.Reason))
		}
	default:
		return Result{Meta: meta}, fmt.Errorf("unexpected package status %q for %s", meta.Status, pkgPath)
	}

	listBytes, err := c.abciQuery(ctx, "vm/qfile", []byte(pkgPath), opts)
	if err != nil {
		gaps = append(gaps, fmt.Sprintf("failed to list files via vm/qfile: %v", err))
		snap, _ := intake.BuildSnapshot(intake.OriginDeployed, c.cfg.Network, chainID, c.cfg.RPCEndpoint, height, pkgPath, now, nil, gaps)
		return Result{Snapshot: snap, Meta: meta}, fmt.Errorf("list package files: %w", err)
	}

	rawList := strings.TrimSuffix(string(listBytes), "\n")
	if rawList == "" {
		gaps = append(gaps, "vm/qfile returned an empty file list")
		snap, _ := intake.BuildSnapshot(intake.OriginDeployed, c.cfg.Network, chainID, c.cfg.RPCEndpoint, height, pkgPath, now, nil, gaps)
		return Result{Snapshot: snap, Meta: meta}, fmt.Errorf("empty file list for %s", pkgPath)
	}

	fileNames := strings.Split(rawList, "\n")
	seen := make(map[string]struct{}, len(fileNames))
	for _, name := range fileNames {
		if err := intake.ValidateFilename(name); err != nil {
			gaps = append(gaps, fmt.Sprintf("unsafe filename %q in vm/qfile listing", name))
			snap, _ := intake.BuildSnapshot(intake.OriginDeployed, c.cfg.Network, chainID, c.cfg.RPCEndpoint, height, pkgPath, now, nil, gaps)
			return Result{Snapshot: snap, Meta: meta}, err
		}
		if _, dup := seen[name]; dup {
			gaps = append(gaps, fmt.Sprintf("duplicate filename %q in vm/qfile listing", name))
			snap, _ := intake.BuildSnapshot(intake.OriginDeployed, c.cfg.Network, chainID, c.cfg.RPCEndpoint, height, pkgPath, now, nil, gaps)
			return Result{Snapshot: snap, Meta: meta}, fmt.Errorf("duplicate filename %q in listing", name)
		}
		seen[name] = struct{}{}
	}

	files := make([]intake.File, 0, len(fileNames))
	for _, name := range fileNames {
		fileBytes, err := c.abciQuery(ctx, "vm/qfile", []byte(pkgPath+"/"+name), opts)
		if err != nil {
			gaps = append(gaps, fmt.Sprintf("failed to retrieve file %s: %v", name, err))
			snap, _ := intake.BuildSnapshot(intake.OriginDeployed, c.cfg.Network, chainID, c.cfg.RPCEndpoint, height, pkgPath, now, files, gaps)
			return Result{Snapshot: snap, Meta: meta}, fmt.Errorf("retrieve file %s: %w", name, err)
		}
		f, err := intake.NewFile(name, fileBytes)
		if err != nil {
			gaps = append(gaps, fmt.Sprintf("invalid file %s: %v", name, err))
			snap, _ := intake.BuildSnapshot(intake.OriginDeployed, c.cfg.Network, chainID, c.cfg.RPCEndpoint, height, pkgPath, now, files, gaps)
			return Result{Snapshot: snap, Meta: meta}, err
		}
		files = append(files, f)
	}

	extImports, parseGaps := intake.ExtractExternalImports(files, c.cfg.ChainDomain)
	gaps = append(gaps, parseGaps...)
	for _, imp := range extImports {
		gaps = append(gaps, fmt.Sprintf("unresolved external import: %s", imp))
	}

	snap, err := intake.BuildSnapshot(intake.OriginDeployed, c.cfg.Network, chainID, c.cfg.RPCEndpoint, height, pkgPath, now, files, gaps)
	if err != nil {
		return Result{Meta: meta}, err
	}

	return Result{
		Snapshot:       snap,
		Meta:           meta,
		FullyRetrieved: len(snap.CoverageGaps) == 0,
	}, nil
}

func (c *Client) abciQuery(ctx context.Context, path string, data []byte, opts rpcclient.ABCIQueryOptions) ([]byte, error) {
	qres, err := c.rpc.ABCIQueryWithOptions(ctx, path, data, opts)
	if err != nil {
		return nil, err
	}
	if qres == nil {
		return nil, fmt.Errorf("nil ABCI query response for %s", path)
	}
	if qres.Response.Error != nil {
		return nil, fmt.Errorf("ABCI error (%s): %w (%s)", path, qres.Response.Error, qres.Response.Log)
	}
	return qres.Response.Data, nil
}
