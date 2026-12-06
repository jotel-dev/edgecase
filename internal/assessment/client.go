// Package assessment provides read-only retrieval of deployed Gno packages over RPC.
package assessment

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gnolang/gno/gnovm/pkg/gnolang"
	rpcclient "github.com/gnolang/gno/tm2/pkg/bft/rpc/client"
	ctypes "github.com/gnolang/gno/tm2/pkg/bft/rpc/core/types"
	"github.com/gnolang/gno/tm2/pkg/crypto"
	"github.com/gnolang/gno/tm2/pkg/std"
	"github.com/jotel-dev/edgecase/internal/intake"
)

const (
	defaultRPCTimeout                  = 15 * time.Second
	qpathsMaxLimit                     = 10_000
	qpathsMaxOutputBytes               = 1 << 20
	defaultMaxAddressResolutionQueries = 512
	// maxAddressResolutionQueriesLimit caps Config.MaxAddressResolutionQueries
	// to prevent accidental or hostile configurations from authorizing unbounded RPC scans.
	maxAddressResolutionQueriesLimit = 4096
	qpathsEndpoint                   = "vm/qpaths?limit=10000"
	qinertpathsEndpoint              = "vm/qinertpaths?limit=10000"
)

var (
	// ErrInvalidAddress is returned when a target Realm address is not a valid Bech32 g1... address.
	ErrInvalidAddress = errors.New("invalid realm address")
	// ErrAddressNotFound is returned after an exhaustive read-only enumeration finds no matching Realm.
	ErrAddressNotFound = errors.New("realm address not found")
	// ErrAddressResolutionInconclusive is returned when enumeration hits query/length limits or RPC errors.
	ErrAddressResolutionInconclusive = errors.New("realm address resolution inconclusive")
	ErrPackageAbsent                 = errors.New("deployed package is absent")
	ErrPackageInert                  = errors.New("deployed package is inert and unreadable via vm/qfile")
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
	Network                     string
	RPCEndpoint                 string
	ChainDomain                 string
	Timeout                     time.Duration
	MaxAddressResolutionQueries int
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
	if cfg.MaxAddressResolutionQueries == 0 {
		cfg.MaxAddressResolutionQueries = defaultMaxAddressResolutionQueries
	} else if cfg.MaxAddressResolutionQueries < 0 || cfg.MaxAddressResolutionQueries > maxAddressResolutionQueriesLimit {
		return nil, fmt.Errorf("max address resolution queries %d must be between 1 and %d", cfg.MaxAddressResolutionQueries, maxAddressResolutionQueriesLimit)
	}
	return &Client{cfg: cfg, rpc: rpc}, nil
}

// AssessAddress validates a Bech32 g1... Realm address, pins a single block height,
// resolves the address to its deployed Realm package path via bounded, truncation-aware
// vm/qpaths (and vm/qinertpaths) enumeration, and assesses the resolved package at that height.
// Sub-realm addresses and storage-deposit addresses are not supported.
func (c *Client) AssessAddress(ctx context.Context, addr string) (Result, error) {
	targetAddr, err := validateRealmAddress(addr)
	if err != nil {
		return Result{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()

	chainID, height, err := c.pinStatus(ctx)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %w", ErrAddressResolutionInconclusive, err)
	}

	pkgPath, err := c.resolveAddressAt(ctx, targetAddr, height)
	if err != nil {
		return Result{}, err
	}
	if err := intake.ValidatePackagePath(pkgPath, c.cfg.ChainDomain); err != nil {
		return Result{}, fmt.Errorf("%w: resolved invalid package path %q: %w", ErrAddressResolutionInconclusive, pkgPath, err)
	}

	return c.assessPackagePathAt(ctx, pkgPath, chainID, height, time.Now().UTC())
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

	chainID, height, err := c.pinStatus(ctx)
	if err != nil {
		return Result{}, err
	}

	return c.assessPackagePathAt(ctx, pkgPath, chainID, height, time.Now().UTC())
}

func (c *Client) pinStatus(ctx context.Context) (string, int64, error) {
	status, err := c.rpc.Status(ctx, nil)
	if err != nil {
		return "", 0, fmt.Errorf("query node status: %w", err)
	}
	if status == nil {
		return "", 0, fmt.Errorf("node status returned nil")
	}
	chainID := status.NodeInfo.Network
	height := status.SyncInfo.LatestBlockHeight
	if chainID == "" || height <= 0 {
		return "", 0, fmt.Errorf("invalid node status (chain_id=%q, height=%d)", chainID, height)
	}
	return chainID, height, nil
}

func (c *Client) assessPackagePathAt(ctx context.Context, pkgPath, chainID string, height int64, now time.Time) (Result, error) {
	opts := rpcclient.ABCIQueryOptions{Height: height}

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

func validateRealmAddress(addr string) (crypto.Address, error) {
	if addr == "" || strings.TrimSpace(addr) != addr {
		return crypto.Address{}, fmt.Errorf("%w: %q", ErrInvalidAddress, addr)
	}
	if addr != strings.ToLower(addr) || !strings.HasPrefix(addr, "g1") {
		return crypto.Address{}, fmt.Errorf("%w: must be canonical lowercase g1... Bech32 address: %q", ErrInvalidAddress, addr)
	}
	parsed, err := crypto.AddressFromBech32(addr)
	if err != nil {
		return crypto.Address{}, fmt.Errorf("%w: %w", ErrInvalidAddress, err)
	}
	return parsed, nil
}

func (c *Client) resolveAddressAt(ctx context.Context, targetAddr crypto.Address, height int64) (string, error) {
	basePrefix := c.cfg.ChainDomain + "/r/"
	opts := rpcclient.ABCIQueryOptions{Height: height}
	budget := c.cfg.MaxAddressResolutionQueries

	pkgPath, err := c.scanPathsPrefix(ctx, qpathsEndpoint, basePrefix, targetAddr, opts, &budget)
	if err != nil {
		return "", err
	}
	if pkgPath != "" {
		return pkgPath, nil
	}

	pkgPath, err = c.scanPathsPrefix(ctx, qinertpathsEndpoint, basePrefix, targetAddr, opts, &budget)
	if err != nil {
		return "", err
	}
	if pkgPath != "" {
		return pkgPath, nil
	}

	return "", fmt.Errorf("%w: %s at height %d", ErrAddressNotFound, targetAddr.Bech32(), height)
}

func (c *Client) scanPathsPrefix(ctx context.Context, endpoint, basePrefix string, targetAddr crypto.Address, opts rpcclient.ABCIQueryOptions, budget *int) (string, error) {
	stack := []string{basePrefix}
	for len(stack) > 0 {
		prefix := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("%w: %w", ErrAddressResolutionInconclusive, err)
		}
		if *budget <= 0 {
			return "", fmt.Errorf("%w: query budget exhausted", ErrAddressResolutionInconclusive)
		}
		*budget--

		data, err := c.abciQuery(ctx, endpoint, []byte(prefix), opts)
		if err != nil {
			return "", fmt.Errorf("%w: query %s for %q: %w", ErrAddressResolutionInconclusive, endpoint, prefix, err)
		}

		paths, err := c.parseAndValidatePaths(endpoint, basePrefix, prefix, data)
		if err != nil {
			return "", err
		}
		for _, p := range paths {
			if gnolang.DerivePkgCryptoAddr(p) == targetAddr {
				return p, nil
			}
		}

		if !isQPathsTruncated(paths, data) {
			continue
		}
		if len(paths) == 0 {
			return "", fmt.Errorf("%w: truncated empty response for %q", ErrAddressResolutionInconclusive, prefix)
		}
		if len(prefix) >= std.PkgPathLimit {
			return "", fmt.Errorf("%w: max package path length %d reached at %q", ErrAddressResolutionInconclusive, std.PkgPathLimit, prefix)
		}

		last := paths[len(paths)-1]
		nextChars := validNextPkgPathBytes(prefix[len(prefix)-1])
		for i := len(nextChars) - 1; i >= 0; i-- {
			ch := nextChars[i]
			if len(last) > len(prefix) && ch < last[len(prefix)] {
				continue
			}
			stack = append(stack, prefix+string(ch))
		}
	}
	return "", nil
}

func (c *Client) parseAndValidatePaths(endpoint, basePrefix, prefix string, data []byte) ([]string, error) {
	if len(data) == 0 {
		return nil, nil
	}
	raw := strings.TrimSuffix(string(data), "\n")
	if raw == "" {
		return nil, fmt.Errorf("%w: %s returned empty path for %q", ErrAddressResolutionInconclusive, endpoint, prefix)
	}
	paths := strings.Split(raw, "\n")
	for i, p := range paths {
		if p == "" {
			return nil, fmt.Errorf("%w: %s returned empty path at index %d for %q", ErrAddressResolutionInconclusive, endpoint, i, prefix)
		}
		if err := intake.ValidatePackagePath(p, c.cfg.ChainDomain); err != nil {
			return nil, fmt.Errorf("%w: %s returned invalid package path %q: %w", ErrAddressResolutionInconclusive, endpoint, p, err)
		}
		if !strings.HasPrefix(p, basePrefix) {
			return nil, fmt.Errorf("%w: %s returned non-realm path %q outside %q", ErrAddressResolutionInconclusive, endpoint, p, basePrefix)
		}
		if !strings.HasPrefix(p, prefix) {
			return nil, fmt.Errorf("%w: %s returned out-of-prefix path %q for %q", ErrAddressResolutionInconclusive, endpoint, p, prefix)
		}
		if i > 0 && p <= paths[i-1] {
			return nil, fmt.Errorf("%w: %s returned unsorted or duplicate path %q after %q", ErrAddressResolutionInconclusive, endpoint, p, paths[i-1])
		}
	}
	return paths, nil
}

func isQPathsTruncated(paths []string, data []byte) bool {
	return len(paths) >= qpathsMaxLimit || len(data)+1+std.PkgPathLimit > qpathsMaxOutputBytes
}

// validNextPkgPathBytes returns all valid ASCII bytes that may follow prev
// in a Gno Realm package path, sorted in ascending bytewise order.
func validNextPkgPathBytes(prev byte) []byte {
	switch prev {
	case '/':
		return []byte("abcdefghijklmnopqrstuvwxyz")
	case '-', '_':
		return []byte("0123456789abcdefghijklmnopqrstuvwxyz")
	default:
		return []byte("-/0123456789_abcdefghijklmnopqrstuvwxyz")
	}
}
