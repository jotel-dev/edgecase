// Package intake normalizes local and deployed Gno source snapshots and provenance.
package intake

import (
	"crypto/sha256"
	"fmt"
	"go/token"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gnolang/gno/gnovm/pkg/gnolang"
	"github.com/gnolang/gno/gnovm/pkg/parser"
)

// DefaultChainDomain is the default Gno package root domain.
const DefaultChainDomain = "gno.land"

// Origin identifies where a source snapshot was obtained.
type Origin string

const (
	OriginLocal    Origin = "local"
	OriginDeployed Origin = "deployed"
)

// File holds exact source bytes and SHA-256 provenance for a single package file.
type File struct {
	Name   string
	Data   []byte
	SHA256 string
}

// Snapshot captures retrieved Gno package source, provenance, and coverage gaps.
// RetrievedAt is intentionally excluded from Digest so identical source at the
// same chain/height produces a deterministic digest.
type Snapshot struct {
	Origin         Origin
	Network        string
	ChainID        string
	RPCEndpoint    string
	BlockHeight    int64
	PackagePath    string
	PackageAddress string
	RetrievedAt    time.Time
	Files          []File
	Digest         string
	CoverageGaps   []string
}

// ValidatePackagePath validates a deployed Gno /r/ or /p/ package path against chainDomain.
func ValidatePackagePath(pkgPath, chainDomain string) error {
	if chainDomain == "" {
		chainDomain = DefaultChainDomain
	}
	if pkgPath == "" || strings.ContainsAny(pkgPath, " ?#\\") {
		return fmt.Errorf("invalid package path %q", pkgPath)
	}
	for _, r := range pkgPath {
		if r == '%' || (r >= 0x00 && r <= 0x1f) || r == 0x7f {
			return fmt.Errorf("invalid character in package path %q", pkgPath)
		}
	}
	if strings.HasSuffix(pkgPath, "/") {
		return fmt.Errorf("package path %q must not have a trailing slash", pkgPath)
	}
	parts := strings.Split(pkgPath, "/")
	if len(parts) < 3 {
		return fmt.Errorf("package path %q must include domain, kind (/r/ or /p/), and package name", pkgPath)
	}
	if parts[0] != chainDomain {
		return fmt.Errorf("package path %q is outside configured chain domain %q", pkgPath, chainDomain)
	}
	if parts[1] != "r" && parts[1] != "p" {
		return fmt.Errorf("package path %q must be under /r/ or /p/", pkgPath)
	}
	for _, seg := range parts[2:] {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("package path %q contains invalid segment %q", pkgPath, seg)
		}
	}
	return nil
}

// ValidateFilename ensures a retrieved file name is a safe relative basename.
func ValidateFilename(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("unsafe filename %q", name)
	}
	if strings.TrimSpace(name) != name || strings.ContainsAny(name, "/\\\x00\r\n") {
		return fmt.Errorf("unsafe filename %q", name)
	}
	return nil
}

// NewFile validates name, copies data, and computes its SHA-256 hex digest.
func NewFile(name string, data []byte) (File, error) {
	if err := ValidateFilename(name); err != nil {
		return File{}, err
	}
	buf := make([]byte, len(data))
	copy(buf, data)
	sum := sha256.Sum256(buf)
	return File{
		Name:   name,
		Data:   buf,
		SHA256: fmt.Sprintf("%x", sum),
	}, nil
}

// BuildSnapshot validates files, derives PackageAddress from PackagePath,
// computes the deterministic Digest, and preserves CoverageGaps.
func BuildSnapshot(origin Origin, network, chainID, rpcEndpoint string, height int64, pkgPath string, retrievedAt time.Time, files []File, gaps []string) (Snapshot, error) {
	if pkgPath == "" {
		return Snapshot{}, fmt.Errorf("package path is required")
	}
	pkgAddr := string(gnolang.DerivePkgBech32Addr(pkgPath))

	sortedFiles := make([]File, len(files))
	seen := make(map[string]struct{}, len(files))
	for i, f := range files {
		if err := ValidateFilename(f.Name); err != nil {
			return Snapshot{}, err
		}
		if _, dup := seen[f.Name]; dup {
			return Snapshot{}, fmt.Errorf("duplicate filename %q", f.Name)
		}
		seen[f.Name] = struct{}{}
		sum := sha256.Sum256(f.Data)
		expectedHex := fmt.Sprintf("%x", sum)
		if f.SHA256 != "" && f.SHA256 != expectedHex {
			return Snapshot{}, fmt.Errorf("file %q hash mismatch: got %s, want %s", f.Name, f.SHA256, expectedHex)
		}
		buf := make([]byte, len(f.Data))
		copy(buf, f.Data)
		sortedFiles[i] = File{
			Name:   f.Name,
			Data:   buf,
			SHA256: expectedHex,
		}
	}
	sort.Slice(sortedFiles, func(i, j int) bool {
		return sortedFiles[i].Name < sortedFiles[j].Name
	})

	digest := computeDigest(origin, network, chainID, height, pkgPath, pkgAddr, sortedFiles)
	copiedGaps := append([]string(nil), gaps...)

	return Snapshot{
		Origin:         origin,
		Network:        network,
		ChainID:        chainID,
		RPCEndpoint:    rpcEndpoint,
		BlockHeight:    height,
		PackagePath:    pkgPath,
		PackageAddress: pkgAddr,
		RetrievedAt:    retrievedAt.UTC(),
		Files:          sortedFiles,
		Digest:         digest,
		CoverageGaps:   copiedGaps,
	}, nil
}

// Verify checks that PackageAddress, every file's name and SHA-256, and the
// aggregate Snapshot.Digest are intact and match the stored Bytes.
func (s Snapshot) Verify() error {
	if s.PackagePath == "" {
		return fmt.Errorf("snapshot integrity failed: package path is required")
	}
	wantAddr := string(gnolang.DerivePkgBech32Addr(s.PackagePath))
	if s.PackageAddress != wantAddr {
		return fmt.Errorf("snapshot integrity failed: package address %q does not match derived %q", s.PackageAddress, wantAddr)
	}
	seen := make(map[string]struct{}, len(s.Files))
	for i, f := range s.Files {
		if err := ValidateFilename(f.Name); err != nil {
			return fmt.Errorf("snapshot integrity failed: %w", err)
		}
		if _, dup := seen[f.Name]; dup {
			return fmt.Errorf("snapshot integrity failed: duplicate filename %q", f.Name)
		}
		seen[f.Name] = struct{}{}
		if i > 0 && s.Files[i-1].Name >= f.Name {
			return fmt.Errorf("snapshot integrity failed: files are not sorted by filename (%q before %q)", s.Files[i-1].Name, f.Name)
		}
		sum := sha256.Sum256(f.Data)
		gotHex := fmt.Sprintf("%x", sum)
		if f.SHA256 != gotHex {
			return fmt.Errorf("snapshot integrity failed: file %q SHA-256 %q does not match data %q", f.Name, f.SHA256, gotHex)
		}
	}
	wantDigest := computeDigest(s.Origin, s.Network, s.ChainID, s.BlockHeight, s.PackagePath, s.PackageAddress, s.Files)
	if s.Digest != wantDigest {
		return fmt.Errorf("snapshot integrity failed: digest %q does not match computed %q", s.Digest, wantDigest)
	}
	return nil
}

func computeDigest(origin Origin, network, chainID string, height int64, pkgPath, pkgAddr string, sortedFiles []File) string {
	h := sha256.New()
	fmt.Fprintf(h, "origin\x00%s\n", origin)
	fmt.Fprintf(h, "network\x00%s\n", network)
	fmt.Fprintf(h, "chain_id\x00%s\n", chainID)
	fmt.Fprintf(h, "height\x00%d\n", height)
	fmt.Fprintf(h, "package_path\x00%s\n", pkgPath)
	fmt.Fprintf(h, "package_address\x00%s\n", pkgAddr)
	for _, f := range sortedFiles {
		fmt.Fprintf(h, "file\x00%s\x00%s\n", f.Name, f.SHA256)
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// ExtractExternalImports parses production .gno files and returns sorted external
// imports (under chainDomain) plus any parse gaps encountered.
func ExtractExternalImports(files []File, chainDomain string) (imports []string, gaps []string) {
	if chainDomain == "" {
		chainDomain = DefaultChainDomain
	}
	seen := make(map[string]struct{})
	fset := token.NewFileSet()
	for _, f := range files {
		if !strings.HasSuffix(f.Name, ".gno") || strings.HasSuffix(f.Name, "_test.gno") || strings.HasSuffix(f.Name, "_filetest.gno") {
			continue
		}
		parsed, err := parser.ParseFile(fset, f.Name, f.Data, parser.ImportsOnly)
		if err != nil {
			gaps = append(gaps, fmt.Sprintf("failed to parse imports in %s: %v", f.Name, err))
			continue
		}
		for _, imp := range parsed.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			firstSeg, _, _ := strings.Cut(p, "/")
			if strings.HasPrefix(p, chainDomain+"/") || strings.Contains(firstSeg, ".") {
				if _, ok := seen[p]; !ok {
					seen[p] = struct{}{}
					imports = append(imports, p)
				}
			}
		}
	}
	sort.Strings(imports)
	return imports, gaps
}
