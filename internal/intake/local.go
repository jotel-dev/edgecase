package intake

import (
	"fmt"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gnolang/gno/gnovm/pkg/gnomod"
	"github.com/gnolang/gno/gnovm/pkg/parser"
)

// LoadLocal loads a local Gno package directory into an OriginLocal Snapshot.
// It includes production .gno files and gnomod.toml (if present), excludes
// directories, non-regular files, and *_test.gno / *_filetest.gno files, and
// verifies the resulting snapshot before returning.
func LoadLocal(dir string) (Snapshot, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return Snapshot{}, fmt.Errorf("stat local package dir %q: %w", dir, err)
	}
	if !info.IsDir() {
		return Snapshot{}, fmt.Errorf("local package path %q is not a directory", dir)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return Snapshot{}, fmt.Errorf("read local package dir %q: %w", dir, err)
	}

	var files []File
	var hasProdGno bool
	var pkgName string
	var mixedPkgErr error
	var modPath string

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !entry.Type().IsRegular() {
			continue
		}
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".tmp") || strings.HasSuffix(name, ".bak") {
			continue
		}
		if strings.HasSuffix(name, "_test.gno") || strings.HasSuffix(name, "_filetest.gno") {
			continue
		}
		isProdGno := strings.HasSuffix(name, ".gno")
		if !isProdGno && name != "gnomod.toml" {
			continue
		}

		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return Snapshot{}, fmt.Errorf("read %q: %w", name, err)
		}
		f, err := NewFile(name, data)
		if err != nil {
			return Snapshot{}, err
		}
		files = append(files, f)

		if isProdGno {
			hasProdGno = true
			if parsed, perr := parser.ParseFile(token.NewFileSet(), name, data, parser.PackageClauseOnly); perr == nil && parsed.Name != nil {
				if pkgName == "" {
					pkgName = parsed.Name.Name
				} else if pkgName != parsed.Name.Name && mixedPkgErr == nil {
					mixedPkgErr = fmt.Errorf("mixed production packages in %q: %q and %q", dir, pkgName, parsed.Name.Name)
				}
			}
		} else if name == "gnomod.toml" {
			gm, gerr := gnomod.ParseBytes("gnomod.toml", data)
			if gerr != nil {
				return Snapshot{}, fmt.Errorf("parse gnomod.toml: %w", gerr)
			}
			modPath = gm.Module
		}
	}

	if !hasProdGno {
		return Snapshot{}, fmt.Errorf("no production .gno files found in %q", dir)
	}

	pkgPath := modPath
	if pkgPath == "" {
		if mixedPkgErr != nil {
			return Snapshot{}, mixedPkgErr
		}
		if pkgName == "" {
			return Snapshot{}, fmt.Errorf("cannot determine package path or package name in %q", dir)
		}
		pkgPath = "local/" + pkgName
	}

	extImports, parseGaps := ExtractExternalImports(files, DefaultChainDomain)
	var gaps []string
	gaps = append(gaps, parseGaps...)
	for _, imp := range extImports {
		gaps = append(gaps, fmt.Sprintf("unresolved external import: %s", imp))
	}

	snap, err := BuildSnapshot(OriginLocal, "", "", "", 0, pkgPath, time.Now().UTC(), files, gaps)
	if err != nil {
		return Snapshot{}, err
	}
	if err := snap.Verify(); err != nil {
		return Snapshot{}, err
	}
	return snap, nil
}

// Materialize verifies snap and writes its files into dstDir using restrictive
// 0600 permissions. It fails before writing any file if verification fails,
// dstDir is a symlink or non-directory, any filename is unsafe, or any
// destination file already exists.
func Materialize(snap Snapshot, dstDir string) error {
	return materialize(snap, dstDir, writeExclusiveFile)
}

func materialize(snap Snapshot, dstDir string, writeFn func(path string, data []byte) error) error {
	if dstDir == "" {
		return fmt.Errorf("destination directory is required")
	}
	if err := snap.Verify(); err != nil {
		return err
	}

	cleanDst := filepath.Clean(dstDir)
	dstExisted := false
	if info, err := os.Lstat(cleanDst); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("destination %q must not be a symlink", cleanDst)
		}
		if !info.IsDir() {
			return fmt.Errorf("destination %q is not a directory", cleanDst)
		}
		dstExisted = true
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat destination %q: %w", cleanDst, err)
	}

	targets := make([]string, len(snap.Files))
	for i, f := range snap.Files {
		if err := ValidateFilename(f.Name); err != nil {
			return err
		}
		target := filepath.Join(cleanDst, f.Name)
		rel, err := filepath.Rel(cleanDst, target)
		if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return fmt.Errorf("unsafe destination path for %q", f.Name)
		}
		if _, statErr := os.Lstat(target); statErr == nil {
			return fmt.Errorf("destination file %q already exists", target)
		} else if !os.IsNotExist(statErr) {
			return fmt.Errorf("stat destination %q: %w", target, statErr)
		}
		targets[i] = target
	}

	if !dstExisted {
		if err := os.MkdirAll(cleanDst, 0700); err != nil {
			return fmt.Errorf("create destination dir %q: %w", cleanDst, err)
		}
		if info, err := os.Lstat(cleanDst); err != nil {
			return fmt.Errorf("verify destination dir %q: %w", cleanDst, err)
		} else if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("destination %q is not a regular directory", cleanDst)
		}
	}

	created := make([]string, 0, len(snap.Files))
	for i, f := range snap.Files {
		if err := writeFn(targets[i], f.Data); err != nil {
			var cleanupErrs []string
			for j := len(created) - 1; j >= 0; j-- {
				if rmErr := os.Remove(created[j]); rmErr != nil && !os.IsNotExist(rmErr) {
					cleanupErrs = append(cleanupErrs, rmErr.Error())
				}
			}
			if !dstExisted {
				if rmErr := os.Remove(cleanDst); rmErr != nil && !os.IsNotExist(rmErr) {
					cleanupErrs = append(cleanupErrs, rmErr.Error())
				}
			}
			if len(cleanupErrs) > 0 {
				return fmt.Errorf("%w (cleanup errors: %s)", err, strings.Join(cleanupErrs, "; "))
			}
			return err
		}
		created = append(created, targets[i])
	}
	return nil
}

func writeExclusiveFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("create %q: %w", path, err)
	}
	_, writeErr := file.Write(data)
	closeErr := file.Close()
	if writeErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write %q: %w", path, writeErr)
	}
	if closeErr != nil {
		_ = os.Remove(path)
		return fmt.Errorf("close %q: %w", path, closeErr)
	}
	return nil
}
