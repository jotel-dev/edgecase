package intake

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

const (
	refFixtureDir  = "../../gno/realms/config"
	vulnFixtureDir = "../../testdata/fixtures/vulnerable-config"
)

func TestLoadLocalFixtures(t *testing.T) {
	for _, tc := range []struct {
		name    string
		dir     string
		wantPkg string
	}{
		{"reference", refFixtureDir, "gno.land/r/edgecase/config"},
		{"vulnerable", vulnFixtureDir, "gno.land/r/edgecase/vulnerableconfig"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s1, err := LoadLocal(tc.dir)
			if err != nil {
				t.Fatalf("LoadLocal(%s): %v", tc.dir, err)
			}
			s2, err := LoadLocal(tc.dir)
			if err != nil {
				t.Fatalf("second LoadLocal(%s): %v", tc.dir, err)
			}
			if s1.Origin != OriginLocal || s1.Network != "" || s1.ChainID != "" || s1.RPCEndpoint != "" || s1.BlockHeight != 0 {
				t.Fatalf("unexpected local provenance: %+v", s1)
			}
			if s1.PackagePath != tc.wantPkg || s1.Digest == "" || s1.Digest != s2.Digest {
				t.Fatalf("expected deterministic digest for %s: got %s vs %s", tc.wantPkg, s1.Digest, s2.Digest)
			}
			if err := s1.Verify(); err != nil {
				t.Fatalf("Verify failed: %v", err)
			}
			if len(s1.Files) != 2 || s1.Files[0].Name != "config.gno" || s1.Files[1].Name != "gnomod.toml" {
				t.Fatalf("expected only config.gno and gnomod.toml (test files excluded), got %+v", s1.Files)
			}
		})
	}
}

func TestLoadLocalSkipsNonProdAndRejectsEmptyOrInvalid(t *testing.T) {
	t.Run("skips_tests_dirs_and_temp_files", func(t *testing.T) {
		dir := t.TempDir()
		files := map[string]string{
			"a.gno":          "package demo\n",
			"b.gno":          "package demo\n",
			"a_test.gno":     "package demo\n",
			"b_filetest.gno": "package main\n",
			"scratch.tmp":    "ignored",
			".hidden.gno":    "ignored",
			"README.md":      "ignored",
		}
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Mkdir(filepath.Join(dir, "subdir"), 0700); err != nil {
			t.Fatal(err)
		}

		snap, err := LoadLocal(dir)
		if err != nil {
			t.Fatalf("LoadLocal: %v", err)
		}
		if len(snap.Files) != 2 || snap.Files[0].Name != "a.gno" || snap.Files[1].Name != "b.gno" {
			t.Fatalf("expected [a.gno b.gno], got %+v", snap.Files)
		}
		if snap.PackagePath != "local/demo" {
			t.Fatalf("expected local/demo fallback PackagePath, got %q", snap.PackagePath)
		}
	})

	t.Run("empty_dir_fails", func(t *testing.T) {
		if _, err := LoadLocal(t.TempDir()); err == nil {
			t.Fatal("expected error for empty directory")
		}
	})

	t.Run("missing_dir_fails", func(t *testing.T) {
		if _, err := LoadLocal(filepath.Join(t.TempDir(), "missing")); err == nil {
			t.Fatal("expected error for missing directory")
		}
	})

	t.Run("file_instead_of_dir_fails", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "file.gno")
		if err := os.WriteFile(p, []byte("package x\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadLocal(p); err == nil {
			t.Fatal("expected error when path is a file")
		}
	})

	t.Run("skips_symlinked_gno_file", func(t *testing.T) {
		dir := t.TempDir()
		secret := filepath.Join(t.TempDir(), "secret.gno")
		if err := os.WriteFile(secret, []byte("package demo\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "main.gno"), []byte("package demo\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(secret, filepath.Join(dir, "link.gno")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		snap, err := LoadLocal(dir)
		if err != nil {
			t.Fatalf("LoadLocal: %v", err)
		}
		if len(snap.Files) != 1 || snap.Files[0].Name != "main.gno" {
			t.Fatalf("expected symlinked link.gno to be skipped, got %+v", snap.Files)
		}
	})

	t.Run("rejects_malformed_gnomod", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "main.gno"), []byte("package demo\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "gnomod.toml"), []byte("not = [valid toml"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadLocal(dir); err == nil {
			t.Fatal("expected error for malformed gnomod.toml")
		}
	})

	t.Run("rejects_mixed_packages_without_gnomod", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.gno"), []byte("package alpha\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "b.gno"), []byte("package beta\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadLocal(dir); err == nil {
			t.Fatal("expected error for mixed production packages without gnomod.toml")
		}
	})

	t.Run("rejects_unreadable_gno_file", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("running as root; chmod 0000 remains readable")
		}
		dir := t.TempDir()
		p := filepath.Join(dir, "secret.gno")
		if err := os.WriteFile(p, []byte("package demo\n"), 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0600) })
		if _, err := LoadLocal(dir); err == nil {
			t.Fatal("expected error for unreadable .gno file")
		}
	})
}

func TestMaterialize(t *testing.T) {
	snap, err := LoadLocal(vulnFixtureDir)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("materializes_exact_bytes_with_0600", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), "out")
		if err := Materialize(snap, dst); err != nil {
			t.Fatalf("Materialize: %v", err)
		}
		for _, f := range snap.Files {
			p := filepath.Join(dst, f.Name)
			got, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("ReadFile(%s): %v", f.Name, err)
			}
			if !bytes.Equal(got, f.Data) {
				t.Fatalf("file %s bytes mismatch", f.Name)
			}
			info, err := os.Stat(p)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0600 {
				t.Fatalf("expected 0600 perms for %s, got %o", f.Name, info.Mode().Perm())
			}
		}
	})

	t.Run("rejects_corrupted_snapshot_before_writing", func(t *testing.T) {
		bad := snap
		bad.Files = append([]File(nil), snap.Files...)
		bad.Files[0].Data = append([]byte(nil), snap.Files[0].Data...)
		bad.Files[0].Data[0] = 'X'

		dst := filepath.Join(t.TempDir(), "corrupt")
		if err := Materialize(bad, dst); err == nil {
			t.Fatal("expected Materialize to reject corrupted snapshot")
		}
		if _, err := os.Stat(dst); !os.IsNotExist(err) {
			t.Fatalf("expected destination %s not to be created on failure, err=%v", dst, err)
		}
	})

	t.Run("rejects_unsafe_relative_paths", func(t *testing.T) {
		for _, unsafe := range []string{"../escape.gno", "sub/a.gno", "..", "."} {
			bad := snap
			bad.Files = append([]File(nil), snap.Files...)
			bad.Files[0].Name = unsafe
			dst := filepath.Join(t.TempDir(), "unsafe")
			if err := Materialize(bad, dst); err == nil {
				t.Fatalf("expected Materialize to reject unsafe filename %q", unsafe)
			}
			if _, err := os.Stat(dst); !os.IsNotExist(err) {
				t.Fatalf("expected no writes on unsafe filename %q", unsafe)
			}
		}
	})

	t.Run("does_not_overwrite_existing_files", func(t *testing.T) {
		dst := t.TempDir()
		existing := filepath.Join(dst, snap.Files[1].Name)
		if err := os.WriteFile(existing, []byte("keep-me"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := Materialize(snap, dst); err == nil {
			t.Fatal("expected Materialize to refuse overwriting existing file")
		}
		// First file must not have been partially written either.
		if _, err := os.Stat(filepath.Join(dst, snap.Files[0].Name)); !os.IsNotExist(err) {
			t.Fatalf("expected no partial write when second file already exists")
		}
		got, _ := os.ReadFile(existing)
		if string(got) != "keep-me" {
			t.Fatalf("existing file was modified: %q", string(got))
		}
	})

	t.Run("rejects_symlinked_dst_dir", func(t *testing.T) {
		realTarget := t.TempDir()
		linkDir := filepath.Join(t.TempDir(), "link-dst")
		if err := os.Symlink(realTarget, linkDir); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}
		if err := Materialize(snap, linkDir); err == nil {
			t.Fatal("expected Materialize to reject symlinked dstDir")
		}
		entries, err := os.ReadDir(realTarget)
		if err != nil || len(entries) != 0 {
			t.Fatalf("expected no files written to symlink target, got entries=%v err=%v", entries, err)
		}
	})

	t.Run("rejects_existing_regular_file_as_dst_dir", func(t *testing.T) {
		fileDst := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(fileDst, []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := Materialize(snap, fileDst); err == nil {
			t.Fatal("expected Materialize to reject regular file as dstDir")
		}
	})

	t.Run("succeeds_inside_existing_empty_dir", func(t *testing.T) {
		dst := t.TempDir()
		if err := Materialize(snap, dst); err != nil {
			t.Fatalf("Materialize into existing empty dir: %v", err)
		}
		for _, f := range snap.Files {
			if _, err := os.Stat(filepath.Join(dst, f.Name)); err != nil {
				t.Fatalf("expected %s to exist: %v", f.Name, err)
			}
		}
	})

	t.Run("cleans_up_created_files_on_mid_loop_failure", func(t *testing.T) {
		dst := filepath.Join(t.TempDir(), "partial")
		calls := 0
		err := materialize(snap, dst, func(path string, data []byte) error {
			calls++
			if calls == 2 {
				return os.ErrPermission
			}
			return writeExclusiveFile(path, data)
		})
		if err == nil {
			t.Fatal("expected mid-loop failure")
		}
		if _, statErr := os.Stat(dst); !os.IsNotExist(statErr) {
			t.Fatalf("expected newly created dstDir %s and partial files to be removed, statErr=%v", dst, statErr)
		}
	})
}
