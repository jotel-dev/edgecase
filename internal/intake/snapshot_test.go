package intake

import (
	"testing"
	"time"
)

func TestValidatePackagePath(t *testing.T) {
	valid := []string{
		"gno.land/r/gnoland/wugnot",
		"gno.land/r/demo/foo",
		"gno.land/p/nt/ufmt/v0",
		"gno.land/r/edgecase",
	}
	for _, p := range valid {
		if err := ValidatePackagePath(p, DefaultChainDomain); err != nil {
			t.Fatalf("expected valid path %q, got %v", p, err)
		}
	}

	invalid := []string{
		"",
		"gno.land/r/",
		"gno.land/r/demo/",
		"gno.land/r/../secret",
		"gno.land/r/./demo",
		"gno.land/r/demo//foo",
		"gno.land/r/demo/foo?limit=1",
		"gno.land/r/demo/foo#frag",
		"gno.land/r/demo\\foo",
		"gno.land/x/demo/foo",
		"other.chain/r/demo/foo",
		"gno.land/r/demo foo",
		"gno.land/r/%2e%2e/secret",
		"gno.land/r/demo%2ffoo",
		"gno.land/r/demo%5cfoo",
		"gno.land/r/demo\x01foo",
		"gno.land/r/demo\x1ffoo",
		"gno.land/r/demo\x7ffoo",
	}
	for _, p := range invalid {
		if err := ValidatePackagePath(p, DefaultChainDomain); err == nil {
			t.Fatalf("expected invalid path %q to be rejected", p)
		}
	}
}

func TestValidateFilename(t *testing.T) {
	for _, okName := range []string{"gnomod.toml", "wugnot.gno", "z0_filetest.gno"} {
		if err := ValidateFilename(okName); err != nil {
			t.Fatalf("expected valid filename %q, got %v", okName, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "../a.gno", "sub/a.gno", "a\\b.gno", " a.gno", "a.gno\n", "a\x00.gno"} {
		if err := ValidateFilename(bad); err == nil {
			t.Fatalf("expected unsafe filename %q to be rejected", bad)
		}
	}
}

func TestSnapshotDigestDeterminism(t *testing.T) {
	f1, err := NewFile("b.gno", []byte("package b\n"))
	if err != nil {
		t.Fatal(err)
	}
	f2, err := NewFile("a.gno", []byte("package a\n"))
	if err != nil {
		t.Fatal(err)
	}

	t1 := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 6, 13, 0, 0, 0, time.UTC)

	s1, err := BuildSnapshot(OriginDeployed, "testnet", "onyx-1", "https://rpc-a:443", 100, "gno.land/r/gnoland/wugnot", t1, []File{f1, f2}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s2, err := BuildSnapshot(OriginDeployed, "testnet", "onyx-1", "https://rpc-b:443", 100, "gno.land/r/gnoland/wugnot", t2, []File{f2, f1}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s1.Digest == "" || s1.Digest != s2.Digest {
		t.Fatalf("expected deterministic digest independent of file order, endpoint, and timestamp: %s vs %s", s1.Digest, s2.Digest)
	}
	if s1.PackageAddress == "" {
		t.Fatal("expected derived PackageAddress")
	}

	// Different source bytes must produce a different digest.
	f2Modified, err := NewFile("a.gno", []byte("package a\n// changed\n"))
	if err != nil {
		t.Fatal(err)
	}
	s3, err := BuildSnapshot(OriginDeployed, "testnet", "onyx-1", "https://rpc-a:443", 100, "gno.land/r/gnoland/wugnot", t1, []File{f1, f2Modified}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if s3.Digest == s1.Digest {
		t.Fatal("expected different source bytes to produce different digest")
	}
}

func TestSnapshotVerify(t *testing.T) {
	f1, err := NewFile("a.gno", []byte("package a\n"))
	if err != nil {
		t.Fatal(err)
	}
	f2, err := NewFile("b.gno", []byte("package a\n"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	makeSnap := func() Snapshot {
		s, err := BuildSnapshot(OriginDeployed, "testnet", "onyx-1", "https://rpc.example:443", 100, "gno.land/r/gnoland/wugnot", now, []File{f1, f2}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}

	if err := makeSnap().Verify(); err != nil {
		t.Fatalf("expected unchanged snapshot to verify, got %v", err)
	}

	t.Run("mutated_file_bytes", func(t *testing.T) {
		s := makeSnap()
		s.Files[0].Data[0] = 'X'
		if err := s.Verify(); err == nil {
			t.Fatal("expected Verify to reject mutated file bytes")
		}
	})

	t.Run("mutated_file_name", func(t *testing.T) {
		s := makeSnap()
		s.Files[0].Name = "c.gno"
		if err := s.Verify(); err == nil {
			t.Fatal("expected Verify to reject mutated file name")
		}
	})

	t.Run("removed_file", func(t *testing.T) {
		s := makeSnap()
		s.Files = s.Files[:1]
		if err := s.Verify(); err == nil {
			t.Fatal("expected Verify to reject removed file")
		}
	})

	t.Run("added_file", func(t *testing.T) {
		s := makeSnap()
		f3, _ := NewFile("c.gno", []byte("package a\n"))
		s.Files = append(s.Files, f3)
		if err := s.Verify(); err == nil {
			t.Fatal("expected Verify to reject added file")
		}
	})

	t.Run("duplicate_filename", func(t *testing.T) {
		s := makeSnap()
		s.Files[1] = s.Files[0]
		if err := s.Verify(); err == nil {
			t.Fatal("expected Verify to reject duplicate filename")
		}
	})

	t.Run("incorrect_file_sha256", func(t *testing.T) {
		s := makeSnap()
		s.Files[0].SHA256 = "0000"
		if err := s.Verify(); err == nil {
			t.Fatal("expected Verify to reject incorrect file SHA-256")
		}
	})

	t.Run("incorrect_aggregate_digest", func(t *testing.T) {
		s := makeSnap()
		s.Digest = "0000"
		if err := s.Verify(); err == nil {
			t.Fatal("expected Verify to reject incorrect aggregate digest")
		}
	})

	t.Run("incorrect_package_address", func(t *testing.T) {
		s := makeSnap()
		s.PackageAddress = "g1wymu47drhr0kuq2098m792lytgtj2nyx77yrsm"
		if err := s.Verify(); err == nil {
			t.Fatal("expected Verify to reject incorrect package address")
		}
	})
}

func TestExtractExternalImports(t *testing.T) {
	f, err := NewFile("main.gno", []byte(`package main

import (
	"chain/runtime"
	"strings"
	u "gno.land/p/nt/ufmt/v0"
	_ "gno.land/r/nt/grc20reg/v0"
	"other.chain/p/ext"
)

func main() { _ = u.Sprintf; _ = strings.TrimSpace; _ = runtime.CurrentRealm }
`))
	if err != nil {
		t.Fatal(err)
	}
	imports, gaps := ExtractExternalImports([]File{f}, DefaultChainDomain)
	if len(gaps) != 0 {
		t.Fatalf("unexpected parse gaps: %v", gaps)
	}
	want := []string{"gno.land/p/nt/ufmt/v0", "gno.land/r/nt/grc20reg/v0", "other.chain/p/ext"}
	if len(imports) != len(want) {
		t.Fatalf("got imports %v, want %v", imports, want)
	}
	for i := range want {
		if imports[i] != want[i] {
			t.Fatalf("import[%d] = %q, want %q", i, imports[i], want[i])
		}
	}
}
