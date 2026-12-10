package analysis

import (
	"reflect"
	"strings"
	"testing"

	"github.com/jotel-dev/edgecase/internal/intake"
)

const multiVulnRealmSrc = `package vault

import (
	"chain/banker"
	"chain/runtime/unsafe"
	"gno.land/p/nt/avl/v0"
)

var (
	owner    address
	balances = avl.NewTree()
)

func Deposit(cur realm) {
	_ = unsafe.OriginSend()
}

func SetPaused(cur realm) {
	if unsafe.OriginCaller() != owner {
		panic("unauthorized")
	}
}

func GetBanker(cur realm) banker.Banker {
	return banker.NewBanker(banker.BankerTypeRealmSend, cur)
}

func GetBalances() *avl.Tree {
	return balances
}
`

const multiVulnConfigSrc = `package vault

var configValue string

func UpdateConfig(cur realm, next string) {
	if !cur.IsCurrent() {
		panic("invalid realm context")
	}
	configValue = next
}
`

func TestAnalyzeSnapshotAllGeneralDetectorsAndOptionalAuth(t *testing.T) {
	snap := buildSnapshotFromSource(t, map[string]string{
		"vault.gno":          multiVulnRealmSrc,
		"config.gno":         multiVulnConfigSrc,
		"vault_test.gno":     "package vault\nimport \"chain/runtime/unsafe\"\nfunc TestHelper() { _ = unsafe.OriginSend() }\n",
		"vault_filetest.gno": "package vault\nimport \"chain/runtime/unsafe\"\nfunc main() { _ = unsafe.OriginSend() }\n",
	}, nil)

	t.Run("nil_authorization_policy_runs_four_general_detectors", func(t *testing.T) {
		res, err := AnalyzeSnapshot(snap, Options{})
		if err != nil {
			t.Fatalf("AnalyzeSnapshot: %v", err)
		}
		if len(res.Incomplete) != 0 {
			t.Fatalf("expected 0 incomplete entries, got %+v", res.Incomplete)
		}
		wantOrder := []string{
			DetectorUnsafeOriginSend,
			DetectorUnsafeOriginCaller,
			DetectorBankerCapabilityLeak,
			DetectorMutablePointerLeak,
		}
		if len(res.Findings) != len(wantOrder) {
			t.Fatalf("expected %d findings, got %d: %+v", len(wantOrder), len(res.Findings), res.Findings)
		}
		for i, wantDet := range wantOrder {
			if res.Findings[i].Detector != wantDet {
				t.Fatalf("finding[%d]: expected detector %q, got %q", i, wantDet, res.Findings[i].Detector)
			}
			if res.Findings[i].Classification != "Potential" {
				t.Fatalf("finding[%d]: expected Potential, got %q", i, res.Findings[i].Classification)
			}
		}
	})

	t.Run("valid_authorization_policy_adds_fifth_detector", func(t *testing.T) {
		pol := Policy{Function: "UpdateConfig", Protected: "configValue", Owner: "owner"}
		res, err := AnalyzeSnapshot(snap, Options{AuthorizationPolicy: &pol})
		if err != nil {
			t.Fatalf("AnalyzeSnapshot: %v", err)
		}
		if len(res.Incomplete) != 0 {
			t.Fatalf("expected 0 incomplete entries, got %+v", res.Incomplete)
		}
		wantOrder := []string{
			DetectorUnsafeOriginSend,
			DetectorUnsafeOriginCaller,
			DetectorBankerCapabilityLeak,
			DetectorMutablePointerLeak,
			DetectorAuthorization,
		}
		if len(res.Findings) != len(wantOrder) {
			t.Fatalf("expected %d findings, got %d: %+v", len(wantOrder), len(res.Findings), res.Findings)
		}
		for i, wantDet := range wantOrder {
			if res.Findings[i].Detector != wantDet {
				t.Fatalf("finding[%d]: expected detector %q, got %q", i, wantDet, res.Findings[i].Detector)
			}
		}
	})

	t.Run("invalid_authorization_policy_fails_fast", func(t *testing.T) {
		bad := Policy{Function: "unexported", Protected: "x", Owner: "x"}
		if _, err := AnalyzeSnapshot(snap, Options{AuthorizationPolicy: &bad}); err == nil {
			t.Fatal("expected invalid policy to return an error")
		}
	})
}

func TestAnalyzeSnapshotCoverageGapsNotDuplicated(t *testing.T) {
	const safeSrc = `package safe
func Hello() string {
	return "ok"
}
`
	gap := "unresolved external import: gno.land/p/nt/ufmt/v0"
	snap := buildSnapshotFromSource(t, map[string]string{"safe.gno": safeSrc}, []string{gap})
	pol := Policy{Function: "Set", Protected: "val", Owner: "owner"}

	res, err := AnalyzeSnapshot(snap, Options{AuthorizationPolicy: &pol})
	if err != nil {
		t.Fatalf("AnalyzeSnapshot: %v", err)
	}
	wantGapReason := "snapshot coverage gap: " + gap
	wantAuthReason := "target receiverless function unavailable"
	if len(res.Incomplete) != 2 {
		t.Fatalf("expected 2 incomplete entries (1 detector + 1 snapshot gap), got %d: %+v", len(res.Incomplete), res.Incomplete)
	}
	gapCount := 0
	authCount := 0
	for _, inc := range res.Incomplete {
		switch inc.Reason {
		case wantGapReason:
			gapCount++
		case wantAuthReason:
			authCount++
		}
	}
	if gapCount != 1 || authCount != 1 {
		t.Fatalf("expected 1 snapshot gap (%q) and 1 detector incomplete (%q), got gap=%d auth=%d in %+v",
			wantGapReason, wantAuthReason, gapCount, authCount, res.Incomplete)
	}
}

func TestAnalyzeSnapshotRejectsTamperingAndParseErrors(t *testing.T) {
	snap := buildSnapshotFromSource(t, map[string]string{"a.gno": "package a\nfunc F() {}\n"}, nil)

	tampered := snap
	tampered.Files = append([]intake.File(nil), snap.Files...)
	tampered.Files[0].Data = []byte("package a\nfunc Tampered() {}\n")
	if _, err := AnalyzeSnapshot(tampered, Options{}); err == nil {
		t.Fatal("expected tampered snapshot to be rejected")
	}

	badSyntax := buildSnapshotFromSource(t, map[string]string{"bad.gno": "package bad\nfunc Broken(\n"}, nil)
	if _, err := AnalyzeSnapshot(badSyntax, Options{}); err == nil {
		t.Fatal("expected parse error to be returned")
	}

	mixedPkg := buildSnapshotFromSource(t, map[string]string{
		"a.gno": "package a\nfunc F() {}\n",
		"b.gno": "package b\nfunc G() {}\n",
	}, nil)
	if _, err := AnalyzeSnapshot(mixedPkg, Options{}); err == nil || !strings.Contains(err.Error(), "mixed production packages") {
		t.Fatalf("expected mixed production packages error, got %v", err)
	}
}

func TestAnalyzeSnapshotSafeCleanAndDeterministic(t *testing.T) {
	const safeSrc = `package safe

import (
	"chain/banker"
	"chain/runtime"
	"chain/runtime/unsafe"
	"gno.land/p/nt/avl/v0"
)

var (
	owner    address
	balances = avl.NewTree()
)

func Deposit(cur realm, to address, amt int64) {
	if !cur.IsCurrent() || !cur.Previous().IsUserCall() {
		panic("direct user call required")
	}
	_ = unsafe.OriginSend()
	_ = runtime.OriginCaller
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	_ = b
}

func Count() int {
	return balances.Size()
}
`
	snap := buildSnapshotFromSource(t, map[string]string{"safe.gno": safeSrc}, nil)

	first, err := AnalyzeSnapshot(snap, Options{})
	if err != nil {
		t.Fatalf("AnalyzeSnapshot: %v", err)
	}
	if len(first.Findings) != 0 || len(first.Incomplete) != 0 {
		t.Fatalf("expected clean result for safe realm, got %+v", first)
	}

	vulnSnap := buildSnapshotFromSource(t, map[string]string{"vault.gno": multiVulnRealmSrc, "config.gno": multiVulnConfigSrc}, nil)
	pol := Policy{Function: "UpdateConfig", Protected: "configValue", Owner: "owner"}
	baseline, err := AnalyzeSnapshot(vulnSnap, Options{AuthorizationPolicy: &pol})
	if err != nil {
		t.Fatalf("AnalyzeSnapshot baseline: %v", err)
	}
	for i := 0; i < 10; i++ {
		got, err := AnalyzeSnapshot(vulnSnap, Options{AuthorizationPolicy: &pol})
		if err != nil {
			t.Fatalf("iter %d: AnalyzeSnapshot: %v", i, err)
		}
		if !reflect.DeepEqual(got, baseline) {
			t.Fatalf("iter %d: non-deterministic result:\ngot:  %+v\nwant: %+v", i, got, baseline)
		}
	}
}

func TestAnalyzeSnapshotRetainsOverlappingFindingsFromDistinctDetectors(t *testing.T) {
	// Single statement `return unsafe.OriginSend(), balances, banker.NewBanker(...)`
	// triggers unsafe-origin-send, banker-capability-leak, and mutable-pointer-leak
	// with overlapping source spans on the same function/return statement.
	const overlappingSrc = `package overlap

import (
	"chain/banker"
	"chain/runtime/unsafe"
	"gno.land/p/nt/avl/v0"
)

var (
	owner    address
	balances = avl.NewTree()
)

func Overlap(cur realm) (any, *avl.Tree, banker.Banker) {
	return unsafe.OriginSend(), balances, banker.NewBanker(banker.BankerTypeRealmSend, cur)
}

func CheckAdmin(cur realm) {
	if unsafe.OriginCaller() == owner {
		panic("nope")
	}
}
`
	snap := buildSnapshotFromSource(t, map[string]string{"overlap.gno": overlappingSrc}, nil)
	res, err := AnalyzeSnapshot(snap, Options{})
	if err != nil {
		t.Fatalf("AnalyzeSnapshot: %v", err)
	}
	seen := map[string]int{}
	for _, f := range res.Findings {
		seen[f.Detector]++
	}
	for _, det := range []string{
		DetectorUnsafeOriginSend,
		DetectorUnsafeOriginCaller,
		DetectorBankerCapabilityLeak,
		DetectorMutablePointerLeak,
	} {
		if seen[det] != 1 {
			t.Fatalf("expected 1 finding from %q, got %d (all=%+v)", det, seen[det], res.Findings)
		}
	}
}
