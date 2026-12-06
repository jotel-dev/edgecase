package analysis

import (
	"testing"
	"time"

	"github.com/jotel-dev/edgecase/internal/intake"
)

func buildSnapshotFromSource(t *testing.T, files map[string]string, gaps []string) intake.Snapshot {
	t.Helper()
	var intakeFiles []intake.File
	for name, src := range files {
		f, err := intake.NewFile(name, []byte(src))
		if err != nil {
			t.Fatalf("NewFile(%s): %v", name, err)
		}
		intakeFiles = append(intakeFiles, f)
	}
	snap, err := intake.BuildSnapshot(
		intake.OriginDeployed,
		"testnet",
		"onyx-1",
		"https://rpc.example:443",
		100,
		"gno.land/r/demo/shop",
		time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
		intakeFiles,
		gaps,
	)
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	return snap
}

func TestCheckUnsafeOriginSendSnapshot(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		wantHits int
		wantGaps int
	}{
		{
			name: "unguarded_originsend",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm) {
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "guarded_by_is_user_instead_of_is_user_call",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm) {
	if !cur.Previous().IsUser() {
		panic("user only")
	}
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "is_user_call_without_is_current",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm) {
	if !cur.Previous().IsUserCall() {
		panic("direct user call only")
	}
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "is_user_call_before_is_current_not_retroactive",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm) {
	if !cur.Previous().IsUserCall() {
		panic("direct user call only")
	}
	if !cur.IsCurrent() {
		panic("invalid realm")
	}
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "reversed_combined_or_guard_not_accepted",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm) {
	if !cur.Previous().IsUserCall() || !cur.IsCurrent() {
		panic("direct user call only")
	}
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "package_shadowed_panic_is_incomplete",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func panic(_ string) {}
func Buy(cur realm) {
	if !cur.IsCurrent() {
		panic("invalid realm")
	}
	if !cur.Previous().IsUserCall() {
		panic("direct user call only")
	}
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "local_shadowed_panic_is_incomplete",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm) {
	panic := func(_ string) {}
	if !cur.IsCurrent() {
		panic("invalid realm")
	}
	if !cur.Previous().IsUserCall() {
		panic("direct user call only")
	}
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "return_based_guards_safe",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm) {
	if !cur.IsCurrent() {
		return
	}
	if !cur.Previous().IsUserCall() {
		return
	}
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "return_error_based_guards_safe",
			src: `package shop
import (
	"errors"
	"chain/runtime/unsafe"
)
var collected int64
func Buy(cur realm) error {
	if !cur.IsCurrent() {
		return errors.New("invalid realm")
	}
	if !cur.Previous().IsUserCall() {
		return errors.New("direct user call only")
	}
	collected += unsafe.OriginSend().AmountOf("ugnot")
	return nil
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "return_containing_originsend_not_safe_rejection",
			src: `package shop
import "chain/runtime/unsafe"
func Buy(cur realm) int64 {
	if !cur.IsCurrent() {
		return unsafe.OriginSend().AmountOf("ugnot")
	}
	return 0
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "dominating_guard_protects_nested_branch_originsend",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm, pay bool) {
	if !cur.IsCurrent() {
		panic("invalid realm")
	}
	if !cur.Previous().IsUserCall() {
		panic("direct user call only")
	}
	if pay {
		collected += unsafe.OriginSend().AmountOf("ugnot")
	}
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "non_crossing_function_originsend_is_incomplete",
			src: `package shop
import "chain/runtime/unsafe"
func helper() int64 {
	return unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "package_level_initializer_originsend_is_incomplete",
			src: `package shop
import "chain/runtime/unsafe"
var boot = unsafe.OriginSend().AmountOf("ugnot")`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "payment_user_call_fixture_vulnerable",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm) {
	if !cur.Previous().IsUser() {
		panic("user only")
	}
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "payment_user_call_fixture_fixed",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm) {
	if !cur.IsCurrent() {
		panic("invalid realm")
	}
	if !cur.Previous().IsUserCall() {
		panic("direct user call only")
	}
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "aliased_unsafe_import",
			src: `package shop
import u "chain/runtime/unsafe"
var collected int64
func Buy(cur realm) {
	collected += u.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "canonical_is_current_and_is_user_call",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm) {
	if !cur.IsCurrent() {
		panic("invalid realm")
	}
	if !cur.Previous().IsUserCall() {
		panic("direct user call only")
	}
	if unsafe.OriginSend().AmountOf("ugnot") < 100 {
		panic("insufficient")
	}
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "canonical_combined_or_guard",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm) {
	if !cur.IsCurrent() || !cur.Previous().IsUserCall() {
		panic("direct user call only")
	}
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "strict_assert_origin_call_alternative",
			src: `package shop
import (
	"chain/runtime"
	"chain/runtime/unsafe"
)
var collected int64
func Buy(cur realm) {
	runtime.AssertOriginCall()
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "aliased_assert_origin_call",
			src: `package shop
import (
	rt "chain/runtime"
	u "chain/runtime/unsafe"
)
var collected int64
func Buy(cur realm) {
	rt.AssertOriginCall()
	collected += u.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "guard_in_unsupported_helper",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func requireEOA(cur realm) {
	if !cur.IsCurrent() || !cur.Previous().IsUserCall() {
		panic("direct user call only")
	}
}
func Buy(cur realm) {
	requireEOA(cur)
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "originsend_inside_closure",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm) {
	fn := func() {
		collected += unsafe.OriginSend().AmountOf("ugnot")
	}
	fn()
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "branching_control_flow_prevents_dominance",
			src: `package shop
import (
	"chain/runtime"
	"chain/runtime/unsafe"
)
var collected int64
func Buy(cur realm, strict bool) {
	if strict {
		runtime.AssertOriginCall()
	}
	collected += unsafe.OriginSend().AmountOf("ugnot")
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "originsend_inside_branch_without_prior_guard",
			src: `package shop
import "chain/runtime/unsafe"
var collected int64
func Buy(cur realm, pay bool) {
	if pay {
		collected += unsafe.OriginSend().AmountOf("ugnot")
	}
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "ordinary_code_without_originsend",
			src: `package shop
import "chain/runtime/unsafe"
var owner address
func SetOwner(cur realm, next address) {
	if unsafe.OriginCaller() != owner {
		panic("unauthorized")
	}
	owner = next
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "unrelated_package_with_originsend_method",
			src: `package shop
import "gno.land/p/demo/fake"
func Buy(cur realm) {
	_ = fake.OriginSend()
}`,
			wantHits: 0,
			wantGaps: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := buildSnapshotFromSource(t, map[string]string{"shop.gno": tc.src}, nil)
			res, err := CheckUnsafeOriginSendSnapshot(snap)
			if err != nil {
				t.Fatalf("CheckUnsafeOriginSendSnapshot: %v", err)
			}
			if len(res.Findings) != tc.wantHits || len(res.Incomplete) != tc.wantGaps {
				t.Fatalf("got findings=%d incomplete=%d (want %d, %d); res=%+v",
					len(res.Findings), len(res.Incomplete), tc.wantHits, tc.wantGaps, res)
			}
			for _, f := range res.Findings {
				if f.Detector != DetectorUnsafeOriginSend {
					t.Fatalf("expected detector %q, got %q", DetectorUnsafeOriginSend, f.Detector)
				}
				if f.Classification != "Potential" {
					t.Fatalf("expected Potential classification, got %q", f.Classification)
				}
				if f.Function != "Buy" || !f.Start.IsValid() || !f.End.IsValid() {
					t.Fatalf("unexpected finding evidence: %+v", f)
				}
			}
		})
	}
}

func TestCheckUnsafeOriginSendMultipleCallsAndOrdering(t *testing.T) {
	t.Run("two_unguarded_calls_reported_once_each", func(t *testing.T) {
		const src = `package shop
import "chain/runtime/unsafe"
var a, b int64
func Buy(cur realm) {
	a += unsafe.OriginSend().AmountOf("ugnot")
	b += unsafe.OriginSend().AmountOf("ugnot")
}`
		snap := buildSnapshotFromSource(t, map[string]string{"shop.gno": src}, nil)
		res, err := CheckUnsafeOriginSendSnapshot(snap)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != 2 || len(res.Incomplete) != 0 {
			t.Fatalf("expected 2 findings and 0 incomplete, got %+v", res)
		}
		if res.Findings[0].Start.Line == res.Findings[1].Start.Line {
			t.Fatalf("expected distinct source lines for two calls: %+v", res.Findings)
		}
	})

	t.Run("unguarded_call_before_late_guard_still_flagged", func(t *testing.T) {
		const src = `package shop
import (
	"chain/runtime"
	"chain/runtime/unsafe"
)
var a, b int64
func Buy(cur realm) {
	a += unsafe.OriginSend().AmountOf("ugnot")
	runtime.AssertOriginCall()
	b += unsafe.OriginSend().AmountOf("ugnot")
}`
		snap := buildSnapshotFromSource(t, map[string]string{"shop.gno": src}, nil)
		res, err := CheckUnsafeOriginSendSnapshot(snap)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != 1 || res.Findings[0].Start.Line != 8 {
			t.Fatalf("expected 1 finding on line 8 only, got %+v", res)
		}
	})
}

func TestCheckUnsafeOriginSendSnapshotIntegrityAndCoverageGaps(t *testing.T) {
	const src = `package shop
import "chain/runtime/unsafe"
func Buy(cur realm) {
	_ = unsafe.OriginSend()
}`
	snap := buildSnapshotFromSource(t, map[string]string{"shop.gno": src}, []string{"unresolved external import: gno.land/p/nt/ufmt/v0"})

	res, err := CheckUnsafeOriginSendSnapshot(snap)
	if err != nil {
		t.Fatalf("CheckUnsafeOriginSendSnapshot: %v", err)
	}
	if len(res.Findings) != 1 || len(res.Incomplete) != 1 {
		t.Fatalf("expected 1 finding and 1 propagated snapshot gap, got %+v", res)
	}

	tampered := snap
	tampered.Files = append([]intake.File(nil), snap.Files...)
	tampered.Files[0].Data = []byte("package shop\n")
	if _, err := CheckUnsafeOriginSendSnapshot(tampered); err == nil {
		t.Fatal("expected tampered snapshot to be rejected")
	}
}
