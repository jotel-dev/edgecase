package analysis

import (
	"testing"

	"github.com/jotel-dev/edgecase/internal/intake"
)

func TestCheckUnsafeOriginCallerSnapshot(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		wantHits int
		wantGaps int
	}{
		{
			name: "origin_caller_auth_fixture_vulnerable",
			src: `package admin
import "chain/runtime/unsafe"
var owner = address("g1qz8e0fz3y0pl9y4dq9d7c5dwnyu6qf04hs7z0a")
var paused bool
func SetPaused(cur realm, next bool) {
	if unsafe.OriginCaller() != owner {
		panic("owner only")
	}
	paused = next
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "origin_caller_auth_fixture_fixed",
			src: `package admin
var owner = address("g1qz8e0fz3y0pl9y4dq9d7c5dwnyu6qf04hs7z0a")
var paused bool
func SetPaused(cur realm, next bool) {
	if !cur.IsCurrent() {
		panic("invalid realm")
	}
	if cur.Previous().Address() != owner {
		panic("owner only")
	}
	paused = next
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "direct_equality_comparison_without_guard",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
func AdminAction(cur realm) bool {
	return unsafe.OriginCaller() == owner
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "local_variable_alias_comparison_without_guard",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
var paused bool
func SetPaused(cur realm, next bool) {
	caller := unsafe.OriginCaller()
	if caller != owner {
		panic("owner only")
	}
	paused = next
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "aliased_unsafe_import",
			src: `package admin
import u "chain/runtime/unsafe"
var owner address
var paused bool
func SetPaused(cur realm, next bool) {
	if u.OriginCaller() != owner {
		panic("owner only")
	}
	paused = next
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "assert_origin_call_guard_safe",
			src: `package admin
import (
	rt "chain/runtime"
	u "chain/runtime/unsafe"
)
var owner address
var paused bool
func SetPaused(cur realm, next bool) {
	rt.AssertOriginCall()
	if u.OriginCaller() != owner {
		panic("owner only")
	}
	paused = next
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "separate_is_current_and_is_user_call_safe",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
var paused bool
func SetPaused(cur realm, next bool) {
	if !cur.IsCurrent() {
		panic("invalid realm")
	}
	if !cur.Previous().IsUserCall() {
		panic("direct user call required")
	}
	if unsafe.OriginCaller() != owner {
		panic("owner only")
	}
	paused = next
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "combined_is_current_and_is_user_call_safe",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
var paused bool
func SetPaused(cur realm, next bool) {
	if !cur.IsCurrent() || !cur.Previous().IsUserCall() {
		panic("direct user call required")
	}
	if unsafe.OriginCaller() != owner {
		panic("owner only")
	}
	paused = next
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "return_bare_guard_is_incomplete",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
var paused bool
func SetPaused(cur realm, next bool) {
	if !cur.IsCurrent() {
		return
	}
	if !cur.Previous().IsUserCall() {
		return
	}
	if unsafe.OriginCaller() != owner {
		panic("owner only")
	}
	paused = next
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "return_true_guard_is_incomplete",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
func IsAuthorized(cur realm) bool {
	if !cur.IsCurrent() {
		return true
	}
	if !cur.Previous().IsUserCall() {
		panic("direct user call required")
	}
	return unsafe.OriginCaller() == owner
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "return_false_guard_is_incomplete",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
func IsAuthorized(cur realm) bool {
	if !cur.IsCurrent() {
		return false
	}
	if !cur.Previous().IsUserCall() {
		panic("direct user call required")
	}
	return unsafe.OriginCaller() == owner
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "reversed_guard_order_is_incomplete",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
var paused bool
func SetPaused(cur realm, next bool) {
	if !cur.Previous().IsUserCall() {
		panic("direct user call required")
	}
	if !cur.IsCurrent() {
		panic("invalid realm")
	}
	if unsafe.OriginCaller() != owner {
		panic("owner only")
	}
	paused = next
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "is_user_used_instead_of_is_user_call",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
var paused bool
func SetPaused(cur realm, next bool) {
	if !cur.IsCurrent() {
		panic("invalid realm")
	}
	if !cur.Previous().IsUser() {
		panic("user required")
	}
	if unsafe.OriginCaller() != owner {
		panic("owner only")
	}
	paused = next
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "is_current_alone_still_potential",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
var paused bool
func SetPaused(cur realm, next bool) {
	if !cur.IsCurrent() {
		panic("invalid realm")
	}
	if unsafe.OriginCaller() != owner {
		panic("owner only")
	}
	paused = next
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "blank_realm_param_crossing_function_flagged",
			src: `package ghverify
import "chain/runtime/unsafe"
var ownerAddress address
func SetOwner(_ realm, owner address) {
	if ownerAddress != unsafe.OriginCaller() {
		panic("only the owner can set a new owner")
	}
	ownerAddress = owner
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "blank_realm_param_with_assert_origin_call_safe",
			src: `package ghverify
import (
	"chain/runtime"
	"chain/runtime/unsafe"
)
var ownerAddress address
func SetOwner(_ realm, owner address) {
	runtime.AssertOriginCall()
	if ownerAddress != unsafe.OriginCaller() {
		panic("only the owner can set a new owner")
	}
	ownerAddress = owner
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "panic_shadowed_is_incomplete",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
var paused bool
func panic(_ string) {}
func SetPaused(cur realm, next bool) {
	if !cur.IsCurrent() || !cur.Previous().IsUserCall() {
		panic("direct user call required")
	}
	if unsafe.OriginCaller() != owner {
		panic("owner only")
	}
	paused = next
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "realm_shadowed_is_incomplete",
			src: `package admin
import "chain/runtime/unsafe"
type realm struct{}
var owner address
func SetPaused(cur realm, next bool) {
	if unsafe.OriginCaller() != owner {
		return
	}
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "runtime_shadowed_disables_assert_origin_call",
			src: `package admin
import (
	"chain/runtime"
	"chain/runtime/unsafe"
)
var owner address
func SetPaused(cur realm, next bool) {
	runtime := struct{ AssertOriginCall func() }{ AssertOriginCall: func() {} }
	runtime.AssertOriginCall()
	if unsafe.OriginCaller() != owner {
		panic("owner only")
	}
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "unsafe_shadowed_is_incomplete",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
func SetPaused(cur realm, next bool) {
	unsafe := struct{ OriginCaller func() address }{ OriginCaller: func() address { return "" } }
	if unsafe.OriginCaller() != owner {
		panic("owner only")
	}
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "empty_address_sanity_checks_ignored",
			src: `package admin
import "chain/runtime/unsafe"
func Ping(cur realm) {
	if unsafe.OriginCaller() == "" {
		panic("empty")
	}
	if unsafe.OriginCaller() == address("") {
		panic("empty")
	}
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "benign_event_and_logging_usage_ignored",
			src: `package admin
import (
	"chain"
	"chain/runtime/unsafe"
)
func Request(cur realm, handle string) {
	gnoAddr := string(unsafe.OriginCaller())
	println(unsafe.OriginCaller())
	chain.Emit("verification_requested", "from", gnoAddr, "handle", handle)
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "helper_mediated_authorization_is_incomplete",
			src: `package admin
import "chain/runtime/unsafe"
func requireOwner(addr address) {}
func SetPaused(cur realm, next bool) {
	requireOwner(unsafe.OriginCaller())
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "closure_usage_is_incomplete",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
func SetPaused(cur realm) func() bool {
	return func() bool {
		return unsafe.OriginCaller() == owner
	}
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "branch_usage_without_dominating_guard_is_incomplete",
			src: `package admin
import (
	"chain/runtime"
	"chain/runtime/unsafe"
)
var owner address
func SetPaused(cur realm, strict bool) {
	if strict {
		runtime.AssertOriginCall()
	}
	if unsafe.OriginCaller() != owner {
		panic("owner only")
	}
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "loop_usage_without_dominating_guard_is_incomplete",
			src: `package admin
import "chain/runtime/unsafe"
var owners []address
func CheckAny(cur realm) bool {
	for _, o := range owners {
		if unsafe.OriginCaller() == o {
			return true
		}
	}
	return false
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "package_level_initializer_is_incomplete",
			src: `package admin
import "chain/runtime/unsafe"
var bootCaller = unsafe.OriginCaller()`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "non_crossing_function_is_incomplete",
			src: `package admin
import "chain/runtime/unsafe"
var owner address
func isOwner() bool {
	return unsafe.OriginCaller() == owner
}`,
			wantHits: 0,
			wantGaps: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := buildSnapshotFromSource(t, map[string]string{"admin.gno": tc.src}, nil)
			res, err := CheckUnsafeOriginCallerSnapshot(snap)
			if err != nil {
				t.Fatalf("CheckUnsafeOriginCallerSnapshot: %v", err)
			}
			if len(res.Findings) != tc.wantHits || len(res.Incomplete) != tc.wantGaps {
				t.Fatalf("got findings=%d incomplete=%d (want %d, %d); res=%+v",
					len(res.Findings), len(res.Incomplete), tc.wantHits, tc.wantGaps, res)
			}
			for _, f := range res.Findings {
				if f.Detector != DetectorUnsafeOriginCaller {
					t.Fatalf("expected detector %q, got %q", DetectorUnsafeOriginCaller, f.Detector)
				}
				if f.Classification != "Potential" {
					t.Fatalf("expected Potential classification, got %q", f.Classification)
				}
				if !f.Start.IsValid() || !f.End.IsValid() {
					t.Fatalf("expected valid source span, got %+v", f)
				}
			}
		})
	}
}

func TestCheckUnsafeOriginCallerSnapshotIntegrityAndCoverageGaps(t *testing.T) {
	const src = `package admin
import "chain/runtime/unsafe"
var owner address
func SetPaused(cur realm) {
	if unsafe.OriginCaller() != owner {
		panic("owner only")
	}
}`
	snap := buildSnapshotFromSource(t, map[string]string{"admin.gno": src}, []string{"unresolved external import: gno.land/p/nt/ufmt/v0"})

	res, err := CheckUnsafeOriginCallerSnapshot(snap)
	if err != nil {
		t.Fatalf("CheckUnsafeOriginCallerSnapshot: %v", err)
	}
	if len(res.Findings) != 1 || len(res.Incomplete) != 1 {
		t.Fatalf("expected 1 finding and 1 propagated snapshot gap, got %+v", res)
	}

	tampered := snap
	tampered.Files = append([]intake.File(nil), snap.Files...)
	tampered.Files[0].Data = []byte("package admin\n")
	if _, err := CheckUnsafeOriginCallerSnapshot(tampered); err == nil {
		t.Fatal("expected tampered snapshot to be rejected")
	}
}
