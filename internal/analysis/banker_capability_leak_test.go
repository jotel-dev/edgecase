package analysis

import (
	"testing"

	"github.com/jotel-dev/edgecase/internal/intake"
)

func TestCheckBankerCapabilityLeakSnapshot(t *testing.T) {
	cases := []struct {
		name     string
		src      string
		wantHits int
		wantGaps int
	}{
		{
			name: "exported_func_returning_realm_send_direct",
			src: `package treasury
import "chain/banker"
func GetBanker(cur realm) banker.Banker {
	return banker.NewBanker(banker.BankerTypeRealmSend, cur)
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "exported_func_returning_realm_send_via_local_alias",
			src: `package treasury
import "chain/banker"
func GetBanker(cur realm) banker.Banker {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	alias := b
	return alias
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "exported_func_returning_realm_issue",
			src: `package token
import "chain/banker"
func GetIssuer(cur realm) banker.Banker {
	return banker.NewBanker(banker.BankerTypeRealmIssue, cur)
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "exported_pkg_var_initialized_with_realm_send",
			src: `package treasury
import "chain/banker"
var ExposedBanker banker.Banker
func InitBanker(cur realm) {
	ExposedBanker = banker.NewBanker(banker.BankerTypeRealmSend, cur)
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "privileged_banker_passed_to_caller_callback",
			src: `package treasury
import "chain/banker"
func WithBanker(cur realm, cb func(banker.Banker)) {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	cb(b)
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "aliased_banker_import_detected",
			src: `package treasury
import bk "chain/banker"
func GetBanker(cur realm) bk.Banker {
	return bk.NewBanker(bk.BankerTypeRealmSend, cur)
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "readonly_banker_returned_from_exported_func_safe",
			src: `package treasury
import "chain/banker"
func GetReader() banker.Banker {
	return banker.NewReadonlyBanker()
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "local_ephemeral_banker_use_safe",
			src: `package wugnot
import (
	"chain"
	"chain/banker"
)
func Withdraw(cur realm, to address, amount int64) {
	stdBanker := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	stdBanker.SendCoins(cur.Address(), to, chain.Coins{{"ugnot", amount}})
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "chained_ephemeral_banker_use_safe",
			src: `package commondao
import (
	"chain"
	"chain/banker"
)
func Spend(sub realm, to address, amt int64) {
	banker.NewBanker(banker.BankerTypeRealmSend, sub).SendCoins(sub.Address(), to, chain.NewCoins(chain.NewCoin("ugnot", amt)))
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "unexported_unexposed_banker_var_safe",
			src: `package treasury
import (
	"chain"
	"chain/banker"
)
var saved banker.Banker
func Init(cur realm) {
	saved = banker.NewBanker(banker.BankerTypeRealmSend, cur)
}
func Spend(cur realm, to address, amt int64) {
	saved.SendCoins(cur.Address(), to, chain.NewCoins(chain.NewCoin("ugnot", amt)))
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "unexported_banker_var_exposed_via_exported_getter",
			src: `package treasury
import "chain/banker"
var saved banker.Banker
func Init(cur realm) {
	saved = banker.NewBanker(banker.BankerTypeRealmSend, cur)
}
func GetSaved() banker.Banker {
	return saved
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "origin_send_banker_excluded",
			src: `package shop
import "chain/banker"
func GetOriginBanker(cur realm) banker.Banker {
	return banker.NewBanker(banker.BankerTypeOriginSend, cur)
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "external_package_delegation_is_incomplete",
			src: `package treasury
import (
	"chain/banker"
	t "gno.land/p/nt/treasury/v0"
)
func Init(cur realm) {
	_, _ = t.NewCoinsBankerWithOwner(cur.Address(), banker.NewBanker(banker.BankerTypeRealmSend, cur))
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "external_realm_delegation_is_incomplete",
			src: `package bankera
import (
	"chain/banker"
	"gno.land/r/test/bankerb"
)
func GiveBankerToB(cur realm) {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	bankerb.Receive(cross(cur), b)
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "complex_struct_literal_escape_is_incomplete",
			src: `package treasury
import "chain/banker"
type Holder struct {
	b banker.Banker
}
func NewHolder(cur realm) Holder {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	return Holder{b: b}
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "complex_map_assignment_escape_is_incomplete",
			src: `package treasury
import "chain/banker"
var holders = map[string]banker.Banker{}
func Store(cur realm, k string) {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	holders[k] = b
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "dot_imported_banker_is_incomplete",
			src: `package treasury
import . "chain/banker"
func GetBanker(cur realm) Banker {
	return NewBanker(BankerTypeRealmSend, cur)
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "shadowed_banker_is_incomplete",
			src: `package treasury
import "chain/banker"
func GetBanker(cur realm) any {
	banker := struct{ NewBanker func(int, realm) any }{ NewBanker: func(_ int, _ realm) any { return nil } }
	return banker.NewBanker(0, cur)
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "reassigned_local_alias_to_readonly_is_safe",
			src: `package treasury
import "chain/banker"
func GetReader(cur realm) banker.Banker {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	b = banker.NewReadonlyBanker()
	return b
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "reassigned_local_var_to_non_privileged_is_safe",
			src: `package treasury
import "chain/banker"
func GetOrigin(cur realm) banker.Banker {
	var b = banker.NewBanker(banker.BankerTypeRealmSend, cur)
	b = banker.NewBanker(banker.BankerTypeOriginSend, cur)
	return b
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "local_var_shadows_exported_pkg_var_without_leaking_pkg_var",
			src: `package treasury
import (
	"chain"
	"chain/banker"
)
var ExposedBanker banker.Banker
func UseLocal(cur realm, to address, amt int64) {
	var ExposedBanker banker.Banker
	ExposedBanker = banker.NewBanker(banker.BankerTypeRealmSend, cur)
	ExposedBanker.SendCoins(cur.Address(), to, chain.NewCoins(chain.NewCoin("ugnot", amt)))
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "local_short_decl_shadows_unexported_privileged_pkg_var",
			src: `package treasury
import "chain/banker"
var saved banker.Banker
func Init(cur realm) {
	saved = banker.NewBanker(banker.BankerTypeRealmSend, cur)
}
func GetLocalReader() banker.Banker {
	saved := banker.NewReadonlyBanker()
	return saved
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "branch_assigned_local_returned_outside_is_incomplete",
			src: `package treasury
import "chain/banker"
func MaybeGetBanker(cur realm, cond bool) banker.Banker {
	var b banker.Banker
	if cond {
		b = banker.NewBanker(banker.BankerTypeRealmSend, cur)
	}
	return b
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "branch_invalidated_local_returned_outside_is_incomplete",
			src: `package treasury
import "chain/banker"
func MaybeGetBanker(cur realm, cond bool) banker.Banker {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	if cond {
		b = banker.NewReadonlyBanker()
	}
	return b
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "named_function_type_callback_detected",
			src: `package treasury
import "chain/banker"
type BankerHandler func(banker.Banker)
func WithHandler(cur realm, h BankerHandler) {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	h(b)
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "indirect_callback_via_interface_is_incomplete",
			src: `package treasury
import "chain/banker"
type Handler interface {
	Handle(banker.Banker)
}
func WithHandler(cur realm, h Handler) {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	h.Handle(b)
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "nested_block_shadowing_restores_exported_pkg_var",
			src: `package treasury
import "chain/banker"
var ExposedBanker banker.Banker
func Init(cur realm) {
	{
		var ExposedBanker banker.Banker
		ExposedBanker = banker.NewReadonlyBanker()
		_ = ExposedBanker
	}
	ExposedBanker = banker.NewBanker(banker.BankerTypeRealmSend, cur)
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "nested_block_shadowing_restores_unexported_pkg_var_with_exported_getter",
			src: `package treasury
import "chain/banker"
var saved banker.Banker
func Init(cur realm) {
	{
		saved := banker.NewReadonlyBanker()
		_ = saved
	}
	saved = banker.NewBanker(banker.BankerTypeRealmSend, cur)
}
func GetSaved() banker.Banker {
	return saved
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "multiple_nested_blocks_shadowing_same_identifier",
			src: `package treasury
import "chain/banker"
func GetBanker(cur realm) banker.Banker {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	{
		b := banker.NewReadonlyBanker()
		{
			b := banker.NewBanker(banker.BankerTypeOriginSend, cur)
			_ = b
		}
		_ = b
	}
	return b
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "branch_local_decl_does_not_shadow_pkg_var_after_branch",
			src: `package treasury
import "chain/banker"
var ExposedBanker banker.Banker
func Init(cur realm, cond bool) {
	if cond {
		ExposedBanker := banker.NewReadonlyBanker()
		_ = ExposedBanker
	}
	ExposedBanker = banker.NewBanker(banker.BankerTypeRealmSend, cur)
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "exported_func_returns_privileged_banker_directly_in_if_branch",
			src: `package treasury
import "chain/banker"
func GetBanker(cur realm, cond bool) banker.Banker {
	if cond {
		return banker.NewBanker(banker.BankerTypeRealmSend, cur)
	}
	return banker.NewReadonlyBanker()
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "exported_func_returns_privileged_banker_alias_in_nested_branch",
			src: `package treasury
import "chain/banker"
func GetIssuer(cur realm, a, b bool) banker.Banker {
	if a {
		if b {
			issuer := banker.NewBanker(banker.BankerTypeRealmIssue, cur)
			return issuer
		}
	}
	return banker.NewReadonlyBanker()
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "privileged_local_reassigned_to_readonly_inside_branch_and_returned",
			src: `package treasury
import "chain/banker"
func GetReader(cur realm, cond bool) banker.Banker {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	if cond {
		b = banker.NewReadonlyBanker()
		return b
	}
	return banker.NewReadonlyBanker()
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "if_else_only_one_branch_exposes_privileged_banker",
			src: `package treasury
import "chain/banker"
func GetBanker(cur realm, cond bool) banker.Banker {
	if cond {
		return banker.NewBanker(banker.BankerTypeRealmSend, cur)
	} else {
		return banker.NewReadonlyBanker()
	}
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "nested_branches_with_independent_local_variables",
			src: `package treasury
import (
	"chain"
	"chain/banker"
)
func Run(cur realm, c1, c2 bool, to address, amt int64) banker.Banker {
	if c1 {
		a := banker.NewReadonlyBanker()
		if c2 {
			b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
			b.SendCoins(cur.Address(), to, chain.NewCoins(chain.NewCoin("ugnot", amt)))
		}
		return a
	}
	return banker.NewReadonlyBanker()
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "branch_local_var_does_not_escape_scope_to_outer_readonly",
			src: `package treasury
import (
	"chain"
	"chain/banker"
)
func GetReader(cur realm, cond bool, to address, amt int64) banker.Banker {
	b := banker.NewReadonlyBanker()
	if cond {
		b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
		b.SendCoins(cur.Address(), to, chain.NewCoins(chain.NewCoin("ugnot", amt)))
	}
	return b
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "branch_overwrite_else_assigned_to_exported_pkg_var_is_incomplete",
			src: `package treasury
import "chain/banker"
var ExposedBanker banker.Banker
func Init(cur realm, cond bool) {
	b := banker.NewReadonlyBanker()
	if cond {
		b = banker.NewBanker(banker.BankerTypeRealmSend, cur)
	} else {
		b = banker.NewReadonlyBanker()
	}
	ExposedBanker = b
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "branch_overwrite_if_assigned_to_exported_pkg_var_is_incomplete",
			src: `package treasury
import "chain/banker"
var ExposedBanker banker.Banker
func Init(cur realm, cond bool) {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	if cond {
		b = banker.NewReadonlyBanker()
	}
	ExposedBanker = b
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "branch_uncertain_assigned_to_unexported_pkg_var_returned_by_getter_is_incomplete",
			src: `package treasury
import "chain/banker"
var saved banker.Banker
func Init(cur realm, cond bool) {
	b := banker.NewReadonlyBanker()
	if cond {
		b = banker.NewBanker(banker.BankerTypeRealmSend, cur)
	}
	saved = b
}
func GetSaved() banker.Banker {
	return saved
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "nested_block_shadows_banker_import_without_hiding_later_pkg_var_exposure",
			src: `package treasury
import "chain/banker"
var ExposedBanker banker.Banker
func Init(cur realm) {
	{
		banker := 1
		_ = banker
	}
	ExposedBanker = banker.NewBanker(banker.BankerTypeRealmSend, cur)
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "parenthesized_privileged_banker_construction_detected",
			src: `package treasury
import "chain/banker"
func GetBanker(cur realm) banker.Banker {
	b := (banker.NewBanker((banker.BankerTypeRealmSend), cur))
	return (b)
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "type_assertion_privileged_banker_detected",
			src: `package treasury
import "chain/banker"
func GetBanker(cur realm) banker.Banker {
	var x any = banker.NewBanker(banker.BankerTypeRealmSend, cur)
	b := x.(banker.Banker)
	return b
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "type_switch_privileged_banker_detected",
			src: `package treasury
import "chain/banker"
func GetIssuer(cur realm) banker.Banker {
	var x any = banker.NewBanker(banker.BankerTypeRealmIssue, cur)
	switch b := x.(type) {
	case banker.Banker:
		return b
	}
	return nil
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "loop_carried_privileged_banker_is_incomplete",
			src: `package treasury
import "chain/banker"
func LoopLeak(cur realm) banker.Banker {
	b := banker.NewReadonlyBanker()
	for i := 0; i < 2; i++ {
		if i == 1 {
			return b
		}
		b = banker.NewBanker(banker.BankerTypeRealmSend, cur)
	}
	return nil
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "safe_loop_ephemeral_banker_no_false_positive",
			src: `package treasury
import (
	"chain"
	"chain/banker"
)
func SendAll(cur realm, addrs []address, amt int64) {
	for _, to := range addrs {
		b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
		b.SendCoins(cur.Address(), to, chain.NewCoins(chain.NewCoin("ugnot", amt)))
	}
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "labeled_privileged_banker_decl_and_return_detected",
			src: `package treasury
import "chain/banker"
func GetBanker(cur realm) banker.Banker {
lbl:
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	return b
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "labeled_exported_pkg_var_assignment_detected",
			src: `package treasury
import "chain/banker"
var ExposedBanker banker.Banker
func Init(cur realm) {
lbl:
	ExposedBanker = banker.NewBanker(banker.BankerTypeRealmSend, cur)
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "goto_with_privileged_banker_is_incomplete",
			src: `package treasury
import (
	"chain"
	"chain/banker"
)
func JumpFlow(cur realm, skip bool, to address, amt int64) {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	if skip {
		goto done
	}
	b.SendCoins(cur.Address(), to, chain.NewCoins(chain.NewCoin("ugnot", amt)))
done:
	_ = b
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "banker_method_call_argument_callback_escape_detected",
			src: `package treasury
import (
	"chain"
	"chain/banker"
)
func SpendWithHook(cur realm, cb func(banker.Banker) address, amt int64) {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	b.SendCoins(cur.Address(), cb(b), chain.NewCoins(chain.NewCoin("ugnot", amt)))
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "banker_method_call_argument_helper_escape_is_incomplete",
			src: `package treasury
import (
	"chain"
	"chain/banker"
)
func pickRecipient(b banker.Banker) address {
	return address("")
}
func SpendWithHelper(cur realm, amt int64) {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	b.SendCoins(cur.Address(), pickRecipient(b), chain.NewCoins(chain.NewCoin("ugnot", amt)))
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "callback_param_shadowed_in_nested_block_is_incomplete_not_potential",
			src: `package treasury
import "chain/banker"
func ShadowedInBlock(cur realm, cb func(banker.Banker)) {
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	{
		cb := func(x banker.Banker) {}
		cb(b)
	}
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "callback_param_reassigned_to_local_func_is_incomplete_not_potential",
			src: `package treasury
import "chain/banker"
func localNoop(x banker.Banker) {}
func ReassignedCallback(cur realm, cb func(banker.Banker)) {
	cb = localNoop
	b := banker.NewBanker(banker.BankerTypeRealmSend, cur)
	cb(b)
}`,
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "named_result_privileged_bare_return_detected",
			src: `package treasury
import "chain/banker"
func GetNamed(cur realm) (res banker.Banker) {
	res = banker.NewBanker(banker.BankerTypeRealmSend, cur)
	return
}`,
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "named_result_readonly_bare_return_safe",
			src: `package treasury
import "chain/banker"
func GetNamedReader() (res banker.Banker) {
	res = banker.NewReadonlyBanker()
	return
}`,
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "named_result_branch_uncertain_bare_return_is_incomplete",
			src: `package treasury
import "chain/banker"
func MaybeNamed(cur realm, cond bool) (res banker.Banker) {
	res = banker.NewReadonlyBanker()
	if cond {
		res = banker.NewBanker(banker.BankerTypeRealmSend, cur)
	}
	return
}`,
			wantHits: 0,
			wantGaps: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := buildSnapshotFromSource(t, map[string]string{"treasury.gno": tc.src}, nil)
			res, err := CheckBankerCapabilityLeakSnapshot(snap)
			if err != nil {
				t.Fatalf("CheckBankerCapabilityLeakSnapshot: %v", err)
			}
			if len(res.Findings) != tc.wantHits || len(res.Incomplete) != tc.wantGaps {
				t.Fatalf("got findings=%d incomplete=%d (want %d, %d); res=%+v",
					len(res.Findings), len(res.Incomplete), tc.wantHits, tc.wantGaps, res)
			}
			for _, f := range res.Findings {
				if f.Detector != DetectorBankerCapabilityLeak {
					t.Fatalf("expected detector %q, got %q", DetectorBankerCapabilityLeak, f.Detector)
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

func TestCheckBankerCapabilityLeakSnapshotIntegrityAndCoverageGaps(t *testing.T) {
	const src = `package treasury
import "chain/banker"
func GetBanker(cur realm) banker.Banker {
	return banker.NewBanker(banker.BankerTypeRealmSend, cur)
}`
	snap := buildSnapshotFromSource(t, map[string]string{"treasury.gno": src}, []string{"unresolved external import: gno.land/p/nt/treasury/v0"})

	res, err := CheckBankerCapabilityLeakSnapshot(snap)
	if err != nil {
		t.Fatalf("CheckBankerCapabilityLeakSnapshot: %v", err)
	}
	if len(res.Findings) != 1 || len(res.Incomplete) != 1 {
		t.Fatalf("expected 1 finding and 1 propagated snapshot gap, got %+v", res)
	}

	tampered := snap
	tampered.Files = append([]intake.File(nil), snap.Files...)
	tampered.Files[0].Data = []byte("package treasury\n")
	if _, err := CheckBankerCapabilityLeakSnapshot(tampered); err == nil {
		t.Fatal("expected tampered snapshot to be rejected")
	}
}
