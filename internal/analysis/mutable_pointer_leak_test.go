package analysis

import (
	"testing"

	"github.com/jotel-dev/edgecase/internal/intake"
)

func TestCheckMutablePointerLeakSnapshot(t *testing.T) {
	cases := []struct {
		name     string
		files    map[string]string
		wantHits int
		wantGaps int
	}{
		{
			name: "exported_pkg_var_pointer_with_local_mutator",
			files: map[string]string{
				"vault.gno": `package vault
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
var AdminAccount = &Account{Balance: 100}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "exported_getter_returning_persistent_state_with_mutator",
			files: map[string]string{
				"vault.gno": `package vault
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
var adminAccount = &Account{Balance: 100}
func GetAdmin() *Account {
	return adminAccount
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "exported_getter_returning_address_of_value_pkg_var_with_mutator",
			files: map[string]string{
				"vault.gno": `package vault
type Account struct {
	Balance int
}
func (a *Account) Inc() {
	a.Balance++
}
var adminAccount = Account{Balance: 100}
func GetAdmin() *Account {
	return &adminAccount
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "exported_getter_returning_avl_tree_pointer",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
var balances = avl.NewTree()
func GetBalances() *avl.Tree {
	return balances
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "exported_getter_returning_address_of_avl_tree_value",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
var tree avl.Tree
func GetTree() *avl.Tree {
	return &tree
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "exported_getter_returning_avl_itree_interface",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
var balances avl.ITree = avl.NewTree()
func GetBalances() avl.ITree {
	return balances
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "exported_getter_returning_bptree_pointer",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/bptree/v0"
var balances = bptree.NewBPTree32()
func GetBalances() *bptree.BPTree {
	return balances
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "exported_getter_returning_bptree_itree_interface",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/bptree/v0"
var balances bptree.ITree = bptree.NewBPTree32()
func GetBalances() bptree.ITree {
	return balances
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "nested_exported_mutable_field_container",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
type Container struct {
	Items *avl.Tree
	Label string
}
type Outer struct {
	Inner *Container
}
var root = &Outer{Inner: &Container{Items: avl.NewTree(), Label: "box"}}
func GetRoot() *Outer {
	return root
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "embedded_mutable_avl_tree_field",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
type Registry struct {
	*avl.Tree
	Name string
}
var reg = &Registry{Tree: avl.NewTree(), Name: "main"}
func GetRegistry() *Registry {
	return reg
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "self_referential_cyclic_struct_terminates_safely",
			files: map[string]string{
				"node.gno": `package node
type Node struct {
	Next  *Node
	Value int
}
var head = &Node{Value: 1}
func GetHead() *Node {
	return head
}`,
			},
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "pointer_bearing_slice_exposing_mutable_accounts",
			files: map[string]string{
				"vault.gno": `package vault
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
var accounts []*Account
func GetAccounts() []*Account {
	return accounts
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "pointer_bearing_map_exposing_avl_trees",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
var trees = map[string]*avl.Tree{}
func GetTrees() map[string]*avl.Tree {
	return trees
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "scalar_slice_and_map_safe_control",
			files: map[string]string{
				"store.gno": `package store
var PublicScores = map[string]int{}
var ids = []int{1, 2, 3}
func GetIDs() []int {
	return ids
}`,
			},
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "fresh_allocation_no_persistent_alias_safe_control",
			files: map[string]string{
				"vault.gno": `package vault
import "gno.land/p/nt/avl/v0"
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
func NewAccount(initial int) *Account {
	return &Account{Balance: initial}
}
func NewEmptyTree() *avl.Tree {
	return avl.NewTree()
}`,
			},
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "fresh_outer_allocation_wrapping_persistent_mutable_state",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
type Container struct {
	Items *avl.Tree
	Label string
}
var store = avl.NewTree()
func ViewContainer() *Container {
	return &Container{Items: store, Label: "live"}
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "fresh_outer_value_struct_wrapping_persistent_mutable_state",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
type Container struct {
	Items *avl.Tree
	Label string
}
var store = avl.NewTree()
func ViewContainerVal() Container {
	return Container{Items: store, Label: "live"}
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "plain_scalar_only_struct_safe_control",
			files: map[string]string{
				"vault.gno": `package vault
type Vault struct {
	Balance int
	Owner   string
}
var PublicVault = &Vault{Balance: 10, Owner: "alice"}
func GetVault() *Vault {
	return PublicVault
}`,
			},
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "readonly_pure_getter_methods_safe_control",
			files: map[string]string{
				"vault.gno": `package vault
import "gno.land/p/nt/avl/v0"
type ReadOnlyVault struct {
	balance int
	tree    *avl.Tree
}
func (v *ReadOnlyVault) Balance() int {
	return v.balance
}
func (v *ReadOnlyVault) Count() int {
	return v.tree.Size()
}
func (v *ReadOnlyVault) BalanceOf(key string) (int, bool) {
	val, ok := v.tree.Get(key).(int)
	return val, ok
}
var inst = &ReadOnlyVault{balance: 10, tree: avl.NewTree()}
func GetReadOnlyVault() *ReadOnlyVault {
	return inst
}`,
			},
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "value_copy_of_struct_with_ptr_mutator_safe_control",
			files: map[string]string{
				"vault.gno": `package vault
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
var adminAccount = Account{Balance: 100}
func GetAccountCopy() Account {
	return adminAccount
}`,
			},
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "aliased_avl_and_bptree_imports_detected",
			files: map[string]string{
				"store.gno": `package store
import (
	myavl "gno.land/p/nt/avl/v0"
	bp "gno.land/p/nt/bptree/v0"
)
var t1 = myavl.NewTree()
var t2 = bp.NewBPTree32()
func GetT1() *myavl.Tree {
	return t1
}
func GetT2() *bp.BPTree {
	return t2
}`,
			},
			wantHits: 2,
			wantGaps: 0,
		},
		{
			name: "branches_and_local_aliases",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
var store = avl.NewTree()
func MaybeGetStore(cond bool) *avl.Tree {
	t := avl.NewTree()
	if cond {
		t = store
	}
	return t
}`,
			},
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "parenthesized_and_type_asserted_persistent_alias",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
var store any = avl.NewTree()
func GetStore() *avl.Tree {
	t := (store).(*avl.Tree)
	return (t)
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "named_result_bare_return_leaks_persistent_state",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
var store = avl.NewTree()
func GetNamed() (res *avl.Tree) {
	res = store
	return
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "unknown_p_package_type_produces_incomplete",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/demo/custom/v0"
var s *custom.Ledger
func GetLedger() *custom.Ledger {
	return s
}`,
			},
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "unresolved_helper_chain_produces_incomplete",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
var store = avl.NewTree()
func internalGet() *avl.Tree {
	return store
}
func GetStore() *avl.Tree {
	return internalGet()
}`,
			},
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "cross_file_type_mutator_and_getter_detected",
			files: map[string]string{
				"types.gno": `package vault
type Account struct {
	Balance int
}
func (a *Account) setBalanceInternal(v int) {
	a.Balance = v
}
func (a *Account) SetBalance(v int) {
	a.setBalanceInternal(v)
}`,
				"getters.gno": `package vault
var admin = &Account{Balance: 50}
func GetAdmin() *Account {
	return admin
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "chained_pkg_vars_deterministic",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
var internalStore = avl.NewTree()
var ExportedAlias = internalStore`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "reverse_ordered_function_pkg_var_propagation",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
var internalAny any
var ExportedAny any
func F1() {
	ExportedAny = internalAny
}
func F2() {
	internalAny = avl.NewTree()
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "mutator_via_receiver_alias_detected",
			files: map[string]string{
				"vault.gno": `package vault
type Account struct {
	Balance int
}
func (a *Account) SetBalanceViaAlias(v int) {
	alias := a
	alias.Balance = v
}
var PublicAccount = &Account{Balance: 100}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "mutator_via_field_map_alias_detected",
			files: map[string]string{
				"vault.gno": `package vault
type Vault struct {
	Balances map[address]int
}
func (v *Vault) Set(who address, amt int) {
	m := v.Balances
	m[who] = amt
}
var PublicVault = &Vault{Balances: map[address]int{}}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "mutator_via_in_place_append_detected",
			files: map[string]string{
				"vault.gno": `package vault
type Log struct {
	Entries []string
}
func (l *Log) ReplaceFirst(s string) {
	_ = append(l.Entries[:0], s)
}
var PublicLog = &Log{Entries: []string{"a"}}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "custom_local_mutator_interface_detected",
			files: map[string]string{
				"vault.gno": `package vault
type Mutator interface {
	SetBalance(v int)
}
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
var admin = &Account{Balance: 100}
func GetAdmin() Mutator {
	return admin
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "custom_local_mutator_interface_unresolved_helper_incomplete",
			files: map[string]string{
				"vault.gno": `package vault
type Mutator interface {
	SetBalance(v int)
}
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
func helperMut() Mutator {
	return &Account{Balance: 1}
}
func GetMut() Mutator {
	return helperMut()
}`,
			},
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "wrapper_struct_with_any_field_detected",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
type Wrapper struct {
	Data any
}
var tree = avl.NewTree()
func GetWrapper() Wrapper {
	return Wrapper{Data: tree}
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "local_alias_selector_returned_as_any_detected",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
type Box struct {
	Items *avl.Tree
}
var box = &Box{Items: avl.NewTree()}
func GetAny() any {
	c := box
	return c.Items
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "multi_hop_selector_returned_as_any_detected",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
type Box struct {
	Items *avl.Tree
}
type Root struct {
	Inner *Box
}
var root = &Root{Inner: &Box{Items: avl.NewTree()}}
func GetAny() any {
	return root.Inner.Items
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "addressable_exported_value_global_detected",
			files: map[string]string{
				"vault.gno": `package vault
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
var AdminValue = Account{Balance: 100}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "exported_fixed_array_global_detected",
			files: map[string]string{
				"vault.gno": `package vault
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
var Accounts [2]Account`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "pointer_bearing_map_key_detected",
			files: map[string]string{
				"vault.gno": `package vault
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
var AccountSet = map[*Account]bool{}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "by_value_avl_tree_getter_safe_control",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
var tree avl.Tree
func GetTreeSnapshot() avl.Tree {
	return tree
}`,
			},
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "exported_addressable_avl_tree_global_detected",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
var PublicTree avl.Tree`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "v2store_import_path_produces_incomplete",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/demo/v2store"
var s *v2store.Ledger
func GetLedger() *v2store.Ledger {
	return s
}`,
			},
			wantHits: 0,
			wantGaps: 1,
		},
		{
			name: "addressable_value_avl_tree_field_in_pointer_returned_struct",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
type Container struct {
	Items avl.Tree
}
var c = &Container{}
func GetContainer() *Container {
	return c
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "addressable_value_account_field_in_pointer_returned_struct",
			files: map[string]string{
				"vault.gno": `package vault
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
type Wrapper struct {
	Acct Account
}
var w = &Wrapper{Acct: Account{Balance: 100}}
func GetWrapper() *Wrapper {
	return w
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "by_value_struct_with_value_mutable_fields_safe_control",
			files: map[string]string{
				"vault.gno": `package vault
import "gno.land/p/nt/avl/v0"
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
type Wrapper struct {
	Acct  Account
	Items avl.Tree
}
var w = Wrapper{Acct: Account{Balance: 100}}
func GetWrapperCopy() Wrapper {
	return w
}`,
			},
			wantHits: 0,
			wantGaps: 0,
		},
		{
			name: "pointer_to_defined_array_with_mutable_accounts_detected",
			files: map[string]string{
				"vault.gno": `package vault
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
type Accounts [2]Account
var arr Accounts
func GetAccounts() *Accounts {
	return &arr
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "pointer_to_defined_avl_tree_alias_detected",
			files: map[string]string{
				"store.gno": `package store
import "gno.land/p/nt/avl/v0"
type TreeAlias = avl.Tree
var tree TreeAlias
func GetTree() *TreeAlias {
	return &tree
}`,
			},
			wantHits: 1,
			wantGaps: 0,
		},
		{
			name: "by_value_defined_array_and_tree_alias_safe_control",
			files: map[string]string{
				"vault.gno": `package vault
import "gno.land/p/nt/avl/v0"
type Account struct {
	Balance int
}
func (a *Account) SetBalance(v int) {
	a.Balance = v
}
type Accounts [2]Account
type TreeAlias = avl.Tree
var arr Accounts
var tree TreeAlias
func GetAccountsCopy() Accounts {
	return arr
}
func GetTreeCopy() TreeAlias {
	return tree
}`,
			},
			wantHits: 0,
			wantGaps: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := buildSnapshotFromSource(t, tc.files, nil)
			for i := 0; i < 10; i++ {
				res, err := CheckMutablePointerLeakSnapshot(snap)
				if err != nil {
					t.Fatalf("CheckMutablePointerLeakSnapshot: %v", err)
				}
				if len(res.Findings) != tc.wantHits || len(res.Incomplete) != tc.wantGaps {
					t.Fatalf("iter %d: got findings=%d incomplete=%d (want %d, %d); res=%+v",
						i, len(res.Findings), len(res.Incomplete), tc.wantHits, tc.wantGaps, res)
				}
				for _, f := range res.Findings {
					if f.Detector != DetectorMutablePointerLeak {
						t.Fatalf("expected detector %q, got %q", DetectorMutablePointerLeak, f.Detector)
					}
					if f.Classification != "Potential" {
						t.Fatalf("expected Potential classification, got %q", f.Classification)
					}
					if !f.Start.IsValid() || !f.End.IsValid() {
						t.Fatalf("expected valid source span, got %+v", f)
					}
				}
			}
		})
	}
}

func TestCheckMutablePointerLeakSnapshotIntegrityAndCoverageGaps(t *testing.T) {
	const src = `package store
import "gno.land/p/nt/avl/v0"
var balances = avl.NewTree()
func GetBalances() *avl.Tree {
	return balances
}`
	snap := buildSnapshotFromSource(t, map[string]string{"store.gno": src}, []string{"unresolved external import: gno.land/p/nt/avl/v0"})

	res, err := CheckMutablePointerLeakSnapshot(snap)
	if err != nil {
		t.Fatalf("CheckMutablePointerLeakSnapshot: %v", err)
	}
	if len(res.Findings) != 1 || len(res.Incomplete) != 1 {
		t.Fatalf("expected 1 finding and 1 propagated snapshot gap, got %+v", res)
	}

	tampered := snap
	tampered.Files = append([]intake.File(nil), snap.Files...)
	tampered.Files[0].Data = []byte("package store\n")
	if _, err := CheckMutablePointerLeakSnapshot(tampered); err == nil {
		t.Fatal("expected tampered snapshot to be rejected")
	}
}
