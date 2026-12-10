package analysis

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/gnolang/gno/gnovm/pkg/parser"
	"github.com/jotel-dev/edgecase/internal/intake"
)

// DetectorMutablePointerLeak identifies Edgecase's mutable Realm state pointer
// leak detector (exported package variables and exported getters exposing
// persistent Realm-owned mutable objects or /p/ mutator handles).
const DetectorMutablePointerLeak = "analysis/mutable-pointer-leak"

// CheckMutablePointerLeakSnapshot verifies snap and inspects its production
// .gno files for externally reachable mutation paths involving persistent
// Realm-owned state:
//   - Exported package-level pointer, interface, slice, or map variables
//     exposing objects with credible mutating methods.
//   - Exported functions or methods returning pointers, interfaces, slices,
//     maps, or wrapper structs aliasing persistent package state with
//     reachable mutating methods (including known mutable /p/ types avl.Tree,
//     avl.ITree, bptree.BPTree, and bptree.ITree).
//   - Fresh outer composite literals that wrap persistent mutable state.
//
// Plain scalar-only structs without mutating methods, read-only/pure getters,
// value copies without mutable pointer fields, and fresh allocations with no
// persistent alias are not flagged. Unresolved /p/ types, helper chains,
// uncertain branches, and non-local control flow are reported in
// Result.Incomplete. Static findings are always classified as Potential.
//
// Out of scope: exported closures (`func(...)`) retaining Realm authority
// under GnoVM Borrow Rule #3 are outside this pointer-leak detector's scope.
func CheckMutablePointerLeakSnapshot(snap intake.Snapshot) (Result, error) {
	if err := snap.Verify(); err != nil {
		return Result{}, err
	}

	var files []sourceFile
	for _, f := range snap.Files {
		if !strings.HasSuffix(f.Name, ".gno") || strings.HasSuffix(f.Name, "_test.gno") || strings.HasSuffix(f.Name, "_filetest.gno") {
			continue
		}
		data := f.Data
		if data == nil {
			data = []byte{}
		}
		files = append(files, sourceFile{name: f.Name, src: data})
	}

	result, err := checkMutablePointerLeakFiles(files)
	if err != nil {
		return result, err
	}
	for _, gap := range snap.CoverageGaps {
		result.Incomplete = append(result.Incomplete, Evidence{
			Reason: "snapshot coverage gap: " + gap,
		})
	}
	return result, nil
}

type mutability int

const (
	mutNone mutability = iota
	mutUnknown
	mutConfirmed
)

type mutInfo struct {
	level  mutability
	detail string
}

func combineMut(a, b mutInfo) mutInfo {
	if a.level == mutConfirmed {
		return a
	}
	if b.level == mutConfirmed {
		return b
	}
	if a.level == mutUnknown {
		return a
	}
	if b.level == mutUnknown {
		return b
	}
	return mutInfo{}
}

type ptrOrigin int

const (
	originNone ptrOrigin = iota
	originFresh
	originPersistent
	originUncertain
)

type parsedPtrFile struct {
	name          string
	file          *ast.File
	imports       map[string]string // local alias -> full import path
	dotPkgImports []string          // dot-imported /p/ paths
}

type pkgTypeDef struct {
	name string
	spec *ast.TypeSpec
	file *parsedPtrFile
}

type methodMutKind int

const (
	methodReadOnly methodMutKind = iota
	methodUncertain
	methodMutable
)

type pkgMethodInfo struct {
	recvType  string
	recvName  string
	isPtrRecv bool
	name      string
	exported  bool
	fn        *ast.FuncDecl
	file      *parsedPtrFile
	mutKind   methodMutKind
	mutReason string
}

type pkgStateVar struct {
	name          string
	exported      bool
	typeExpr      ast.Expr
	initExpr      ast.Expr
	file          *parsedPtrFile
	declNode      ast.Node
	mut           mutInfo // mutability when read/returned as a value
	slotMut       mutInfo // mutability of the addressable package variable slot itself
	assignUncert  bool
	uncertainNode ast.Node
}

type ptrPkgIndex struct {
	files        []*parsedPtrFile
	pkgBindings  map[string]bool
	types        map[string]*pkgTypeDef
	methods      map[string][]*pkgMethodInfo // recvType -> methods
	vars         map[string]*pkgStateVar
	varOrder     []*pkgStateVar
	funcRetTypes map[string][]ast.Expr // top-level func name -> return type exprs
}

// knownMutablePType returns whether (impPath, typeName) is a verified mutable
// Gno v1.8.1 /p/ type and whether it is an interface (mutable even as a
// non-pointer value).
func knownMutablePType(impPath, typeName string) (isMutable bool, isInterface bool, label string) {
	switch impPath {
	case "gno.land/p/nt/avl/v0":
		switch typeName {
		case "Tree":
			return true, false, "avl.Tree"
		case "ITree":
			return true, true, "avl.ITree"
		}
	case "gno.land/p/nt/bptree/v0":
		switch typeName {
		case "BPTree":
			return true, false, "bptree.BPTree"
		case "ITree":
			return true, true, "bptree.ITree"
		}
	}
	return false, false, ""
}

func isKnownPPath(impPath string) bool {
	return strings.Contains(impPath, "/p/")
}

func isKnownPMutatorMethod(methodName string) bool {
	switch methodName {
	case "Set", "Remove":
		return true
	default:
		return false
	}
}

func isKnownPReadOnlyMethod(methodName string) bool {
	switch methodName {
	case "Size", "Has", "Get", "GetByIndex":
		return true
	default:
		return false
	}
}

func isKnownMutableConstructor(expr ast.Expr, pf *parsedPtrFile) (mutInfo, bool) {
	call, ok := unwrapParens(expr).(*ast.CallExpr)
	if !ok {
		return mutInfo{}, false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return mutInfo{}, false
	}
	pkgAlias := ident(sel.X)
	if pkgAlias == "" || pf == nil {
		return mutInfo{}, false
	}
	impPath := pf.imports[pkgAlias]
	switch impPath {
	case "gno.land/p/nt/avl/v0":
		if sel.Sel.Name == "NewTree" {
			return mutInfo{level: mutConfirmed, detail: "mutable /p/ type *avl.Tree (Set/Remove)"}, true
		}
	case "gno.land/p/nt/bptree/v0":
		if sel.Sel.Name == "NewBPTreeN" || sel.Sel.Name == "NewBPTree32" {
			return mutInfo{level: mutConfirmed, detail: "mutable /p/ type *bptree.BPTree (Set/Remove)"}, true
		}
	}
	return mutInfo{}, false
}

func isBuiltinReadOnlyFunc(name string) bool {
	switch name {
	case "len", "cap", "min", "max", "new", "make":
		return true
	default:
		return false
	}
}

func checkMutablePointerLeakFiles(files []sourceFile) (Result, error) {
	var result Result
	set := token.NewFileSet()
	pkg := ""

	idx := &ptrPkgIndex{
		pkgBindings:  map[string]bool{},
		types:        map[string]*pkgTypeDef{},
		methods:      map[string][]*pkgMethodInfo{},
		vars:         map[string]*pkgStateVar{},
		funcRetTypes: map[string][]ast.Expr{},
	}

	for _, sf := range files {
		file, err := parser.ParseFile(set, sf.name, sf.src, 0)
		if err != nil {
			return result, err
		}
		if pkg != "" && pkg != file.Name.Name {
			return result, fmt.Errorf("mixed production packages")
		}
		pkg = file.Name.Name

		pf := &parsedPtrFile{
			name:    sf.name,
			file:    file,
			imports: map[string]string{},
		}
		for _, imp := range file.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			alias := ""
			if imp.Name != nil {
				alias = imp.Name.Name
			}
			if alias == "_" {
				continue
			}
			if alias == "." {
				if isKnownPPath(impPath) {
					pf.dotPkgImports = append(pf.dotPkgImports, impPath)
				}
				continue
			}
			if alias == "" {
				alias = defaultImportAlias(impPath)
			}
			pf.imports[alias] = impPath
		}

		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					if d.Name != nil {
						idx.pkgBindings[d.Name.Name] = true
						if d.Type != nil && d.Type.Results != nil {
							var rets []ast.Expr
							for _, rf := range d.Type.Results.List {
								if len(rf.Names) == 0 {
									rets = append(rets, rf.Type)
								} else {
									for range rf.Names {
										rets = append(rets, rf.Type)
									}
								}
							}
							idx.funcRetTypes[d.Name.Name] = rets
						}
					}
					continue
				}
				if d.Name == nil || len(d.Recv.List) == 0 {
					continue
				}
				recvType, isPtr := extractReceiverType(d.Recv.List[0].Type)
				if recvType == "" {
					continue
				}
				recvName := ""
				if len(d.Recv.List[0].Names) > 0 {
					recvName = d.Recv.List[0].Names[0].Name
				}
				mi := &pkgMethodInfo{
					recvType:  recvType,
					recvName:  recvName,
					isPtrRecv: isPtr,
					name:      d.Name.Name,
					exported:  ast.IsExported(d.Name.Name),
					fn:        d,
					file:      pf,
				}
				idx.methods[recvType] = append(idx.methods[recvType], mi)

			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch sp := spec.(type) {
					case *ast.TypeSpec:
						if sp.Name != nil {
							idx.pkgBindings[sp.Name.Name] = true
							idx.types[sp.Name.Name] = &pkgTypeDef{
								name: sp.Name.Name,
								spec: sp,
								file: pf,
							}
						}
					case *ast.ValueSpec:
						for i, n := range sp.Names {
							idx.pkgBindings[n.Name] = true
							if d.Tok == token.VAR {
								var initExpr ast.Expr
								if i < len(sp.Values) {
									initExpr = sp.Values[i]
								}
								pv := &pkgStateVar{
									name:     n.Name,
									exported: ast.IsExported(n.Name),
									typeExpr: sp.Type,
									initExpr: initExpr,
									file:     pf,
									declNode: n,
								}
								idx.vars[n.Name] = pv
								idx.varOrder = append(idx.varOrder, pv)
							}
						}
					}
				}
			}
		}
		idx.files = append(idx.files, pf)
	}

	// Report dot-imported /p/ packages conservatively.
	for _, pf := range idx.files {
		for _, impPath := range pf.dotPkgImports {
			result.Incomplete = append(result.Incomplete, Evidence{
				Reason: fmt.Sprintf("dot-imported %q in %s prevents reliable mutable-pointer tracking", impPath, pf.name),
			})
		}
	}

	// Step 1: Classify all package methods (mutator / read-only / uncertain) via fixed point.
	idx.classifyAllMethods()

	// Step 2: Deterministically propagate package-level variable mutability and
	// uncertainty to a fixed point across initializers and function assignments.
	for _, pv := range idx.varOrder {
		pv.mut, pv.slotMut = idx.pkgVarInitialMutability(pv)
	}
	for {
		changed := false
		for _, pv := range idx.varOrder {
			nextVal, nextSlot := idx.pkgVarInitialMutability(pv)
			nextVal = combineMut(pv.mut, nextVal)
			nextSlot = combineMut(pv.slotMut, nextSlot)
			if nextVal != pv.mut || nextSlot != pv.slotMut {
				pv.mut = nextVal
				pv.slotMut = nextSlot
				changed = true
			}
		}
		if idx.collectPkgVarMutations() {
			changed = true
		}
		if !changed {
			break
		}
	}

	seenFindingPos := map[token.Pos]struct{}{}
	seenIncompletePos := map[token.Pos]struct{}{}

	emitFinding := func(n ast.Node, fnName, protected, reason string) {
		if n != nil {
			if _, dup := seenFindingPos[n.Pos()]; dup {
				return
			}
			seenFindingPos[n.Pos()] = struct{}{}
		}
		ev := Evidence{Function: fnName, Protected: protected, Reason: reason}
		if n != nil {
			ev.Start = set.PositionFor(n.Pos(), false)
			ev.End = set.PositionFor(n.End(), false)
		}
		result.Findings = append(result.Findings, Finding{
			Evidence:       ev,
			Classification: "Potential",
			Detector:       DetectorMutablePointerLeak,
		})
	}
	emitIncomplete := func(n ast.Node, fnName, protected, reason string) {
		if n != nil {
			if _, dup := seenIncompletePos[n.Pos()]; dup {
				return
			}
			seenIncompletePos[n.Pos()] = struct{}{}
		}
		ev := Evidence{Function: fnName, Protected: protected, Reason: reason}
		if n != nil {
			ev.Start = set.PositionFor(n.Pos(), false)
			ev.End = set.PositionFor(n.End(), false)
		}
		result.Incomplete = append(result.Incomplete, ev)
	}

	// Report exported package-level variables exposing mutable or unknown-mutability state.
	for _, pf := range idx.files {
		for _, decl := range pf.file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.VAR {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for _, n := range vs.Names {
					pv := idx.vars[n.Name]
					if pv == nil || !pv.exported {
						continue
					}
					effMut := combineMut(pv.mut, pv.slotMut)
					switch effMut.level {
					case mutConfirmed:
						emitFinding(pv.declNode, "", pv.name,
							fmt.Sprintf("exported package variable %q exposes persistent mutable state (%s)", pv.name, effMut.detail))
					case mutUnknown:
						node := pv.declNode
						if pv.uncertainNode != nil {
							node = pv.uncertainNode
						}
						emitIncomplete(node, "", pv.name,
							fmt.Sprintf("exported package variable %q may expose mutable state (%s)", pv.name, effMut.detail))
					}
				}
			}
		}
	}

	// Pass 2: Analyze exported functions and methods returning mutable or uncertain state.
	for _, pf := range idx.files {
		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil || fn.Name == nil {
				continue
			}
			if !ast.IsExported(fn.Name.Name) {
				continue
			}
			if fn.Type == nil || fn.Type.Results == nil || len(fn.Type.Results.List) == 0 {
				continue
			}
			idx.analyzeExportedGetter(pf, fn, emitFinding, emitIncomplete)
		}
	}

	return result, nil
}

func defaultImportAlias(impPath string) string {
	parts := strings.Split(impPath, "/")
	if len(parts) == 0 {
		return impPath
	}
	last := parts[len(parts)-1]
	// Handle versioned Gno import paths like gno.land/p/nt/avl/v0 -> "avl",
	// but keep paths like gno.land/p/demo/v2store as "v2store".
	if isVersionSegment(last) && len(parts) >= 2 {
		return parts[len(parts)-2]
	}
	return last
}

func isVersionSegment(s string) bool {
	if len(s) < 2 || s[0] != 'v' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func extractReceiverType(expr ast.Expr) (typeName string, isPtr bool) {
	expr = unwrapParens(expr)
	if star, ok := expr.(*ast.StarExpr); ok {
		return ident(unwrapParens(star.X)), true
	}
	return ident(expr), false
}

// classifyAllMethods runs a fixed-point pass over all methods declared in the
// package to determine whether each method mutates receiver/package state,
// is provably read-only, or is uncertain.
func (idx *ptrPkgIndex) classifyAllMethods() {
	var all []*pkgMethodInfo
	for _, ms := range idx.methods {
		all = append(all, ms...)
	}

	// Seed every method as read-only; fixed-point raises to uncertain or mutable.
	for {
		changed := false
		for _, m := range all {
			kind, reason := idx.evaluateMethodBody(m)
			if kind > m.mutKind {
				m.mutKind = kind
				m.mutReason = reason
				changed = true
			}
		}
		if !changed {
			break
		}
	}
}

func (idx *ptrPkgIndex) evaluateMethodBody(m *pkgMethodInfo) (methodMutKind, string) {
	if m.fn == nil || m.fn.Body == nil {
		return methodUncertain, "missing method body"
	}

	kind := methodReadOnly
	reason := ""
	raise := func(k methodMutKind, r string) {
		if k > kind {
			kind = k
			reason = r
		}
	}

	// Collect local variable bindings inside method (params, named results, decls)
	// so we know whether an identifier refers to the receiver, a package var, or a local.
	paramBindings := map[string]bool{}
	if m.fn.Type != nil {
		if m.fn.Type.Params != nil {
			for _, f := range m.fn.Type.Params.List {
				for _, n := range f.Names {
					if n.Name != "" && n.Name != "_" {
						paramBindings[n.Name] = true
					}
				}
			}
		}
		if m.fn.Type.Results != nil {
			for _, f := range m.fn.Type.Results.List {
				for _, n := range f.Names {
					if n.Name != "" && n.Name != "_" {
						paramBindings[n.Name] = true
					}
				}
			}
		}
	}

	// Scope stack of local identifiers that shadow receiver or package vars,
	// alongside aliasScopes tracking locals that alias receiver/package state.
	scopes := []map[string]bool{paramBindings}
	aliasScopes := []map[string]bool{{}}
	isLocalNonRecv := func(name string) bool {
		for i := len(scopes) - 1; i >= 0; i-- {
			if scopes[i][name] {
				return true
			}
		}
		return false
	}
	aliasFrameOf := func(name string) int {
		for i := len(scopes) - 1; i >= 0; i-- {
			if scopes[i][name] {
				if aliasScopes[i][name] {
					return i
				}
				return -1
			}
		}
		return -1
	}
	isAliasIdent := func(name string) bool {
		return aliasFrameOf(name) >= 0
	}
	isRecvIdent := func(name string) bool {
		if m.recvName == "" || m.recvName == "_" || name != m.recvName {
			return false
		}
		return !isLocalNonRecv(name)
	}
	isPkgVarIdent := func(name string) bool {
		if name == "" || isRecvIdent(name) || isLocalNonRecv(name) {
			return false
		}
		return idx.vars[name] != nil
	}

	// Track which expression roots at the receiver, a package var, or a local alias.
	rootsAtRecvOrPkg := func(expr ast.Expr) (isRecv, isPkg bool, rootDesc string) {
		cur := unwrapParens(expr)
		for {
			switch e := cur.(type) {
			case *ast.SelectorExpr:
				cur = unwrapParens(e.X)
			case *ast.IndexExpr:
				cur = unwrapParens(e.X)
			case *ast.SliceExpr:
				cur = unwrapParens(e.X)
			case *ast.StarExpr:
				cur = unwrapParens(e.X)
			case *ast.UnaryExpr:
				if e.Op == token.AND {
					cur = unwrapParens(e.X)
					continue
				}
				return false, false, ""
			case *ast.TypeAssertExpr:
				cur = unwrapParens(e.X)
			case *ast.Ident:
				if isRecvIdent(e.Name) {
					return true, false, e.Name
				}
				if isPkgVarIdent(e.Name) {
					return false, true, e.Name
				}
				if isAliasIdent(e.Name) {
					return true, false, e.Name
				}
				return false, false, ""
			default:
				return false, false, ""
			}
		}
	}

	recordAlias := func(name string, rhs ast.Expr, isDefine bool) {
		if name == "" || name == "_" {
			return
		}
		isR, isP, _ := false, false, ""
		if rhs != nil {
			isR, isP, _ = rootsAtRecvOrPkg(rhs)
		}
		if isDefine {
			scopes[len(scopes)-1][name] = true
			if isR || isP {
				aliasScopes[len(aliasScopes)-1][name] = true
			}
			return
		}
		if isR || isP {
			for i := len(scopes) - 1; i >= 0; i-- {
				if scopes[i][name] {
					aliasScopes[i][name] = true
					break
				}
			}
		}
	}

	var walkStmt func(stmt ast.Stmt)
	var inspectCall func(expr ast.Expr)

	inspectCall = func(root ast.Expr) {
		if root == nil {
			return
		}
		ast.Inspect(root, func(n ast.Node) bool {
			if _, isLit := n.(*ast.FuncLit); isLit {
				raise(methodUncertain, "closure inside method")
				return false
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			// Check builtin mutators: delete(m, k), copy(dst, src)
			if fnIdent := ident(call.Fun); fnIdent != "" {
				switch fnIdent {
				case "delete", "copy":
					if len(call.Args) >= 1 {
						isR, isP, desc := rootsAtRecvOrPkg(call.Args[0])
						if isR || isP {
							raise(methodMutable, fmt.Sprintf("%s mutates %s", fnIdent, desc))
						}
					}
					return true
				case "append":
					if len(call.Args) >= 1 {
						isR, isP, desc := rootsAtRecvOrPkg(call.Args[0])
						if isR || isP {
							raise(methodMutable, fmt.Sprintf("append may mutate %s backing slice", desc))
						}
					}
					return true
				case "panic":
					return true
				}
				if isBuiltinReadOnlyFunc(fnIdent) {
					return true
				}
				// Type conversions (e.g., int(x), string(x)) or local helper calls.
				if !isLocalNonRecv(fnIdent) && idx.types[fnIdent] != nil {
					return true
				}
				if isBuiltinTypeName(fnIdent) {
					return true
				}
				raise(methodUncertain, fmt.Sprintf("calls unresolved function %q", fnIdent))
				return true
			}

			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				raise(methodUncertain, "indirect call inside method")
				return true
			}

			// Method call on receiver itself: recv.OtherMethod(...)
			if recvId := ident(unwrapParens(sel.X)); isRecvIdent(recvId) {
				target := idx.lookupMethod(m.recvType, sel.Sel.Name)
				if target == nil {
					// Could be a promoted method on an embedded field (e.g. embedded *avl.Tree).
					if isKnownPMutatorMethod(sel.Sel.Name) && idx.structHasEmbeddedMutableP(m.recvType, map[string]bool{}) {
						raise(methodMutable, fmt.Sprintf("calls mutating promoted method %s", sel.Sel.Name))
						return true
					}
					if isKnownPReadOnlyMethod(sel.Sel.Name) && idx.structHasEmbeddedMutableP(m.recvType, map[string]bool{}) {
						return true
					}
					raise(methodUncertain, fmt.Sprintf("calls unresolved receiver method %q", sel.Sel.Name))
					return true
				}
				if target.mutKind == methodMutable {
					raise(methodMutable, fmt.Sprintf("delegates to mutating method %s", target.name))
				} else if target.mutKind == methodUncertain {
					raise(methodUncertain, fmt.Sprintf("delegates to uncertain method %s", target.name))
				}
				return true
			}

			// Method call on a field of receiver or package variable: recv.tree.Set(...)
			isR, isP, desc := rootsAtRecvOrPkg(sel.X)
			if isR || isP {
				if isKnownPMutatorMethod(sel.Sel.Name) {
					raise(methodMutable, fmt.Sprintf("calls mutator %s on %s", sel.Sel.Name, desc))
					return true
				}
				if isKnownPReadOnlyMethod(sel.Sel.Name) {
					return true
				}
				raise(methodUncertain, fmt.Sprintf("calls %s on %s", sel.Sel.Name, desc))
				return true
			}

			// Calls on package imports (e.g., avl.NewTree(), ufmt.Sprintf(...)).
			if pkgAlias := ident(sel.X); pkgAlias != "" && !isLocalNonRecv(pkgAlias) {
				if _, ok := m.file.imports[pkgAlias]; ok {
					return true
				}
			}

			// Calling a method on a local variable or parameter.
			if !isKnownPReadOnlyMethod(sel.Sel.Name) {
				raise(methodUncertain, fmt.Sprintf("calls method %s", sel.Sel.Name))
			}
			return true
		})
	}

	walkStmt = func(stmt ast.Stmt) {
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			for _, rhs := range s.Rhs {
				inspectCall(rhs)
			}
			for i, lhs := range s.Lhs {
				var rhs ast.Expr
				if i < len(s.Rhs) {
					rhs = s.Rhs[i]
				}
				if s.Tok == token.DEFINE {
					if id := ident(lhs); id != "" && id != "_" {
						recordAlias(id, rhs, true)
					}
					continue
				}
				isR, isP, desc := rootsAtRecvOrPkg(lhs)
				if id := ident(unwrapParens(lhs)); id != "" {
					if isPkgVarIdent(id) {
						raise(methodMutable, fmt.Sprintf("mutates package variable %s", desc))
					} else {
						recordAlias(id, rhs, false)
					}
					continue
				}
				if isR {
					raise(methodMutable, fmt.Sprintf("mutates receiver %s", desc))
				} else if isP {
					raise(methodMutable, fmt.Sprintf("mutates package variable %s", desc))
				}
			}
		case *ast.IncDecStmt:
			isR, isP, desc := rootsAtRecvOrPkg(s.X)
			if isR && ident(unwrapParens(s.X)) == "" {
				raise(methodMutable, fmt.Sprintf("mutates receiver %s", desc))
			} else if isP {
				raise(methodMutable, fmt.Sprintf("mutates package variable %s", desc))
			}
		case *ast.DeclStmt:
			if gd, ok := s.Decl.(*ast.GenDecl); ok {
				for _, spec := range gd.Specs {
					switch sp := spec.(type) {
					case *ast.ValueSpec:
						for _, v := range sp.Values {
							inspectCall(v)
						}
						for i, n := range sp.Names {
							if n.Name != "" && n.Name != "_" {
								var rhs ast.Expr
								if i < len(sp.Values) {
									rhs = sp.Values[i]
								}
								recordAlias(n.Name, rhs, true)
							}
						}
					case *ast.TypeSpec:
						if sp.Name != nil {
							scopes[len(scopes)-1][sp.Name.Name] = true
						}
					}
				}
			}
		case *ast.ExprStmt:
			inspectCall(s.X)
		case *ast.ReturnStmt:
			for _, r := range s.Results {
				inspectCall(r)
			}
		case *ast.BlockStmt:
			scopes = append(scopes, map[string]bool{})
			aliasScopes = append(aliasScopes, map[string]bool{})
			for _, sub := range s.List {
				walkStmt(sub)
			}
			scopes = scopes[:len(scopes)-1]
			aliasScopes = aliasScopes[:len(aliasScopes)-1]
		case *ast.IfStmt:
			scopes = append(scopes, map[string]bool{})
			aliasScopes = append(aliasScopes, map[string]bool{})
			if s.Init != nil {
				walkStmt(s.Init)
			}
			inspectCall(s.Cond)
			walkStmt(s.Body)
			if s.Else != nil {
				walkStmt(s.Else)
			}
			scopes = scopes[:len(scopes)-1]
			aliasScopes = aliasScopes[:len(aliasScopes)-1]
		case *ast.ForStmt:
			scopes = append(scopes, map[string]bool{})
			aliasScopes = append(aliasScopes, map[string]bool{})
			if s.Init != nil {
				walkStmt(s.Init)
			}
			inspectCall(s.Cond)
			walkStmt(s.Body)
			if s.Post != nil {
				walkStmt(s.Post)
			}
			scopes = scopes[:len(scopes)-1]
			aliasScopes = aliasScopes[:len(aliasScopes)-1]
		case *ast.RangeStmt:
			scopes = append(scopes, map[string]bool{})
			aliasScopes = append(aliasScopes, map[string]bool{})
			inspectCall(s.X)
			if s.Tok == token.DEFINE {
				if k := ident(s.Key); k != "" && k != "_" {
					scopes[len(scopes)-1][k] = true
				}
				if v := ident(s.Value); v != "" && v != "_" {
					scopes[len(scopes)-1][v] = true
				}
			}
			walkStmt(s.Body)
			scopes = scopes[:len(scopes)-1]
			aliasScopes = aliasScopes[:len(aliasScopes)-1]
		case *ast.SwitchStmt:
			scopes = append(scopes, map[string]bool{})
			aliasScopes = append(aliasScopes, map[string]bool{})
			if s.Init != nil {
				walkStmt(s.Init)
			}
			inspectCall(s.Tag)
			for _, cl := range s.Body.List {
				if cc, ok := cl.(*ast.CaseClause); ok {
					for _, e := range cc.List {
						inspectCall(e)
					}
					scopes = append(scopes, map[string]bool{})
					aliasScopes = append(aliasScopes, map[string]bool{})
					for _, sub := range cc.Body {
						walkStmt(sub)
					}
					scopes = scopes[:len(scopes)-1]
					aliasScopes = aliasScopes[:len(aliasScopes)-1]
				}
			}
			scopes = scopes[:len(scopes)-1]
			aliasScopes = aliasScopes[:len(aliasScopes)-1]
		case *ast.TypeSwitchStmt:
			scopes = append(scopes, map[string]bool{})
			aliasScopes = append(aliasScopes, map[string]bool{})
			if s.Init != nil {
				walkStmt(s.Init)
			}
			if s.Assign != nil {
				walkStmt(s.Assign)
			}
			for _, cl := range s.Body.List {
				if cc, ok := cl.(*ast.CaseClause); ok {
					scopes = append(scopes, map[string]bool{})
					aliasScopes = append(aliasScopes, map[string]bool{})
					for _, sub := range cc.Body {
						walkStmt(sub)
					}
					scopes = scopes[:len(scopes)-1]
					aliasScopes = aliasScopes[:len(aliasScopes)-1]
				}
			}
			scopes = scopes[:len(scopes)-1]
			aliasScopes = aliasScopes[:len(aliasScopes)-1]
		case *ast.LabeledStmt:
			walkStmt(s.Stmt)
		case *ast.DeferStmt:
			inspectCall(s.Call)
		}
	}

	for _, stmt := range m.fn.Body.List {
		walkStmt(stmt)
	}
	return kind, reason
}

func (idx *ptrPkgIndex) lookupMethod(recvType, name string) *pkgMethodInfo {
	for _, m := range idx.methods[recvType] {
		if m.name == name {
			return m
		}
	}
	return nil
}

func (idx *ptrPkgIndex) structHasEmbeddedMutableP(typeName string, visited map[string]bool) bool {
	if visited[typeName] {
		return false
	}
	visited[typeName] = true
	td := idx.types[typeName]
	if td == nil {
		return false
	}
	st, ok := td.spec.Type.(*ast.StructType)
	if !ok || st.Fields == nil {
		return false
	}
	for _, f := range st.Fields.List {
		if len(f.Names) != 0 {
			continue // not embedded
		}
		ft := unwrapParens(f.Type)
		if star, ok := ft.(*ast.StarExpr); ok {
			ft = unwrapParens(star.X)
		}
		if sel, ok := ft.(*ast.SelectorExpr); ok {
			if alias := ident(sel.X); alias != "" {
				impPath := td.file.imports[alias]
				if isMut, _, _ := knownMutablePType(impPath, sel.Sel.Name); isMut {
					return true
				}
			}
		} else if id := ident(ft); id != "" {
			if idx.structHasEmbeddedMutableP(id, visited) {
				return true
			}
		}
	}
	return false
}

// typeMutability classifies whether an externally obtained value of typeExpr
// (declared in file pf) referencing persistent Realm state exposes a credible
// mutation path. By-value returns of concrete /p/ trees (avl.Tree, bptree.BPTree)
// are NOT flagged here; use addressableTypeMutability for addressable storage
// slots (exported package vars, slice elements, fixed-array globals).
func (idx *ptrPkgIndex) typeMutability(typeExpr ast.Expr, pf *parsedPtrFile, visited map[string]bool) mutInfo {
	return idx.typeMutabilityMode(typeExpr, pf, visited, false)
}

func (idx *ptrPkgIndex) addressableTypeMutability(typeExpr ast.Expr, pf *parsedPtrFile, visited map[string]bool) mutInfo {
	return idx.typeMutabilityMode(typeExpr, pf, visited, true)
}

func (idx *ptrPkgIndex) typeMutabilityMode(typeExpr ast.Expr, pf *parsedPtrFile, visited map[string]bool, addressableSlot bool) mutInfo {
	if typeExpr == nil {
		return mutInfo{}
	}
	typeExpr = unwrapParens(typeExpr)
	switch t := typeExpr.(type) {
	case *ast.StarExpr:
		return idx.pointerElemMutability(t.X, pf, visited)

	case *ast.SelectorExpr:
		alias := ident(t.X)
		if alias == "" || pf == nil {
			return mutInfo{}
		}
		impPath := pf.imports[alias]
		if isMut, isIface, label := knownMutablePType(impPath, t.Sel.Name); isMut {
			if isIface {
				return mutInfo{
					level:  mutConfirmed,
					detail: fmt.Sprintf("mutable /p/ interface %s (Set/Remove)", label),
				}
			}
			if addressableSlot {
				return mutInfo{
					level:  mutConfirmed,
					detail: fmt.Sprintf("addressable /p/ type %s (Set/Remove)", label),
				}
			}
			// Returning avl.Tree or bptree.BPTree by value copies the struct into
			// the caller's local frame where Borrow Rule #2 does not mutate victim storage.
			return mutInfo{}
		}
		if isKnownPPath(impPath) {
			return mutInfo{
				level:  mutUnknown,
				detail: fmt.Sprintf("external /p/ type %q (%s.%s) mutability cannot be verified statically", impPath, alias, t.Sel.Name),
			}
		}
		return mutInfo{}

	case *ast.Ident:
		if isBuiltinTypeName(t.Name) {
			return mutInfo{}
		}
		td := idx.types[t.Name]
		if td == nil {
			return mutInfo{}
		}
		if addressableSlot {
			// An exported addressable slot of local type T allows (&slot).PtrMethod().
			return idx.pointerElemMutability(t, pf, visited)
		}
		visitKey := "val:" + t.Name
		if visited[visitKey] {
			return mutInfo{}
		}
		visited[visitKey] = true
		defer delete(visited, visitKey)

		// If the local type is a struct, returning it by value does NOT expose
		// pointer-receiver methods on the persistent original, EXCEPT via:
		//  1. exported/embedded mutable fields (e.g. `Items *avl.Tree`), or
		//  2. exported value-receiver methods that mutate through pointer fields/pkg vars.
		if st, ok := td.spec.Type.(*ast.StructType); ok {
			res := idx.exportedMethodsMutability(t.Name, false)
			fieldMut := idx.structFieldsMutability(t.Name, st, td.file, visited, false)
			return combineMut(res, fieldMut)
		}
		// Local interface type: check if it embeds a known mutable /p/ interface or declares mutators.
		if iface, ok := td.spec.Type.(*ast.InterfaceType); ok {
			return idx.interfaceMutability(t.Name, iface, td.file, visited)
		}
		// Defined slice/map/pointer/alias type: unwrap to underlying type.
		return idx.typeMutability(td.spec.Type, td.file, visited)

	case *ast.StructType:
		return idx.structFieldsMutability("<struct>", t, pf, visited, addressableSlot)

	case *ast.InterfaceType:
		return idx.interfaceMutability("<interface>", t, pf, visited)

	case *ast.ArrayType:
		elem := unwrapParens(t.Elt)
		if _, isStar := elem.(*ast.StarExpr); isStar {
			m := idx.typeMutability(elem, pf, visited)
			if m.level != mutNone {
				return mutInfo{level: m.level, detail: "slice/array element exposes " + m.detail}
			}
			return mutInfo{}
		}
		// Slice elements (t.Len == nil) and elements of addressable fixed arrays
		// (addressableSlot == true) are addressable in Go/Gno, so s[0].Mutate()
		// invokes pointer-receiver methods on the persisted element.
		if t.Len == nil || addressableSlot {
			m := idx.addressableTypeMutability(elem, pf, visited)
			if m.level != mutNone {
				return mutInfo{level: m.level, detail: "slice/array element exposes " + m.detail}
			}
		}
		m := idx.typeMutability(elem, pf, visited)
		if m.level != mutNone {
			return mutInfo{level: m.level, detail: "slice/array element exposes " + m.detail}
		}
		return mutInfo{}

	case *ast.MapType:
		// Check both pointer/interface keys (`for k := range m { k.Mutate() }`)
		// and map values (`m[k].Mutate()` when value is pointer/interface/mutable struct).
		km := idx.typeMutability(t.Key, pf, visited)
		vm := idx.typeMutability(t.Value, pf, visited)
		if km.level != mutNone {
			km = mutInfo{level: km.level, detail: "map key exposes " + km.detail}
		}
		if vm.level != mutNone {
			vm = mutInfo{level: vm.level, detail: "map value exposes " + vm.detail}
		}
		return combineMut(km, vm)
	}
	return mutInfo{}
}

func (idx *ptrPkgIndex) pointerElemMutability(elem ast.Expr, pf *parsedPtrFile, visited map[string]bool) mutInfo {
	elem = unwrapParens(elem)
	switch e := elem.(type) {
	case *ast.SelectorExpr:
		alias := ident(e.X)
		if alias == "" || pf == nil {
			return mutInfo{}
		}
		impPath := pf.imports[alias]
		if isMut, _, label := knownMutablePType(impPath, e.Sel.Name); isMut {
			return mutInfo{
				level:  mutConfirmed,
				detail: fmt.Sprintf("mutable /p/ type *%s (Set/Remove)", label),
			}
		}
		if isKnownPPath(impPath) {
			return mutInfo{
				level:  mutUnknown,
				detail: fmt.Sprintf("pointer to external /p/ type %q (*%s.%s) whose methods cannot be verified statically", impPath, alias, e.Sel.Name),
			}
		}
		return mutInfo{}

	case *ast.Ident:
		if isBuiltinTypeName(e.Name) {
			return mutInfo{}
		}
		td := idx.types[e.Name]
		if td == nil {
			return mutInfo{}
		}
		visitKey := "ptr:" + e.Name
		if visited[visitKey] {
			return mutInfo{}
		}
		visited[visitKey] = true
		defer delete(visited, visitKey)

		// Check exported methods on *T (both pointer-receiver and value-receiver).
		res := idx.exportedMethodsMutability(e.Name, true)
		if st, ok := td.spec.Type.(*ast.StructType); ok {
			fieldMut := idx.structFieldsMutability(e.Name, st, td.file, visited, true)
			return combineMut(res, fieldMut)
		}
		underlying := idx.addressableTypeMutability(td.spec.Type, td.file, visited)
		return combineMut(res, underlying)

	case *ast.StructType:
		return idx.structFieldsMutability("<struct>", e, pf, visited, true)

	case *ast.StarExpr:
		return idx.pointerElemMutability(e.X, pf, visited)
	}
	return mutInfo{}
}

func (idx *ptrPkgIndex) exportedMethodsMutability(typeName string, includePtrRecv bool) mutInfo {
	var best mutInfo
	for _, m := range idx.methods[typeName] {
		if !m.exported {
			continue
		}
		if m.isPtrRecv && !includePtrRecv {
			continue
		}
		switch m.mutKind {
		case methodMutable:
			recv := typeName
			if m.isPtrRecv {
				recv = "*" + typeName
			}
			return mutInfo{
				level:  mutConfirmed,
				detail: fmt.Sprintf("mutating method (%s).%s (%s)", recv, m.name, m.mutReason),
			}
		case methodUncertain:
			if best.level < mutUnknown {
				recv := typeName
				if m.isPtrRecv {
					recv = "*" + typeName
				}
				best = mutInfo{
					level:  mutUnknown,
					detail: fmt.Sprintf("exported method (%s).%s could not be proven read-only (%s)", recv, m.name, m.mutReason),
				}
			}
		}
	}
	return best
}

func (idx *ptrPkgIndex) structFieldsMutability(structName string, st *ast.StructType, pf *parsedPtrFile, visited map[string]bool, addressable bool) mutInfo {
	if st == nil || st.Fields == nil {
		return mutInfo{}
	}
	var best mutInfo
	for _, f := range st.Fields.List {
		if len(f.Names) == 0 {
			// Embedded field: check if embedded type is exported or promotes mutable methods.
			embMut := idx.typeMutabilityMode(f.Type, pf, visited, addressable)
			if embMut.level != mutNone {
				cand := mutInfo{
					level:  embMut.level,
					detail: fmt.Sprintf("embedded field in %s exposes %s", structName, embMut.detail),
				}
				best = combineMut(best, cand)
				if best.level == mutConfirmed {
					return best
				}
			}
			continue
		}
		for _, n := range f.Names {
			if !ast.IsExported(n.Name) {
				continue
			}
			fm := idx.typeMutabilityMode(f.Type, pf, visited, addressable)
			if fm.level != mutNone {
				cand := mutInfo{
					level:  fm.level,
					detail: fmt.Sprintf("exported field %s.%s exposes %s", structName, n.Name, fm.detail),
				}
				best = combineMut(best, cand)
				if best.level == mutConfirmed {
					return best
				}
			}
		}
	}
	return best
}

func (idx *ptrPkgIndex) interfaceMutability(ifaceName string, iface *ast.InterfaceType, pf *parsedPtrFile, visited map[string]bool) mutInfo {
	if iface == nil || iface.Methods == nil || len(iface.Methods.List) == 0 {
		// Empty interface `interface{}` / `any`: mutability depends on assigned/returned value.
		return mutInfo{}
	}
	var best mutInfo
	var explicitMethods []string
	for _, m := range iface.Methods.List {
		if len(m.Names) == 0 {
			// Embedded interface (e.g., `avl.ITree`).
			em := idx.typeMutability(m.Type, pf, visited)
			if em.level != mutNone {
				best = combineMut(best, mutInfo{
					level:  em.level,
					detail: fmt.Sprintf("interface %s embeds %s", ifaceName, em.detail),
				})
			}
			continue
		}
		for _, n := range m.Names {
			if n.Name != "" {
				explicitMethods = append(explicitMethods, n.Name)
			}
		}
	}
	if len(explicitMethods) == 0 || best.level == mutConfirmed {
		return best
	}

	// Check local types that declare all explicit methods of this interface.
	anyImpl := false
	allImplReadOnly := true
	for typeName := range idx.methods {
		methodMap := map[string]*pkgMethodInfo{}
		for _, mi := range idx.methods[typeName] {
			methodMap[mi.name] = mi
		}
		implements := true
		for _, req := range explicitMethods {
			if methodMap[req] == nil {
				implements = false
				break
			}
		}
		if !implements {
			continue
		}
		anyImpl = true
		for _, req := range explicitMethods {
			if methodMap[req].mutKind != methodReadOnly {
				allImplReadOnly = false
				break
			}
		}
	}
	if !anyImpl || !allImplReadOnly {
		return combineMut(best, mutInfo{
			level:  mutUnknown,
			detail: fmt.Sprintf("interface %s declares methods (%s) whose concrete mutability depends on backing value", ifaceName, strings.Join(explicitMethods, ", ")),
		})
	}
	return best
}

func (idx *ptrPkgIndex) pkgVarInitialMutability(pv *pkgStateVar) (valMut, slotMut mutInfo) {
	if pv.typeExpr != nil {
		valMut = combineMut(valMut, idx.typeMutability(pv.typeExpr, pv.file, map[string]bool{}))
		slotMut = combineMut(slotMut, idx.addressableTypeMutability(pv.typeExpr, pv.file, map[string]bool{}))
	}
	if pv.initExpr != nil {
		valMut = combineMut(valMut, idx.exprStaticMutability(pv.initExpr, pv.file))
		slotMut = combineMut(slotMut, idx.exprAddressableMutability(pv.initExpr, pv.file))
	}
	return valMut, slotMut
}

func (idx *ptrPkgIndex) pkgVarType(pv *pkgStateVar) (ast.Expr, *parsedPtrFile) {
	if pv.typeExpr != nil {
		return pv.typeExpr, pv.file
	}
	if pv.initExpr != nil {
		initE := unwrapParens(pv.initExpr)
		if u, ok := initE.(*ast.UnaryExpr); ok && u.Op == token.AND {
			if cl, ok := unwrapParens(u.X).(*ast.CompositeLit); ok && cl.Type != nil {
				return &ast.StarExpr{X: cl.Type}, pv.file
			}
		}
		if cl, ok := initE.(*ast.CompositeLit); ok && cl.Type != nil {
			return cl.Type, pv.file
		}
	}
	return nil, pv.file
}

// exprAddressableMutability infers mutability for an expression stored in an
// addressable package-level variable slot (including value structs and fixed arrays).
func (idx *ptrPkgIndex) exprAddressableMutability(expr ast.Expr, pf *parsedPtrFile) mutInfo {
	expr = unwrapParens(expr)
	if expr == nil {
		return mutInfo{}
	}
	if cl, ok := expr.(*ast.CompositeLit); ok && cl.Type != nil {
		return idx.addressableTypeMutability(cl.Type, pf, map[string]bool{})
	}
	return idx.exprStaticMutability(expr, pf)
}

// exprStaticMutability infers mutability from a package-level initializer or RHS expression.
func (idx *ptrPkgIndex) exprStaticMutability(expr ast.Expr, pf *parsedPtrFile) mutInfo {
	expr = unwrapParens(expr)
	if expr == nil {
		return mutInfo{}
	}
	if m, ok := isKnownMutableConstructor(expr, pf); ok {
		return m
	}
	switch e := expr.(type) {
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			if cl, ok := unwrapParens(e.X).(*ast.CompositeLit); ok && cl.Type != nil {
				return idx.pointerElemMutability(cl.Type, pf, map[string]bool{})
			}
			if id := ident(e.X); id != "" {
				if pv := idx.vars[id]; pv != nil && pv.typeExpr != nil {
					return idx.pointerElemMutability(pv.typeExpr, pv.file, map[string]bool{})
				}
			}
		}
	case *ast.CompositeLit:
		if e.Type != nil {
			return idx.typeMutability(e.Type, pf, map[string]bool{})
		}
	case *ast.CallExpr:
		if fnName := ident(e.Fun); fnName == "new" && len(e.Args) == 1 {
			return idx.pointerElemMutability(e.Args[0], pf, map[string]bool{})
		}
		if fnName := ident(e.Fun); fnName == "make" && len(e.Args) >= 1 {
			return idx.typeMutability(e.Args[0], pf, map[string]bool{})
		}
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			if alias := ident(sel.X); alias != "" && pf != nil {
				impPath := pf.imports[alias]
				if isKnownPPath(impPath) {
					return mutInfo{
						level:  mutUnknown,
						detail: fmt.Sprintf("value constructed by external /p/ package %q (%s.%s)", impPath, alias, sel.Sel.Name),
					}
				}
			}
		}
	case *ast.Ident:
		if pv := idx.vars[e.Name]; pv != nil {
			return pv.mut
		}
	}
	return mutInfo{}
}

// localPtrState tracks whether a local variable holds a persistent alias, a fresh
// allocation, or an uncertain value, together with its mutability and inferred type.
type localPtrState struct {
	origin   ptrOrigin
	mut      mutInfo
	typeExpr ast.Expr
	typeFile *parsedPtrFile
}

type ptrScopeFrame struct {
	vars map[string]localPtrState
}

type localPtrTracker struct {
	idx    *ptrPkgIndex
	file   *parsedPtrFile
	scopes []ptrScopeFrame
}

func newLocalPtrTracker(idx *ptrPkgIndex, pf *parsedPtrFile, fn *ast.FuncDecl) *localPtrTracker {
	fnScope := ptrScopeFrame{vars: map[string]localPtrState{}}
	if fn.Type != nil {
		if fn.Type.Params != nil {
			for _, f := range fn.Type.Params.List {
				for _, n := range f.Names {
					if n.Name != "" && n.Name != "_" {
						fnScope.vars[n.Name] = localPtrState{origin: originNone, typeExpr: f.Type, typeFile: pf}
					}
				}
			}
		}
		if fn.Type.Results != nil {
			for _, f := range fn.Type.Results.List {
				for _, n := range f.Names {
					if n.Name != "" && n.Name != "_" {
						fnScope.vars[n.Name] = localPtrState{origin: originNone, typeExpr: f.Type, typeFile: pf}
					}
				}
			}
		}
	}
	if fn.Recv != nil {
		for _, f := range fn.Recv.List {
			recvMut := idx.typeMutability(f.Type, pf, map[string]bool{})
			for _, n := range f.Names {
				if n.Name != "" && n.Name != "_" {
					// A method receiver may itself be persistent Realm state.
					st := localPtrState{origin: originPersistent, mut: recvMut, typeExpr: f.Type, typeFile: pf}
					fnScope.vars[n.Name] = st
				}
			}
		}
	}
	return &localPtrTracker{
		idx:    idx,
		file:   pf,
		scopes: []ptrScopeFrame{fnScope},
	}
}

func (lt *localPtrTracker) pushScope() {
	lt.scopes = append(lt.scopes, ptrScopeFrame{vars: map[string]localPtrState{}})
}

func (lt *localPtrTracker) popScope() {
	if len(lt.scopes) > 1 {
		lt.scopes = lt.scopes[:len(lt.scopes)-1]
	}
}

func (lt *localPtrTracker) clone() *localPtrTracker {
	cloned := make([]ptrScopeFrame, len(lt.scopes))
	for i, sc := range lt.scopes {
		m := make(map[string]localPtrState, len(sc.vars))
		for k, v := range sc.vars {
			m[k] = v
		}
		cloned[i] = ptrScopeFrame{vars: m}
	}
	return &localPtrTracker{
		idx:    lt.idx,
		file:   lt.file,
		scopes: cloned,
	}
}

func (lt *localPtrTracker) stateEqual(other *localPtrTracker) bool {
	if len(lt.scopes) != len(other.scopes) {
		return false
	}
	for i := range lt.scopes {
		if len(lt.scopes[i].vars) != len(other.scopes[i].vars) {
			return false
		}
		for k, v := range lt.scopes[i].vars {
			if ov, ok := other.scopes[i].vars[k]; !ok || ov.origin != v.origin || ov.mut != v.mut {
				return false
			}
		}
	}
	return true
}

func (lt *localPtrTracker) lookup(name string) (int, localPtrState, bool) {
	for i := len(lt.scopes) - 1; i >= 0; i-- {
		if st, ok := lt.scopes[i].vars[name]; ok {
			return i, st, true
		}
	}
	return -1, localPtrState{}, false
}

func (lt *localPtrTracker) declareLocal(name string, rhs ast.Expr) {
	if name == "" || name == "_" {
		return
	}
	var st localPtrState
	if rhs != nil {
		st = lt.resolveExpr(rhs)
	}
	lt.scopes[len(lt.scopes)-1].vars[name] = st
}

func (lt *localPtrTracker) assignLocal(name string, rhs ast.Expr) bool {
	frameIdx, _, ok := lt.lookup(name)
	if !ok {
		return false
	}
	var st localPtrState
	if rhs != nil {
		st = lt.resolveExpr(rhs)
	}
	lt.scopes[frameIdx].vars[name] = st
	return true
}

func (lt *localPtrTracker) mergeBranchResults(arms ...*localPtrTracker) {
	for i := range lt.scopes {
		for name, baseState := range lt.scopes[i].vars {
			merged := baseState
			changed := false
			for _, arm := range arms {
				if i >= len(arm.scopes) {
					continue
				}
				armState, ok := arm.scopes[i].vars[name]
				if !ok {
					changed = true
					continue
				}
				if armState.origin != baseState.origin || armState.mut.level != baseState.mut.level {
					changed = true
					merged.mut = combineMut(merged.mut, armState.mut)
				}
			}
			if changed {
				// Only mark uncertain if at least one path carried persistent/uncertain mutable state.
				if merged.mut.level != mutNone || baseState.origin == originPersistent || baseState.origin == originUncertain || anyArmPersistentOrUncertain(arms, i, name) {
					merged.origin = originUncertain
				}
			}
			lt.scopes[i].vars[name] = merged
		}
	}
}

func anyArmPersistentOrUncertain(arms []*localPtrTracker, scopeIdx int, name string) bool {
	for _, arm := range arms {
		if scopeIdx >= len(arm.scopes) {
			continue
		}
		if st, ok := arm.scopes[scopeIdx].vars[name]; ok {
			if st.origin == originPersistent || st.origin == originUncertain {
				return true
			}
		}
	}
	return false
}

func (lt *localPtrTracker) resolveExpr(expr ast.Expr) localPtrState {
	expr = unwrapParens(expr)
	if expr == nil {
		return localPtrState{}
	}

	switch e := expr.(type) {
	case *ast.TypeAssertExpr:
		st := lt.resolveExpr(e.X)
		if e.Type != nil {
			st.typeExpr = e.Type
			st.typeFile = lt.file
			st.mut = combineMut(st.mut, lt.idx.typeMutability(e.Type, lt.file, map[string]bool{}))
		}
		return st

	case *ast.Ident:
		if e.Name == "nil" {
			return localPtrState{origin: originNone}
		}
		if _, st, ok := lt.lookup(e.Name); ok {
			return st
		}
		if pv := lt.idx.vars[e.Name]; pv != nil {
			te, tf := lt.idx.pkgVarType(pv)
			if pv.assignUncert && pv.mut.level != mutConfirmed {
				return localPtrState{origin: originUncertain, mut: pv.mut, typeExpr: te, typeFile: tf}
			}
			return localPtrState{origin: originPersistent, mut: pv.mut, typeExpr: te, typeFile: tf}
		}
		return localPtrState{}

	case *ast.UnaryExpr:
		if e.Op == token.AND {
			inner := unwrapParens(e.X)
			if cl, ok := inner.(*ast.CompositeLit); ok {
				return lt.resolveCompositeLit(cl, true)
			}
			if id := ident(inner); id != "" {
				if _, st, ok := lt.lookup(id); ok {
					if st.typeExpr != nil {
						st.typeExpr = &ast.StarExpr{X: st.typeExpr}
					}
					return st
				}
				if pv := lt.idx.vars[id]; pv != nil {
					var m mutInfo
					te, tf := lt.idx.pkgVarType(pv)
					if te != nil {
						m = lt.idx.pointerElemMutability(te, tf, map[string]bool{})
						te = &ast.StarExpr{X: te}
					}
					m = combineMut(m, pv.mut)
					return localPtrState{origin: originPersistent, mut: m, typeExpr: te, typeFile: tf}
				}
			}
			if sel, ok := inner.(*ast.SelectorExpr); ok {
				base := lt.resolveExpr(sel.X)
				if base.origin == originPersistent || base.origin == originUncertain {
					fm, ft, ff := lt.resolveFieldMutabilityAndType(sel.X, sel.Sel.Name, true)
					if ft != nil {
						ft = &ast.StarExpr{X: ft}
					}
					return localPtrState{origin: base.origin, mut: fm, typeExpr: ft, typeFile: ff}
				}
				return localPtrState{origin: originFresh}
			}
			if ix, ok := inner.(*ast.IndexExpr); ok {
				base := lt.resolveExpr(ix.X)
				if base.origin == originPersistent || base.origin == originUncertain {
					return localPtrState{origin: base.origin, mut: base.mut}
				}
				return localPtrState{origin: originFresh}
			}
		}
		return localPtrState{}

	case *ast.CompositeLit:
		return lt.resolveCompositeLit(e, false)

	case *ast.SelectorExpr:
		base := lt.resolveExpr(e.X)
		if base.origin == originPersistent || base.origin == originUncertain {
			fm, ft, ff := lt.resolveFieldMutabilityAndType(e.X, e.Sel.Name, false)
			return localPtrState{origin: base.origin, mut: fm, typeExpr: ft, typeFile: ff}
		}
		return localPtrState{}

	case *ast.IndexExpr:
		base := lt.resolveExpr(e.X)
		if base.origin == originPersistent || base.origin == originUncertain {
			return localPtrState{origin: base.origin, mut: base.mut}
		}
		return localPtrState{}

	case *ast.SliceExpr:
		base := lt.resolveExpr(e.X)
		if base.origin == originPersistent || base.origin == originUncertain {
			return localPtrState{origin: base.origin, mut: base.mut}
		}
		return localPtrState{}

	case *ast.CallExpr:
		// Known fresh constructors (`avl.NewTree()`, `bptree.NewBPTree32()`, `new(T)`, `make(...)`).
		if m, ok := isKnownMutableConstructor(e, lt.file); ok {
			return localPtrState{origin: originFresh, mut: m}
		}
		if fnName := ident(e.Fun); fnName != "" {
			if fnName == "new" && len(e.Args) == 1 {
				return localPtrState{origin: originFresh, mut: lt.idx.pointerElemMutability(e.Args[0], lt.file, map[string]bool{})}
			}
			if fnName == "make" && len(e.Args) >= 1 {
				return localPtrState{origin: originFresh, mut: lt.idx.typeMutability(e.Args[0], lt.file, map[string]bool{})}
			}
			if isBuiltinTypeName(fnName) || lt.idx.types[fnName] != nil {
				if len(e.Args) == 1 {
					return lt.resolveExpr(e.Args[0])
				}
				return localPtrState{}
			}
			// Calling a package helper function: interprocedural alias cannot be proven safe.
			if rets, ok := lt.idx.funcRetTypes[fnName]; ok && len(rets) > 0 {
				m := lt.idx.typeMutability(rets[0], lt.file, map[string]bool{})
				return localPtrState{origin: originUncertain, mut: m}
			}
			return localPtrState{origin: originUncertain}
		}
		if sel, ok := e.Fun.(*ast.SelectorExpr); ok {
			// Check if calling a known read-only method (e.g., tree.Size(), tree.Has(k)).
			if isKnownPReadOnlyMethod(sel.Sel.Name) {
				if sel.Sel.Name == "Get" || sel.Sel.Name == "GetByIndex" {
					// tree.Get(k) returns an `any` value that was stored in the persistent tree.
					base := lt.resolveExpr(sel.X)
					if base.origin == originPersistent || base.origin == originUncertain {
						return localPtrState{origin: originUncertain}
					}
				}
				return localPtrState{origin: originNone}
			}
			// Calling a method on persistent state -> uncertain unless known scalar return.
			base := lt.resolveExpr(sel.X)
			if base.origin == originPersistent || base.origin == originUncertain {
				return localPtrState{origin: originUncertain}
			}
		}
		return localPtrState{origin: originUncertain}
	}
	return localPtrState{}
}

// resolveCompositeLit checks whether a composite literal wraps any persistent
// or uncertain mutable state (e.g., `&Container{Items: store}`, `Wrapper{Data: tree}`,
// or map literals with persistent keys/values).
func (lt *localPtrTracker) resolveCompositeLit(cl *ast.CompositeLit, addrTaken bool) localPtrState {
	var bestOrigin ptrOrigin = originFresh
	var wrappedMut mutInfo

	checkChild := func(val ast.Expr) {
		st := lt.resolveExpr(val)
		if st.origin == originPersistent && st.mut.level != mutNone {
			bestOrigin = originPersistent
			wrappedMut = combineMut(wrappedMut, st.mut)
		} else if st.origin == originUncertain && st.mut.level != mutNone {
			if bestOrigin != originPersistent {
				bestOrigin = originUncertain
			}
			wrappedMut = combineMut(wrappedMut, st.mut)
		}
	}

	for _, elt := range cl.Elts {
		if kv, ok := elt.(*ast.KeyValueExpr); ok {
			checkChild(kv.Key)
			checkChild(kv.Value)
		} else {
			checkChild(elt)
		}
	}

	if bestOrigin == originPersistent || bestOrigin == originUncertain {
		return localPtrState{origin: bestOrigin, mut: wrappedMut, typeExpr: cl.Type, typeFile: lt.file}
	}

	// Purely fresh allocation with no persistent inner aliases.
	var freshMut mutInfo
	var te ast.Expr = cl.Type
	if cl.Type != nil {
		if addrTaken {
			freshMut = lt.idx.pointerElemMutability(cl.Type, lt.file, map[string]bool{})
			te = &ast.StarExpr{X: cl.Type}
		} else {
			freshMut = lt.idx.typeMutability(cl.Type, lt.file, map[string]bool{})
		}
	}
	return localPtrState{origin: originFresh, mut: freshMut, typeExpr: te, typeFile: lt.file}
}

func (lt *localPtrTracker) resolveFieldMutabilityAndType(baseExpr ast.Expr, fieldName string, addrTaken bool) (mutInfo, ast.Expr, *parsedPtrFile) {
	baseType, _ := lt.inferStructTypeName(baseExpr)
	if baseType == "" {
		return mutInfo{}, nil, nil
	}
	td := lt.idx.types[baseType]
	if td == nil {
		return mutInfo{}, nil, nil
	}
	st, ok := td.spec.Type.(*ast.StructType)
	if !ok || st.Fields == nil {
		return mutInfo{}, nil, nil
	}
	for _, f := range st.Fields.List {
		matched := false
		if len(f.Names) == 0 {
			// Embedded field name matches the type's identifier.
			ft := unwrapParens(f.Type)
			if star, ok := ft.(*ast.StarExpr); ok {
				ft = unwrapParens(star.X)
			}
			if sel, ok := ft.(*ast.SelectorExpr); ok && sel.Sel.Name == fieldName {
				matched = true
			} else if ident(ft) == fieldName {
				matched = true
			}
		} else {
			for _, n := range f.Names {
				if n.Name == fieldName {
					matched = true
					break
				}
			}
		}
		if matched {
			if addrTaken {
				return lt.idx.pointerElemMutability(f.Type, td.file, map[string]bool{}), f.Type, td.file
			}
			return lt.idx.typeMutability(f.Type, td.file, map[string]bool{}), f.Type, td.file
		}
	}
	return mutInfo{}, nil, nil
}

func (lt *localPtrTracker) inferExprType(expr ast.Expr) (ast.Expr, *parsedPtrFile) {
	expr = unwrapParens(expr)
	if expr == nil {
		return nil, nil
	}
	switch e := expr.(type) {
	case *ast.TypeAssertExpr:
		if e.Type != nil {
			return e.Type, lt.file
		}
		return lt.inferExprType(e.X)
	case *ast.Ident:
		if _, st, ok := lt.lookup(e.Name); ok && st.typeExpr != nil {
			return st.typeExpr, st.typeFile
		}
		if pv := lt.idx.vars[e.Name]; pv != nil {
			return lt.idx.pkgVarType(pv)
		}
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			inner, pf := lt.inferExprType(e.X)
			if inner != nil {
				return &ast.StarExpr{X: inner}, pf
			}
		}
	case *ast.StarExpr:
		inner, pf := lt.inferExprType(e.X)
		if star, ok := unwrapParens(inner).(*ast.StarExpr); ok {
			return star.X, pf
		}
	case *ast.CompositeLit:
		return e.Type, lt.file
	case *ast.SelectorExpr:
		_, ft, ff := lt.resolveFieldMutabilityAndType(e.X, e.Sel.Name, false)
		return ft, ff
	}
	return nil, nil
}

func (lt *localPtrTracker) inferStructTypeName(expr ast.Expr) (string, *parsedPtrFile) {
	te, pf := lt.inferExprType(expr)
	if te == nil {
		return "", nil
	}
	t, _ := extractReceiverType(te)
	return t, pf
}

func (lt *localPtrTracker) isLocal(name string) bool {
	_, _, ok := lt.lookup(name)
	return ok
}

// collectPkgVarMutations runs Pass 1 across all functions to propagate
// mutability into package-level variables assigned inside functions (e.g., init).
// Returns true if any package-level variable state changed.
func (idx *ptrPkgIndex) collectPkgVarMutations() bool {
	changed := false
	for _, pf := range idx.files {
		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			lt := newLocalPtrTracker(idx, pf, fn)
			var walkStmts func(t *localPtrTracker, stmts []ast.Stmt)
			var walkStmt func(t *localPtrTracker, stmt ast.Stmt)

			walkStmts = func(t *localPtrTracker, stmts []ast.Stmt) {
				for _, stmt := range stmts {
					walkStmt(t, stmt)
				}
			}

			walkStmt = func(t *localPtrTracker, stmt ast.Stmt) {
				switch s := stmt.(type) {
				case *ast.AssignStmt:
					for i, lhs := range s.Lhs {
						lhsName := ident(lhs)
						if lhsName == "" || lhsName == "_" {
							continue
						}
						var rhs ast.Expr
						if i < len(s.Rhs) {
							rhs = s.Rhs[i]
						}
						if s.Tok == token.DEFINE {
							t.declareLocal(lhsName, rhs)
							continue
						}
						if t.assignLocal(lhsName, rhs) {
							continue
						}
						if rhs != nil {
							if pv := idx.vars[lhsName]; pv != nil {
								st := t.resolveExpr(rhs)
								nextMut := pv.mut
								if st.mut.level != mutNone {
									nextMut = combineMut(nextMut, st.mut)
								} else if m := idx.exprStaticMutability(rhs, pf); m.level != mutNone {
									nextMut = combineMut(nextMut, m)
								}
								if nextMut != pv.mut {
									pv.mut = nextMut
									changed = true
								}
								if st.origin == originUncertain && pv.mut.level == mutNone && !pv.assignUncert {
									pv.assignUncert = true
									if pv.uncertainNode == nil {
										pv.uncertainNode = s
									}
									changed = true
								}
							}
						}
					}
				case *ast.DeclStmt:
					if gd, ok := s.Decl.(*ast.GenDecl); ok {
						for _, spec := range gd.Specs {
							switch sp := spec.(type) {
							case *ast.ValueSpec:
								for i, name := range sp.Names {
									if gd.Tok == token.VAR && i < len(sp.Values) {
										t.declareLocal(name.Name, sp.Values[i])
									} else {
										t.declareLocal(name.Name, nil)
									}
								}
							case *ast.TypeSpec:
								if sp.Name != nil {
									t.declareLocal(sp.Name.Name, nil)
								}
							}
						}
					}
				case *ast.BlockStmt:
					t.pushScope()
					walkStmts(t, s.List)
					t.popScope()
				case *ast.IfStmt:
					t.pushScope()
					if s.Init != nil {
						walkStmt(t, s.Init)
					}
					thenT := t.clone()
					thenT.pushScope()
					walkStmts(thenT, s.Body.List)
					thenT.popScope()
					arms := []*localPtrTracker{thenT}
					if s.Else != nil {
						elseT := t.clone()
						elseT.pushScope()
						walkStmt(elseT, s.Else)
						elseT.popScope()
						arms = append(arms, elseT)
					}
					t.mergeBranchResults(arms...)
					t.popScope()
				case *ast.ForStmt:
					t.pushScope()
					if s.Init != nil {
						walkStmt(t, s.Init)
					}
					for {
						prev := t.clone()
						loopT := t.clone()
						loopT.pushScope()
						walkStmts(loopT, s.Body.List)
						if s.Post != nil {
							walkStmt(loopT, s.Post)
						}
						loopT.popScope()
						t.mergeBranchResults(loopT)
						if t.stateEqual(prev) {
							break
						}
					}
					t.popScope()
				case *ast.RangeStmt:
					t.pushScope()
					for {
						prev := t.clone()
						loopT := t.clone()
						loopT.pushScope()
						if s.Tok == token.DEFINE {
							if k := ident(s.Key); k != "" {
								loopT.declareLocal(k, nil)
							}
							if v := ident(s.Value); v != "" {
								loopT.declareLocal(v, nil)
							}
						}
						walkStmts(loopT, s.Body.List)
						loopT.popScope()
						t.mergeBranchResults(loopT)
						if t.stateEqual(prev) {
							break
						}
					}
					t.popScope()
				case *ast.SwitchStmt:
					t.pushScope()
					if s.Init != nil {
						walkStmt(t, s.Init)
					}
					var arms []*localPtrTracker
					for _, cl := range s.Body.List {
						cc, ok := cl.(*ast.CaseClause)
						if !ok {
							continue
						}
						ct := t.clone()
						ct.pushScope()
						walkStmts(ct, cc.Body)
						ct.popScope()
						arms = append(arms, ct)
					}
					t.mergeBranchResults(arms...)
					t.popScope()
				case *ast.TypeSwitchStmt:
					t.pushScope()
					if s.Init != nil {
						walkStmt(t, s.Init)
					}
					if s.Assign != nil {
						walkStmt(t, s.Assign)
					}
					var arms []*localPtrTracker
					for _, cl := range s.Body.List {
						cc, ok := cl.(*ast.CaseClause)
						if !ok {
							continue
						}
						ct := t.clone()
						ct.pushScope()
						walkStmts(ct, cc.Body)
						ct.popScope()
						arms = append(arms, ct)
					}
					t.mergeBranchResults(arms...)
					t.popScope()
				case *ast.LabeledStmt:
					walkStmt(t, s.Stmt)
				}
			}

			walkStmts(lt, fn.Body.List)
		}
	}
	return changed
}

func (idx *ptrPkgIndex) analyzeExportedGetter(
	pf *parsedPtrFile,
	fn *ast.FuncDecl,
	emitFinding func(n ast.Node, fnName, protected, reason string),
	emitIncomplete func(n ast.Node, fnName, protected, reason string),
) {
	fnName := fn.Name.Name

	// Expand return types and named results aligned by return slot index.
	var retTypes []ast.Expr
	var namedResults []string
	for _, field := range fn.Type.Results.List {
		if len(field.Names) == 0 {
			retTypes = append(retTypes, field.Type)
			namedResults = append(namedResults, "")
		} else {
			for _, n := range field.Names {
				retTypes = append(retTypes, field.Type)
				if n.Name != "_" {
					namedResults = append(namedResults, n.Name)
				} else {
					namedResults = append(namedResults, "")
				}
			}
		}
	}

	retMut := make([]mutInfo, len(retTypes))
	anyInterestingReturn := false
	for i, rt := range retTypes {
		retMut[i] = idx.typeMutability(rt, pf, map[string]bool{})
		if retMut[i].level != mutNone || isAnyOrEmptyInterface(rt) || idx.typeContainsAnyOrInterface(rt, pf, map[string]bool{}) {
			anyInterestingReturn = true
		}
	}
	if !anyInterestingReturn {
		return
	}

	lt := newLocalPtrTracker(idx, pf, fn)

	evaluateReturnSlot := func(ret *ast.ReturnStmt, slotIdx int, st localPtrState) {
		var slotTypeMut mutInfo
		var slotIsAny bool
		if slotIdx < len(retMut) {
			slotTypeMut = retMut[slotIdx]
			slotIsAny = isAnyOrEmptyInterface(retTypes[slotIdx]) || idx.typeContainsAnyOrInterface(retTypes[slotIdx], pf, map[string]bool{})
		}
		effMut := combineMut(slotTypeMut, st.mut)

		switch st.origin {
		case originFresh:
			// Fresh allocation with no persistent inner alias is safe.
			return
		case originNone:
			// Scalar / nil return is safe.
			return
		case originPersistent:
			switch effMut.level {
			case mutConfirmed:
				emitFinding(ret, fnName, "",
					fmt.Sprintf("exported function %q returns persistent mutable state (%s)", fnName, effMut.detail))
			case mutUnknown:
				emitIncomplete(ret, fnName, "",
					fmt.Sprintf("exported function %q returns persistent state whose mutability could not be proven safe (%s)", fnName, effMut.detail))
			}
		case originUncertain:
			if effMut.level != mutNone {
				emitIncomplete(ret, fnName, "",
					fmt.Sprintf("exported function %q returns uncertain or helper-derived mutable state (%s)", fnName, effMut.detail))
			} else if slotIsAny {
				emitIncomplete(ret, fnName, "",
					fmt.Sprintf("exported function %q returns uncertain interface/any value that may alias mutable state", fnName))
			}
		}
	}

	checkReturn := func(t *localPtrTracker, ret *ast.ReturnStmt) {
		if len(ret.Results) == 0 {
			for i, name := range namedResults {
				if name == "" {
					continue
				}
				st := t.scopes[0].vars[name]
				evaluateReturnSlot(ret, i, st)
			}
			return
		}
		// Multi-value return from a single call: `return helper()`.
		if len(ret.Results) == 1 && len(retTypes) > 1 {
			st := t.resolveExpr(ret.Results[0])
			for i := range retTypes {
				evaluateReturnSlot(ret, i, st)
			}
			return
		}
		for i, res := range ret.Results {
			st := t.resolveExpr(res)
			evaluateReturnSlot(ret, i, st)
		}
	}

	var walkStmts func(t *localPtrTracker, stmts []ast.Stmt)
	var walkStmt func(t *localPtrTracker, stmt ast.Stmt)

	walkStmts = func(t *localPtrTracker, stmts []ast.Stmt) {
		for _, stmt := range stmts {
			walkStmt(t, stmt)
		}
	}

	walkStmt = func(t *localPtrTracker, stmt ast.Stmt) {
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			for i, lhs := range s.Lhs {
				lhsName := ident(lhs)
				if lhsName == "" || lhsName == "_" {
					continue
				}
				var rhs ast.Expr
				if i < len(s.Rhs) {
					rhs = s.Rhs[i]
				}
				if s.Tok == token.DEFINE {
					t.declareLocal(lhsName, rhs)
				} else {
					t.assignLocal(lhsName, rhs)
				}
			}
		case *ast.DeclStmt:
			if gd, ok := s.Decl.(*ast.GenDecl); ok {
				for _, spec := range gd.Specs {
					switch sp := spec.(type) {
					case *ast.ValueSpec:
						for i, name := range sp.Names {
							if gd.Tok == token.VAR && i < len(sp.Values) {
								t.declareLocal(name.Name, sp.Values[i])
							} else {
								t.declareLocal(name.Name, nil)
							}
						}
					case *ast.TypeSpec:
						if sp.Name != nil {
							t.declareLocal(sp.Name.Name, nil)
						}
					}
				}
			}
		case *ast.ReturnStmt:
			checkReturn(t, s)
		case *ast.BlockStmt:
			t.pushScope()
			walkStmts(t, s.List)
			t.popScope()
		case *ast.IfStmt:
			t.pushScope()
			if s.Init != nil {
				walkStmt(t, s.Init)
			}
			thenT := t.clone()
			thenT.pushScope()
			walkStmts(thenT, s.Body.List)
			thenT.popScope()
			arms := []*localPtrTracker{thenT}
			if s.Else != nil {
				elseT := t.clone()
				elseT.pushScope()
				walkStmt(elseT, s.Else)
				elseT.popScope()
				arms = append(arms, elseT)
			}
			t.mergeBranchResults(arms...)
			t.popScope()
		case *ast.ForStmt:
			t.pushScope()
			if s.Init != nil {
				walkStmt(t, s.Init)
			}
			for {
				prev := t.clone()
				loopT := t.clone()
				loopT.pushScope()
				walkStmts(loopT, s.Body.List)
				if s.Post != nil {
					walkStmt(loopT, s.Post)
				}
				loopT.popScope()
				t.mergeBranchResults(loopT)
				if t.stateEqual(prev) {
					break
				}
			}
			t.popScope()
		case *ast.RangeStmt:
			t.pushScope()
			for {
				prev := t.clone()
				loopT := t.clone()
				loopT.pushScope()
				if s.Tok == token.DEFINE {
					if k := ident(s.Key); k != "" {
						loopT.declareLocal(k, nil)
					}
					if v := ident(s.Value); v != "" {
						loopT.declareLocal(v, nil)
					}
				}
				walkStmts(loopT, s.Body.List)
				loopT.popScope()
				t.mergeBranchResults(loopT)
				if t.stateEqual(prev) {
					break
				}
			}
			t.popScope()
		case *ast.SwitchStmt:
			t.pushScope()
			if s.Init != nil {
				walkStmt(t, s.Init)
			}
			var arms []*localPtrTracker
			for _, cl := range s.Body.List {
				cc, ok := cl.(*ast.CaseClause)
				if !ok {
					continue
				}
				ct := t.clone()
				ct.pushScope()
				walkStmts(ct, cc.Body)
				ct.popScope()
				arms = append(arms, ct)
			}
			t.mergeBranchResults(arms...)
			t.popScope()
		case *ast.TypeSwitchStmt:
			t.pushScope()
			if s.Init != nil {
				walkStmt(t, s.Init)
			}
			if s.Assign != nil {
				walkStmt(t, s.Assign)
			}
			var arms []*localPtrTracker
			for _, cl := range s.Body.List {
				cc, ok := cl.(*ast.CaseClause)
				if !ok {
					continue
				}
				ct := t.clone()
				ct.pushScope()
				walkStmts(ct, cc.Body)
				ct.popScope()
				arms = append(arms, ct)
			}
			t.mergeBranchResults(arms...)
			t.popScope()
		case *ast.LabeledStmt:
			walkStmt(t, s.Stmt)
		case *ast.BranchStmt:
			if s.Tok == token.GOTO || s.Tok == token.FALLTHROUGH {
				emitIncomplete(s, fnName, "", fmt.Sprintf("%s statement prevents reliable mutable-pointer flow tracking", s.Tok.String()))
			}
		}
	}

	walkStmts(lt, fn.Body.List)
}

func (idx *ptrPkgIndex) typeContainsAnyOrInterface(expr ast.Expr, pf *parsedPtrFile, visited map[string]bool) bool {
	if expr == nil {
		return false
	}
	expr = unwrapParens(expr)
	switch t := expr.(type) {
	case *ast.StarExpr:
		return idx.typeContainsAnyOrInterface(t.X, pf, visited)
	case *ast.ArrayType:
		return idx.typeContainsAnyOrInterface(t.Elt, pf, visited)
	case *ast.MapType:
		return idx.typeContainsAnyOrInterface(t.Key, pf, visited) || idx.typeContainsAnyOrInterface(t.Value, pf, visited)
	case *ast.InterfaceType:
		return true
	case *ast.Ident:
		if t.Name == "any" {
			return true
		}
		if visited[t.Name] {
			return false
		}
		visited[t.Name] = true
		defer delete(visited, t.Name)
		if td := idx.types[t.Name]; td != nil {
			return idx.typeContainsAnyOrInterface(td.spec.Type, td.file, visited)
		}
	case *ast.StructType:
		if t.Fields == nil {
			return false
		}
		for _, f := range t.Fields.List {
			if len(f.Names) == 0 {
				if idx.typeContainsAnyOrInterface(f.Type, pf, visited) {
					return true
				}
				continue
			}
			for _, n := range f.Names {
				if ast.IsExported(n.Name) && idx.typeContainsAnyOrInterface(f.Type, pf, visited) {
					return true
				}
			}
		}
	}
	return false
}

func isAnyOrEmptyInterface(expr ast.Expr) bool {
	expr = unwrapParens(expr)
	if id := ident(expr); id == "any" {
		return true
	}
	if iface, ok := expr.(*ast.InterfaceType); ok {
		return iface.Methods == nil || len(iface.Methods.List) == 0
	}
	return false
}

func isBuiltinTypeName(name string) bool {
	switch name {
	case "bool", "byte", "complex64", "complex128", "error", "float32", "float64",
		"int", "int8", "int16", "int32", "int64", "rune", "string",
		"uint", "uint8", "uint16", "uint32", "uint64", "uintptr",
		"address", "realm", "any":
		return true
	default:
		return false
	}
}
