package analysis

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/gnolang/gno/gnovm/pkg/parser"
	"github.com/jotel-dev/edgecase/internal/intake"
)

// DetectorBankerCapabilityLeak identifies Edgecase's persistent
// BankerTypeRealmSend / BankerTypeRealmIssue capability-leak detector.
const DetectorBankerCapabilityLeak = "analysis/banker-capability-leak"

const bankerImportPath = "chain/banker"

// CheckBankerCapabilityLeakSnapshot verifies snap and inspects its production
// .gno files for persistent banker capabilities (BankerTypeRealmSend and
// BankerTypeRealmIssue) escaping via exported package variables, exported
// function/method returns, or caller-supplied callbacks.
//
// Safe patterns (NewReadonlyBanker, BankerTypeOriginSend, local ephemeral use,
// and unexposed unexported package variables) are not flagged. Unresolved
// escape paths (external /p/ or /r/ delegation, struct/map/slice storage,
// branch-uncertain values, or helper chains) are reported in Result.Incomplete.
func CheckBankerCapabilityLeakSnapshot(snap intake.Snapshot) (Result, error) {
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

	result, err := checkBankerCapabilityLeakFiles(files)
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

type parsedBankerFile struct {
	name            string
	file            *ast.File
	bankerIdent     string
	bankerDot       bool
	externalImports map[string]string
}

type pkgBankerVar struct {
	name            string
	exported        bool
	holdsPrivileged bool
	uncertain       bool
	declNode        ast.Node
	assignNode      ast.Node
	uncertainNode   ast.Node
	reason          string
}

type localVarState struct {
	privType   string
	uncertain  bool
	isCallback bool
}

type scopeFrame struct {
	vars map[string]localVarState
}

type localBankerTracker struct {
	bankerIdent string
	pkgVars     map[string]*pkgBankerVar
	scopes      []scopeFrame
}

func newLocalBankerTracker(fn *ast.FuncDecl, bankerIdent string, pkgVars map[string]*pkgBankerVar, pkgFuncTypes map[string]bool) *localBankerTracker {
	fnScope := scopeFrame{vars: map[string]localVarState{}}
	if fn.Type != nil {
		if fn.Type.Params != nil {
			for _, f := range fn.Type.Params.List {
				isCallback := false
				if _, isFnType := f.Type.(*ast.FuncType); isFnType {
					isCallback = true
				} else if typeName := ident(f.Type); typeName != "" && pkgFuncTypes[typeName] {
					isCallback = true
				}
				for _, n := range f.Names {
					if n.Name != "" && n.Name != "_" {
						fnScope.vars[n.Name] = localVarState{isCallback: isCallback}
					}
				}
			}
		}
		if fn.Type.Results != nil {
			for _, f := range fn.Type.Results.List {
				for _, n := range f.Names {
					if n.Name != "" && n.Name != "_" {
						fnScope.vars[n.Name] = localVarState{}
					}
				}
			}
		}
	}
	if fn.Recv != nil {
		for _, f := range fn.Recv.List {
			for _, n := range f.Names {
				if n.Name != "" && n.Name != "_" {
					fnScope.vars[n.Name] = localVarState{}
				}
			}
		}
	}
	return &localBankerTracker{
		bankerIdent: bankerIdent,
		pkgVars:     pkgVars,
		scopes:      []scopeFrame{fnScope},
	}
}

func (lt *localBankerTracker) pushScope() {
	lt.scopes = append(lt.scopes, scopeFrame{vars: map[string]localVarState{}})
}

func (lt *localBankerTracker) popScope() {
	if len(lt.scopes) > 1 {
		lt.scopes = lt.scopes[:len(lt.scopes)-1]
	}
}

func (lt *localBankerTracker) clone() *localBankerTracker {
	cloned := make([]scopeFrame, len(lt.scopes))
	for i, sc := range lt.scopes {
		m := make(map[string]localVarState, len(sc.vars))
		for k, v := range sc.vars {
			m[k] = v
		}
		cloned[i] = scopeFrame{vars: m}
	}
	return &localBankerTracker{
		bankerIdent: lt.bankerIdent,
		pkgVars:     lt.pkgVars,
		scopes:      cloned,
	}
}

func (lt *localBankerTracker) lookup(name string) (frameIdx int, state localVarState, isLocal bool) {
	for i := len(lt.scopes) - 1; i >= 0; i-- {
		if st, ok := lt.scopes[i].vars[name]; ok {
			return i, st, true
		}
	}
	return -1, localVarState{}, false
}

func (lt *localBankerTracker) isLocal(name string) bool {
	_, _, ok := lt.lookup(name)
	return ok
}

func (lt *localBankerTracker) isBankerShadowed() bool {
	return lt.bankerIdent != "" && lt.isLocal(lt.bankerIdent)
}

func (lt *localBankerTracker) isCallbackParam(name string) bool {
	_, st, ok := lt.lookup(name)
	return ok && st.isCallback
}

func (lt *localBankerTracker) stateEqual(other *localBankerTracker) bool {
	if len(lt.scopes) != len(other.scopes) {
		return false
	}
	for i := range lt.scopes {
		if len(lt.scopes[i].vars) != len(other.scopes[i].vars) {
			return false
		}
		for k, v := range lt.scopes[i].vars {
			if ov, ok := other.scopes[i].vars[k]; !ok || ov != v {
				return false
			}
		}
	}
	return true
}

func unwrapParens(expr ast.Expr) ast.Expr {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			return expr
		}
		expr = p.X
	}
}

// resolveExpr classifies expr as privileged ("BankerType..."), uncertain, or neither.
// Lexical local scopes strictly shadow outer scopes and package-level variables.
func (lt *localBankerTracker) resolveExpr(expr ast.Expr) (privType string, isUncertain bool) {
	expr = unwrapParens(expr)
	if expr == nil {
		return "", false
	}
	if ta, ok := expr.(*ast.TypeAssertExpr); ok {
		return lt.resolveExpr(ta.X)
	}
	if !lt.isBankerShadowed() {
		if bt, ok := isPrivilegedBankerCall(expr, lt.bankerIdent); ok {
			return bt, false
		}
	}
	if id := ident(expr); id != "" {
		if _, st, ok := lt.lookup(id); ok {
			return st.privType, st.uncertain
		}
		if pv := lt.pkgVars[id]; pv != nil {
			if pv.holdsPrivileged {
				return "BankerTypeRealmSend/BankerTypeRealmIssue", false
			}
			if pv.uncertain {
				return "", true
			}
		}
	}
	return "", false
}

func (lt *localBankerTracker) declareLocal(name string, rhs ast.Expr) {
	if name == "" || name == "_" {
		return
	}
	var st localVarState
	if rhs != nil {
		bt, unc := lt.resolveExpr(rhs)
		st = localVarState{privType: bt, uncertain: unc}
	}
	lt.scopes[len(lt.scopes)-1].vars[name] = st
}

func (lt *localBankerTracker) assignLocal(name string, rhs ast.Expr) bool {
	frameIdx, _, ok := lt.lookup(name)
	if !ok {
		return false
	}
	bt, unc := lt.resolveExpr(rhs)
	lt.scopes[frameIdx].vars[name] = localVarState{privType: bt, uncertain: unc}
	return true
}

// mergeBranchResults marks any outer variable in base whose banker state changed or became
// uncertain in any branch arm as uncertain, clears callback status if overwritten, and
// discards branch-local declarations.
func (lt *localBankerTracker) mergeBranchResults(arms ...*localBankerTracker) {
	for i := range lt.scopes {
		for name, baseState := range lt.scopes[i].vars {
			merged := baseState
			bankerChanged := false
			for _, arm := range arms {
				if i >= len(arm.scopes) {
					continue
				}
				armState, ok := arm.scopes[i].vars[name]
				if !ok {
					bankerChanged = true
					merged.isCallback = false
					continue
				}
				if armState.uncertain || armState.privType != baseState.privType {
					bankerChanged = true
				}
				if !armState.isCallback {
					merged.isCallback = false
				}
			}
			if bankerChanged {
				merged.privType = ""
				merged.uncertain = true
			}
			lt.scopes[i].vars[name] = merged
		}
	}
}

func (lt *localBankerTracker) containsPrivOrUncertain(root ast.Node) (hasPriv, hasUncertain bool) {
	ast.Inspect(root, func(n ast.Node) bool {
		if hasUncertain {
			return false
		}
		expr, ok := n.(ast.Expr)
		if !ok {
			return true
		}
		bt, unc := lt.resolveExpr(expr)
		if unc {
			hasUncertain = true
			return false
		}
		if bt != "" {
			hasPriv = true
		}
		return true
	})
	return hasPriv, hasUncertain
}

func checkBankerCapabilityLeakFiles(files []sourceFile) (Result, error) {
	var result Result
	set := token.NewFileSet()
	pkg := ""
	pkgBindings := map[string]bool{}
	pkgVars := map[string]*pkgBankerVar{}
	pkgFuncTypes := map[string]bool{}
	parsed := make([]parsedBankerFile, 0, len(files))

	for _, sf := range files {
		file, err := parser.ParseFile(set, sf.name, sf.src, 0)
		if err != nil {
			return result, err
		}
		if pkg != "" && pkg != file.Name.Name {
			return result, fmt.Errorf("mixed production packages")
		}
		pkg = file.Name.Name

		pf := parsedBankerFile{
			name:            sf.name,
			file:            file,
			externalImports: map[string]string{},
		}
		for _, imp := range file.Imports {
			impPath := strings.Trim(imp.Path.Value, `"`)
			alias := ""
			if imp.Name != nil {
				alias = imp.Name.Name
			}
			if impPath == bankerImportPath {
				switch alias {
				case "_":
				case ".":
					pf.bankerDot = true
				case "":
					pf.bankerIdent = "banker"
				default:
					pf.bankerIdent = alias
				}
				continue
			}
			if alias != "_" && alias != "." {
				identName := alias
				if identName == "" {
					if idx := strings.LastIndex(impPath, "/"); idx >= 0 {
						identName = impPath[idx+1:]
					} else {
						identName = impPath
					}
				}
				pf.externalImports[identName] = impPath
			}
		}

		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name != nil {
					pkgBindings[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch sp := spec.(type) {
					case *ast.ValueSpec:
						for i, n := range sp.Names {
							pkgBindings[n.Name] = true
							if d.Tok == token.VAR {
								pv := &pkgBankerVar{
									name:     n.Name,
									exported: ast.IsExported(n.Name),
									declNode: n,
								}
								if i < len(sp.Values) && pf.bankerIdent != "" {
									if bt, ok := isPrivilegedBankerCall(sp.Values[i], pf.bankerIdent); ok {
										pv.holdsPrivileged = true
										pv.assignNode = sp.Values[i]
										pv.reason = fmt.Sprintf("exported package variable %q exposes persistent %s capability", n.Name, bt)
									}
								}
								pkgVars[n.Name] = pv
							}
						}
					case *ast.TypeSpec:
						if sp.Name != nil {
							pkgBindings[sp.Name.Name] = true
							if _, isFnType := sp.Type.(*ast.FuncType); isFnType {
								pkgFuncTypes[sp.Name.Name] = true
							}
						}
					}
				}
			}
		}
		parsed = append(parsed, pf)
	}

	// Pass 1: discover package-level variables assigned a privileged banker inside functions.
	// Respect lexical scoping so nested-block locals do not hide outer package variables.
	for _, pf := range parsed {
		if pf.bankerIdent == "" || pf.bankerDot || pkgBindings[pf.bankerIdent] {
			continue
		}
		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			collectPkgVarPrivilegedAssignments(fn, pf.bankerIdent, pkgVars, pkgFuncTypes)
		}
	}

	// Report exported package variables holding a privileged or branch-uncertain banker.
	seenPos := map[token.Pos]struct{}{}
	for _, pf := range parsed {
		if pf.bankerDot {
			result.Incomplete = append(result.Incomplete, Evidence{
				Reason: fmt.Sprintf("dot-imported %q in %s prevents reliable banker capability tracking", bankerImportPath, pf.name),
			})
			continue
		}
		if pf.bankerIdent != "" && pkgBindings[pf.bankerIdent] {
			result.Incomplete = append(result.Incomplete, Evidence{
				Reason: fmt.Sprintf("package-level declaration shadows %q import in %s", pf.bankerIdent, pf.name),
			})
			continue
		}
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
					pv := pkgVars[n.Name]
					if pv == nil || !pv.exported {
						continue
					}
					if pv.holdsPrivileged {
						node := pv.assignNode
						if node == nil {
							node = pv.declNode
						}
						if _, dup := seenPos[node.Pos()]; dup {
							continue
						}
						seenPos[node.Pos()] = struct{}{}
						result.Findings = append(result.Findings, Finding{
							Evidence: Evidence{
								Protected: pv.name,
								Reason:    pv.reason,
								Start:     set.PositionFor(node.Pos(), false),
								End:       set.PositionFor(node.End(), false),
							},
							Classification: "Potential",
							Detector:       DetectorBankerCapabilityLeak,
						})
					} else if pv.uncertain {
						node := pv.uncertainNode
						if node == nil {
							node = pv.declNode
						}
						if _, dup := seenPos[node.Pos()]; dup {
							continue
						}
						seenPos[node.Pos()] = struct{}{}
						result.Incomplete = append(result.Incomplete, Evidence{
							Protected: pv.name,
							Reason:    fmt.Sprintf("exported package variable %q assigned branch-uncertain banker capability", pv.name),
							Start:     set.PositionFor(node.Pos(), false),
							End:       set.PositionFor(node.End(), false),
						})
					}
				}
			}
		}
	}

	// Pass 2: analyze functions for capability escapes.
	for _, pf := range parsed {
		if pf.bankerDot || (pf.bankerIdent != "" && pkgBindings[pf.bankerIdent]) {
			continue
		}
		for _, decl := range pf.file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			analyzeBankerFunc(set, pf, fn, pkgVars, pkgFuncTypes, seenPos, &result)
		}
	}

	return result, nil
}

func collectPkgVarPrivilegedAssignments(fn *ast.FuncDecl, bankerIdent string, pkgVars map[string]*pkgBankerVar, pkgFuncTypes map[string]bool) {
	lt := newLocalBankerTracker(fn, bankerIdent, pkgVars, pkgFuncTypes)
	var walkStmts func(t *localBankerTracker, stmts []ast.Stmt)
	var walkStmt func(t *localBankerTracker, stmt ast.Stmt)

	walkStmts = func(t *localBankerTracker, stmts []ast.Stmt) {
		for _, stmt := range stmts {
			walkStmt(t, stmt)
		}
	}

	walkStmt = func(t *localBankerTracker, stmt ast.Stmt) {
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
					if pv, isPkg := pkgVars[lhsName]; isPkg {
						bt, unc := t.resolveExpr(rhs)
						if bt != "" && !unc {
							pv.holdsPrivileged = true
							if pv.assignNode == nil {
								pv.assignNode = s
							}
							if pv.reason == "" {
								pv.reason = fmt.Sprintf("exported package variable %q exposes persistent %s capability", pv.name, bt)
							}
						} else if unc {
							pv.uncertain = true
							if pv.uncertainNode == nil {
								pv.uncertainNode = s
							}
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
			thenTracker := t.clone()
			thenTracker.pushScope()
			walkStmts(thenTracker, s.Body.List)
			thenTracker.popScope()

			arms := []*localBankerTracker{thenTracker}
			if s.Else != nil {
				elseTracker := t.clone()
				elseTracker.pushScope()
				walkStmt(elseTracker, s.Else)
				elseTracker.popScope()
				arms = append(arms, elseTracker)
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
				loopTracker := t.clone()
				loopTracker.pushScope()
				walkStmts(loopTracker, s.Body.List)
				if s.Post != nil {
					walkStmt(loopTracker, s.Post)
				}
				loopTracker.popScope()
				t.mergeBranchResults(loopTracker)
				if t.stateEqual(prev) {
					break
				}
			}
			t.popScope()
		case *ast.RangeStmt:
			t.pushScope()
			for {
				prev := t.clone()
				loopTracker := t.clone()
				loopTracker.pushScope()
				if s.Tok == token.DEFINE {
					if k := ident(s.Key); k != "" {
						loopTracker.declareLocal(k, nil)
					}
					if v := ident(s.Value); v != "" {
						loopTracker.declareLocal(v, nil)
					}
				}
				walkStmts(loopTracker, s.Body.List)
				loopTracker.popScope()
				t.mergeBranchResults(loopTracker)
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
			var arms []*localBankerTracker
			for _, clause := range s.Body.List {
				cc, ok := clause.(*ast.CaseClause)
				if !ok {
					continue
				}
				caseTracker := t.clone()
				caseTracker.pushScope()
				walkStmts(caseTracker, cc.Body)
				caseTracker.popScope()
				arms = append(arms, caseTracker)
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
			var arms []*localBankerTracker
			for _, clause := range s.Body.List {
				cc, ok := clause.(*ast.CaseClause)
				if !ok {
					continue
				}
				caseTracker := t.clone()
				caseTracker.pushScope()
				walkStmts(caseTracker, cc.Body)
				caseTracker.popScope()
				arms = append(arms, caseTracker)
			}
			t.mergeBranchResults(arms...)
			t.popScope()
		case *ast.LabeledStmt:
			walkStmt(t, s.Stmt)
		}
	}
	walkStmts(lt, fn.Body.List)
}

func analyzeBankerFunc(set *token.FileSet, pf parsedBankerFile, fn *ast.FuncDecl, pkgVars map[string]*pkgBankerVar, pkgFuncTypes map[string]bool, seenPos map[token.Pos]struct{}, result *Result) {
	fnName := ""
	if fn.Name != nil {
		fnName = fn.Name.Name
	}
	isExportedFn := fnName != "" && ast.IsExported(fnName)

	emitIncomplete := func(n ast.Node, reason string) {
		if n != nil {
			if _, dup := seenPos[n.Pos()]; dup {
				return
			}
			seenPos[n.Pos()] = struct{}{}
		}
		ev := Evidence{Function: fnName, Reason: reason}
		if n != nil {
			ev.Start = set.PositionFor(n.Pos(), false)
			ev.End = set.PositionFor(n.End(), false)
		}
		result.Incomplete = append(result.Incomplete, ev)
	}
	emitFinding := func(n ast.Node, reason string) {
		if _, dup := seenPos[n.Pos()]; dup {
			return
		}
		seenPos[n.Pos()] = struct{}{}
		result.Findings = append(result.Findings, Finding{
			Evidence: Evidence{
				Function: fnName,
				Reason:   reason,
				Start:    set.PositionFor(n.Pos(), false),
				End:      set.PositionFor(n.End(), false),
			},
			Classification: "Potential",
			Detector:       DetectorBankerCapabilityLeak,
		})
	}

	var namedResults []string
	if fn.Type != nil && fn.Type.Results != nil {
		for _, field := range fn.Type.Results.List {
			for _, n := range field.Names {
				if n.Name != "" && n.Name != "_" {
					namedResults = append(namedResults, n.Name)
				}
			}
		}
	}

	hasBankerActivity := pf.bankerIdent != "" && len(findNewBankerCalls(fn.Body, pf.bankerIdent)) > 0
	if !hasBankerActivity {
		for _, pv := range pkgVars {
			if pv.holdsPrivileged || pv.uncertain {
				hasBankerActivity = true
				break
			}
		}
	}

	lt := newLocalBankerTracker(fn, pf.bankerIdent, pkgVars, pkgFuncTypes)

	checkNewBankerCall := func(t *localBankerTracker, call *ast.CallExpr) bool {
		if pf.bankerIdent == "" || !isNewBankerCall(call, pf.bankerIdent) {
			return false
		}
		if t.isBankerShadowed() {
			emitIncomplete(call, fmt.Sprintf("local binding shadows %q import", pf.bankerIdent))
			return true
		}
		if len(call.Args) >= 1 && isUnknownBankerTypeArg(call.Args[0], pf.bankerIdent) {
			emitIncomplete(call, "banker.NewBanker called with non-literal BankerType; cannot statically exclude persistent capability")
			return true
		}
		return false
	}

	checkNewBankerCallsInExpr := func(t *localBankerTracker, root ast.Node) {
		if root == nil || pf.bankerIdent == "" {
			return
		}
		ast.Inspect(root, func(n ast.Node) bool {
			if _, isLit := n.(*ast.FuncLit); isLit {
				return false
			}
			if call, ok := n.(*ast.CallExpr); ok {
				checkNewBankerCall(t, call)
			}
			return true
		})
	}

	var inspectExpr func(t *localBankerTracker, root ast.Node)
	inspectExpr = func(t *localBankerTracker, root ast.Node) {
		if root == nil {
			return
		}
		ast.Inspect(root, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.FuncLit:
				if pf.bankerIdent != "" && len(findNewBankerCalls(node.Body, pf.bankerIdent)) > 0 {
					emitIncomplete(node, "privileged banker constructed inside closure; escape path cannot be statically bounded")
					return false
				}
				for _, id := range collectIdents(node.Body) {
					if _, st, isLoc := t.lookup(id); isLoc {
						if st.privType != "" || st.uncertain {
							emitIncomplete(node, "privileged banker referenced inside closure; escape path cannot be statically bounded")
							return false
						}
					} else if pkgVars[id] != nil && (pkgVars[id].holdsPrivileged || pkgVars[id].uncertain) {
						emitIncomplete(node, "privileged banker referenced inside closure; escape path cannot be statically bounded")
						return false
					}
				}
				return false

			case *ast.CompositeLit:
				for _, elt := range node.Elts {
					val := elt
					if kv, ok := elt.(*ast.KeyValueExpr); ok {
						val = kv.Value
					}
					if hasPriv, hasUnc := t.containsPrivOrUncertain(val); hasPriv || hasUnc {
						emitIncomplete(node, "persistent banker stored in composite struct, map, or slice literal")
						return false
					}
				}
				return true

			case *ast.CallExpr:
				if checkNewBankerCall(t, node) {
					return false
				}
				if !t.isBankerShadowed() {
					if _, ok := isPrivilegedBankerCall(node, pf.bankerIdent); ok {
						return false
					}
				}
				if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
					bt, unc := t.resolveExpr(sel.X)
					if isBankerMethodName(sel.Sel.Name) && (bt != "" || unc) {
						for _, arg := range node.Args {
							inspectExpr(t, arg)
						}
						return false
					}
				}
				for _, arg := range node.Args {
					bt, unc := t.resolveExpr(arg)
					hasPriv, hasUnc := t.containsPrivOrUncertain(arg)
					if bt == "" && !unc && !hasPriv && !hasUnc {
						continue
					}
					if unc || hasUnc {
						emitIncomplete(node, "uncertain banker capability passed to call; escape cannot be statically bounded")
						return false
					}
					if bt == "" {
						bt = "persistent banker"
					}
					if cbName := ident(node.Fun); cbName != "" && t.isCallbackParam(cbName) {
						emitFinding(node, fmt.Sprintf("persistent %s capability passed to caller-supplied callback %q", bt, cbName))
						return false
					}
					if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
						if pkgIdent := ident(sel.X); pkgIdent != "" && pf.externalImports[pkgIdent] != "" {
							emitIncomplete(node, fmt.Sprintf("persistent %s capability passed to external package %q (%s.%s); cross-package safety not verified", bt, pf.externalImports[pkgIdent], pkgIdent, sel.Sel.Name))
							return false
						}
					}
					emitIncomplete(node, fmt.Sprintf("persistent %s capability passed to helper or unresolved call; escape cannot be statically bounded", bt))
					return false
				}
				return true
			}
			return true
		})
	}

	checkReturn := func(t *localBankerTracker, ret *ast.ReturnStmt) {
		if len(ret.Results) == 0 && len(namedResults) > 0 {
			for _, resName := range namedResults {
				st := t.scopes[0].vars[resName]
				if st.uncertain {
					emitIncomplete(ret, fmt.Sprintf("function %q returns branch-uncertain banker capability via named result %q", fnName, resName))
					continue
				}
				if st.privType != "" {
					if isExportedFn {
						emitFinding(ret, fmt.Sprintf("exported function %q returns persistent %s capability via named result %q", fnName, st.privType, resName))
					} else {
						emitIncomplete(ret, fmt.Sprintf("unexported function %q returns persistent %s capability via named result %q; caller escape cannot be proven safe", fnName, st.privType, resName))
					}
				}
			}
			return
		}
		for _, res := range ret.Results {
			checkNewBankerCallsInExpr(t, res)
			bt, unc := t.resolveExpr(res)
			if unc {
				emitIncomplete(ret, fmt.Sprintf("function %q returns branch-uncertain banker capability", fnName))
				continue
			}
			if bt != "" {
				if isExportedFn {
					emitFinding(ret, fmt.Sprintf("exported function %q returns persistent %s capability", fnName, bt))
				} else {
					emitIncomplete(ret, fmt.Sprintf("unexported function %q returns persistent %s capability; caller escape cannot be proven safe", fnName, bt))
				}
				continue
			}
			if hasPriv, hasUnc := t.containsPrivOrUncertain(res); hasPriv || hasUnc {
				emitIncomplete(ret, fmt.Sprintf("function %q returns composite expression containing persistent banker capability", fnName))
			}
		}
	}

	var walkStmts func(t *localBankerTracker, stmts []ast.Stmt)
	var walkStmt func(t *localBankerTracker, stmt ast.Stmt)

	walkStmts = func(t *localBankerTracker, stmts []ast.Stmt) {
		for _, stmt := range stmts {
			walkStmt(t, stmt)
		}
	}

	walkStmt = func(t *localBankerTracker, stmt ast.Stmt) {
		switch s := stmt.(type) {
		case *ast.AssignStmt:
			for _, rhs := range s.Rhs {
				inspectExpr(t, rhs)
			}
			for i, lhs := range s.Lhs {
				lhsName := ident(lhs)
				if lhsName == "_" {
					continue
				}
				if lhsName == "" {
					if i < len(s.Rhs) {
						if hasPriv, hasUnc := t.containsPrivOrUncertain(s.Rhs[i]); hasPriv || hasUnc {
							emitIncomplete(s, "persistent banker stored in complex field, map, or slice; escape cannot be statically bounded")
						}
					}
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
						if gd.Tok == token.VAR {
							for _, v := range sp.Values {
								inspectExpr(t, v)
							}
						}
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
			} else {
				inspectExpr(t, s)
			}

		case *ast.ReturnStmt:
			checkReturn(t, s)

		case *ast.ExprStmt:
			inspectExpr(t, s.X)

		case *ast.BlockStmt:
			t.pushScope()
			walkStmts(t, s.List)
			t.popScope()

		case *ast.IfStmt:
			t.pushScope()
			if s.Init != nil {
				walkStmt(t, s.Init)
			}
			inspectExpr(t, s.Cond)

			thenTracker := t.clone()
			thenTracker.pushScope()
			walkStmts(thenTracker, s.Body.List)
			thenTracker.popScope()

			var arms []*localBankerTracker
			arms = append(arms, thenTracker)

			if s.Else != nil {
				elseTracker := t.clone()
				elseTracker.pushScope()
				walkStmt(elseTracker, s.Else)
				elseTracker.popScope()
				arms = append(arms, elseTracker)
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
				inspectExpr(t, s.Cond)
				loopTracker := t.clone()
				loopTracker.pushScope()
				walkStmts(loopTracker, s.Body.List)
				if s.Post != nil {
					walkStmt(loopTracker, s.Post)
				}
				loopTracker.popScope()
				t.mergeBranchResults(loopTracker)
				if t.stateEqual(prev) {
					break
				}
			}
			t.popScope()

		case *ast.RangeStmt:
			t.pushScope()
			inspectExpr(t, s.X)
			for {
				prev := t.clone()
				loopTracker := t.clone()
				loopTracker.pushScope()
				if s.Tok == token.DEFINE {
					if k := ident(s.Key); k != "" {
						loopTracker.declareLocal(k, nil)
					}
					if v := ident(s.Value); v != "" {
						loopTracker.declareLocal(v, nil)
					}
				}
				walkStmts(loopTracker, s.Body.List)
				loopTracker.popScope()
				t.mergeBranchResults(loopTracker)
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
			inspectExpr(t, s.Tag)
			var arms []*localBankerTracker
			for _, clause := range s.Body.List {
				cc, ok := clause.(*ast.CaseClause)
				if !ok {
					continue
				}
				for _, e := range cc.List {
					inspectExpr(t, e)
				}
				caseTracker := t.clone()
				caseTracker.pushScope()
				walkStmts(caseTracker, cc.Body)
				caseTracker.popScope()
				arms = append(arms, caseTracker)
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
			var arms []*localBankerTracker
			for _, clause := range s.Body.List {
				cc, ok := clause.(*ast.CaseClause)
				if !ok {
					continue
				}
				caseTracker := t.clone()
				caseTracker.pushScope()
				walkStmts(caseTracker, cc.Body)
				caseTracker.popScope()
				arms = append(arms, caseTracker)
			}
			t.mergeBranchResults(arms...)
			t.popScope()

		case *ast.LabeledStmt:
			walkStmt(t, s.Stmt)

		case *ast.BranchStmt:
			if (s.Tok == token.GOTO || s.Tok == token.FALLTHROUGH) && hasBankerActivity {
				emitIncomplete(s, fmt.Sprintf("%s statement prevents reliable banker capability flow tracking", s.Tok.String()))
			}

		default:
			inspectExpr(t, s)
		}
	}

	walkStmts(lt, fn.Body.List)
}

func isNewBankerCall(expr ast.Expr, bankerIdent string) bool {
	if bankerIdent == "" {
		return false
	}
	call, ok := unwrapParens(expr).(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "NewBanker" && ident(sel.X) == bankerIdent
}

func isPrivilegedBankerCall(expr ast.Expr, bankerIdent string) (string, bool) {
	if bankerIdent == "" {
		return "", false
	}
	call, ok := unwrapParens(expr).(*ast.CallExpr)
	if !ok || len(call.Args) != 2 {
		return "", false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "NewBanker" || ident(sel.X) != bankerIdent {
		return "", false
	}
	btSel, ok := unwrapParens(call.Args[0]).(*ast.SelectorExpr)
	if !ok || ident(btSel.X) != bankerIdent {
		return "", false
	}
	switch btSel.Sel.Name {
	case "BankerTypeRealmSend", "BankerTypeRealmIssue":
		return btSel.Sel.Name, true
	default:
		return "", false
	}
}

func isUnknownBankerTypeArg(arg ast.Expr, bankerIdent string) bool {
	if sel, ok := unwrapParens(arg).(*ast.SelectorExpr); ok && ident(sel.X) == bankerIdent {
		switch sel.Sel.Name {
		case "BankerTypeReadonly", "BankerTypeOriginSend", "BankerTypeRealmSend", "BankerTypeRealmIssue":
			return false
		}
	}
	return true
}

func findNewBankerCalls(root ast.Node, bankerIdent string) []*ast.CallExpr {
	var calls []*ast.CallExpr
	ast.Inspect(root, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "NewBanker" && ident(sel.X) == bankerIdent {
			calls = append(calls, call)
		}
		return true
	})
	return calls
}

func collectIdents(root ast.Node) []string {
	var ids []string
	ast.Inspect(root, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			ids = append(ids, id.Name)
		}
		return true
	})
	return ids
}

func isBankerMethodName(name string) bool {
	switch name {
	case "GetCoins", "GetCoin", "SendCoins", "TotalCoin", "IssueCoin", "RemoveCoin":
		return true
	default:
		return false
	}
}
