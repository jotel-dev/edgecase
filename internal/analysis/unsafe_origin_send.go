package analysis

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/gnolang/gno/gnovm/pkg/parser"
	"github.com/jotel-dev/edgecase/internal/intake"
)

// DetectorUnsafeOriginSend identifies Edgecase's chain/runtime/unsafe.OriginSend
// origin-guard detector.
const DetectorUnsafeOriginSend = "analysis/unsafe-origin-send"

const (
	unsafeImportPath  = "chain/runtime/unsafe"
	runtimeImportPath = "chain/runtime"
)

// CheckUnsafeOriginSendSnapshot verifies snap and inspects its production .gno
// files for chain/runtime/unsafe.OriginSend() calls lacking a dominating origin
// guard (either cur.IsCurrent() + cur.Previous().IsUserCall(), or runtime.AssertOriginCall()).
//
// Boundary: this detector covers chain/runtime/unsafe.OriginSend() only. It does
// not cover banker.NewBanker(banker.BankerTypeOriginSend, cur) or other incoming
// payment mechanisms. Any snapshot coverage gaps are propagated into Result.Incomplete.
func CheckUnsafeOriginSendSnapshot(snap intake.Snapshot) (Result, error) {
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

	result, err := checkUnsafeOriginSendFiles(files)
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

type parsedUnsafeFile struct {
	name            string
	file            *ast.File
	unsafeIdent     string
	unsafeDot       bool
	runtimeIdent    string
	runtimeDot      bool
	packageBindings map[string]bool
}

func checkUnsafeOriginSendFiles(files []sourceFile) (Result, error) {
	var result Result
	set := token.NewFileSet()
	pkg := ""
	pkgBindings := map[string]bool{}
	parsed := make([]parsedUnsafeFile, 0, len(files))

	for _, sf := range files {
		file, err := parser.ParseFile(set, sf.name, sf.src, 0)
		if err != nil {
			return result, err
		}
		if pkg != "" && pkg != file.Name.Name {
			return result, fmt.Errorf("mixed production packages")
		}
		pkg = file.Name.Name

		pf := parsedUnsafeFile{name: sf.name, file: file}
		for _, imp := range file.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			alias := ""
			if imp.Name != nil {
				alias = imp.Name.Name
			}
			switch path {
			case unsafeImportPath:
				switch alias {
				case "_":
				case ".":
					pf.unsafeDot = true
				case "":
					pf.unsafeIdent = "unsafe"
				default:
					pf.unsafeIdent = alias
				}
			case runtimeImportPath:
				switch alias {
				case "_":
				case ".":
					pf.runtimeDot = true
				case "":
					pf.runtimeIdent = "runtime"
				default:
					pf.runtimeIdent = alias
				}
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
						for _, n := range sp.Names {
							pkgBindings[n.Name] = true
						}
					case *ast.TypeSpec:
						if sp.Name != nil {
							pkgBindings[sp.Name.Name] = true
						}
					}
				}
			}
		}
		parsed = append(parsed, pf)
	}

	for i := range parsed {
		parsed[i].packageBindings = pkgBindings
		analyzeUnsafeOriginSendFile(set, parsed[i], &result)
	}
	return result, nil
}

func analyzeUnsafeOriginSendFile(set *token.FileSet, pf parsedUnsafeFile, result *Result) {
	if pf.unsafeDot {
		result.Incomplete = append(result.Incomplete, Evidence{
			Reason: fmt.Sprintf("dot-imported %q in %s prevents reliable OriginSend attribution", unsafeImportPath, pf.name),
		})
		return
	}
	if pf.unsafeIdent == "" {
		return
	}

	for _, decl := range pf.file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			calls := findOriginSendCalls(d, pf.unsafeIdent)
			for _, call := range calls {
				result.Incomplete = append(result.Incomplete, Evidence{
					Reason: "OriginSend called in package-level declaration; guard dominance cannot be established",
					Start:  set.PositionFor(call.Pos(), false),
					End:    set.PositionFor(call.End(), false),
				})
			}
		case *ast.FuncDecl:
			analyzeUnsafeOriginSendFunc(set, pf, d, result)
		}
	}
}

func analyzeUnsafeOriginSendFunc(set *token.FileSet, pf parsedUnsafeFile, fn *ast.FuncDecl, result *Result) {
	if fn.Body == nil {
		return
	}
	allCalls := findOriginSendCalls(fn.Body, pf.unsafeIdent)
	if len(allCalls) == 0 {
		return
	}

	fnName := ""
	if fn.Name != nil {
		fnName = fn.Name.Name
	}

	emitIncomplete := func(n ast.Node, reason string) {
		ev := Evidence{Function: fnName, Reason: reason}
		if n != nil {
			ev.Start = set.PositionFor(n.Pos(), false)
			ev.End = set.PositionFor(n.End(), false)
		}
		result.Incomplete = append(result.Incomplete, ev)
	}

	if pf.packageBindings["realm"] || pf.packageBindings[pf.unsafeIdent] {
		emitIncomplete(fn, "package-level declaration shadows required identifier (realm or unsafe import)")
		return
	}
	if pf.runtimeDot {
		emitIncomplete(fn, "dot-imported chain/runtime prevents reliable AssertOriginCall verification")
		return
	}

	curParam, ok := crossingRealmParam(fn)
	if !ok {
		for _, call := range allCalls {
			emitIncomplete(call, "OriginSend called in non-crossing function or unnamed realm parameter")
		}
		return
	}

	if fnShadowsIdent(fn, pf.unsafeIdent) {
		emitIncomplete(fn, fmt.Sprintf("local binding shadows %q import", pf.unsafeIdent))
		return
	}
	runtimeIdent := pf.runtimeIdent
	if runtimeIdent != "" && (pf.packageBindings[runtimeIdent] || fnShadowsIdent(fn, runtimeIdent)) {
		runtimeIdent = ""
	}
	allowPanic := !pf.packageBindings["panic"] && !fnShadowsIdent(fn, "panic")

	seenPos := make(map[token.Pos]struct{}, len(allCalls))
	emitFinding := func(call *ast.CallExpr, reason string) {
		if _, dup := seenPos[call.Pos()]; dup {
			return
		}
		seenPos[call.Pos()] = struct{}{}
		result.Findings = append(result.Findings, Finding{
			Evidence: Evidence{
				Function: fnName,
				Reason:   reason,
				Start:    set.PositionFor(call.Pos(), false),
				End:      set.PositionFor(call.End(), false),
			},
			Classification: "Potential",
			Detector:       DetectorUnsafeOriginSend,
		})
	}
	emitCallIncomplete := func(call *ast.CallExpr, reason string) {
		if _, dup := seenPos[call.Pos()]; dup {
			return
		}
		seenPos[call.Pos()] = struct{}{}
		emitIncomplete(call, reason)
	}

	var (
		hasIsCurrent       bool
		hasIsUserCall      bool
		sawIsUserOnly      bool
		hasAssertOrigin    bool
		uncertainDominance bool
	)

	isGuarded := func() bool {
		return hasAssertOrigin || (hasIsCurrent && hasIsUserCall)
	}

	checkExprCalls := func(node ast.Node, insideControlFlow bool) {
		// Check calls outside FuncLit closures first.
		for _, call := range findOriginSendCallsExcludingClosures(node, pf.unsafeIdent) {
			if isGuarded() {
				continue
			}
			if insideControlFlow || uncertainDominance {
				emitCallIncomplete(call, "control flow or prior call prevents reliable guard-dominance analysis for OriginSend")
				continue
			}
			switch {
			case sawIsUserOnly:
				emitFinding(call, "unsafe.OriginSend() guarded by cur.Previous().IsUser(), which accepts ephemeral /e/ run realms; require cur.Previous().IsUserCall() under cur.IsCurrent() or runtime.AssertOriginCall()")
			case hasIsUserCall && !hasIsCurrent:
				emitFinding(call, "unsafe.OriginSend() guarded by cur.Previous().IsUserCall() without preceding cur.IsCurrent() frame verification")
			default:
				emitFinding(call, "unsafe.OriginSend() called without a dominating cur.IsCurrent() + cur.Previous().IsUserCall() or runtime.AssertOriginCall() guard")
			}
		}
		// Any OriginSend() inside a closure cannot be proven guarded at call time.
		for _, call := range findOriginSendCallsInClosures(node, pf.unsafeIdent) {
			emitCallIncomplete(call, "unsafe.OriginSend() inside closure cannot be statically proven guarded")
		}
	}

	for _, stmt := range fn.Body.List {
		// Recognized dominating guards (only when control flow has not diverged).
		if !uncertainDominance {
			if isAssertOriginCallStmt(stmt, runtimeIdent) {
				hasAssertOrigin = true
				continue
			}
			if ifStmt, ok := stmt.(*ast.IfStmt); ok && ifStmt.Init == nil && ifStmt.Else == nil && rejectsOrReturns(ifStmt.Body, pf.unsafeIdent, allowPanic) {
				matched := false
				if isNegatedMethod(ifStmt.Cond, curParam, "IsCurrent") {
					hasIsCurrent = true
					matched = true
				} else if isNegatedPrevMethod(ifStmt.Cond, curParam, "IsUserCall") {
					if hasIsCurrent {
						hasIsUserCall = true
					} else {
						uncertainDominance = true
					}
					matched = true
				} else if isNegatedPrevMethod(ifStmt.Cond, curParam, "IsUser") {
					sawIsUserOnly = true
					matched = true
				} else if isCombinedIsCurrentAndIsUserCall(ifStmt.Cond, curParam) {
					hasIsCurrent = true
					hasIsUserCall = true
					matched = true
				}
				if matched {
					continue
				}
			}
		}

		switch s := stmt.(type) {
		case *ast.AssignStmt:
			for _, rhs := range s.Rhs {
				checkExprCalls(rhs, false)
			}
			for _, lhs := range s.Lhs {
				checkExprCalls(lhs, false)
				if ident(lhs) == curParam {
					uncertainDominance = true
				}
			}
			if assignContainsNonOriginSendCall(s, pf.unsafeIdent) {
				uncertainDominance = true
			}
		case *ast.DeclStmt:
			checkExprCalls(s, false)
			if declContainsNonOriginSendCall(s, pf.unsafeIdent) {
				uncertainDominance = true
			}
		case *ast.IncDecStmt:
			checkExprCalls(s.X, false)
		case *ast.ReturnStmt:
			for _, r := range s.Results {
				checkExprCalls(r, false)
			}
		case *ast.ExprStmt:
			checkExprCalls(s.X, false)
			if exprContainsNonOriginSendCall(s.X, pf.unsafeIdent) {
				uncertainDominance = true
			}
		case *ast.IfStmt:
			// Condition and Init execute linearly at this point; Body/Else branch.
			if s.Init != nil {
				checkExprCalls(s.Init, false)
			}
			checkExprCalls(s.Cond, false)
			checkExprCalls(s.Body, true)
			if s.Else != nil {
				checkExprCalls(s.Else, true)
			}
			uncertainDominance = true
		default:
			// Loops, switches, blocks, defers, etc.: dominance cannot be established linearly.
			checkExprCalls(s, true)
			uncertainDominance = true
		}
	}
}

func crossingRealmParam(fn *ast.FuncDecl) (string, bool) {
	if fn.Recv != nil || fn.Type == nil || fn.Type.Params == nil || len(fn.Type.Params.List) == 0 {
		return "", false
	}
	first := fn.Type.Params.List[0]
	if ident(first.Type) != "realm" || len(first.Names) != 1 {
		return "", false
	}
	name := first.Names[0].Name
	if name == "" || name == "_" {
		return "", false
	}
	return name, true
}

func fnShadowsIdent(fn *ast.FuncDecl, name string) bool {
	if name == "" {
		return false
	}
	for _, field := range fn.Type.Params.List {
		for _, n := range field.Names {
			if n.Name == name {
				return true
			}
		}
	}
	if fn.Type.Results != nil {
		for _, field := range fn.Type.Results.List {
			for _, n := range field.Names {
				if n.Name == name {
					return true
				}
			}
		}
	}
	shadowed := false
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if shadowed {
			return false
		}
		switch s := n.(type) {
		case *ast.AssignStmt:
			if s.Tok == token.DEFINE {
				for _, lhs := range s.Lhs {
					if ident(lhs) == name {
						shadowed = true
						return false
					}
				}
			}
		case *ast.ValueSpec:
			for _, id := range s.Names {
				if id.Name == name {
					shadowed = true
					return false
				}
			}
		}
		return true
	})
	return shadowed
}

func isAssertOriginCallStmt(stmt ast.Stmt, runtimeIdent string) bool {
	if runtimeIdent == "" {
		return false
	}
	es, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := es.X.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "AssertOriginCall" && ident(sel.X) == runtimeIdent
}

func isNegatedMethod(expr ast.Expr, recvName, method string) bool {
	un, ok := expr.(*ast.UnaryExpr)
	if !ok || un.Op != token.NOT {
		return false
	}
	return ident(receiver(un.X, method)) == recvName
}

func isNegatedPrevMethod(expr ast.Expr, curName, method string) bool {
	un, ok := expr.(*ast.UnaryExpr)
	if !ok || un.Op != token.NOT {
		return false
	}
	return ident(receiver(receiver(un.X, method), "Previous")) == curName
}

func isCombinedIsCurrentAndIsUserCall(expr ast.Expr, curName string) bool {
	bin, ok := expr.(*ast.BinaryExpr)
	if !ok || bin.Op != token.LOR {
		return false
	}
	return isNegatedMethod(bin.X, curName, "IsCurrent") && isNegatedPrevMethod(bin.Y, curName, "IsUserCall")
}

func rejectsOrReturns(body *ast.BlockStmt, unsafeIdent string, allowPanic bool) bool {
	if len(body.List) != 1 {
		return false
	}
	if allowPanic && rejects(body) {
		return true
	}
	ret, ok := body.List[0].(*ast.ReturnStmt)
	if !ok {
		return false
	}
	return len(findOriginSendCalls(ret, unsafeIdent)) == 0
}

func isOriginSendCall(n ast.Node, unsafeIdent string) (*ast.CallExpr, bool) {
	call, ok := n.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return nil, false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "OriginSend" || ident(sel.X) != unsafeIdent {
		return nil, false
	}
	return call, true
}

func findOriginSendCalls(root ast.Node, unsafeIdent string) []*ast.CallExpr {
	var calls []*ast.CallExpr
	ast.Inspect(root, func(n ast.Node) bool {
		if call, ok := isOriginSendCall(n, unsafeIdent); ok {
			calls = append(calls, call)
		}
		return true
	})
	return calls
}

func findOriginSendCallsExcludingClosures(root ast.Node, unsafeIdent string) []*ast.CallExpr {
	var calls []*ast.CallExpr
	ast.Inspect(root, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok {
			return false
		}
		if call, ok := isOriginSendCall(n, unsafeIdent); ok {
			calls = append(calls, call)
		}
		return true
	})
	return calls
}

func findOriginSendCallsInClosures(root ast.Node, unsafeIdent string) []*ast.CallExpr {
	var calls []*ast.CallExpr
	ast.Inspect(root, func(n ast.Node) bool {
		if fl, ok := n.(*ast.FuncLit); ok {
			calls = append(calls, findOriginSendCalls(fl.Body, unsafeIdent)...)
			return false
		}
		return true
	})
	return calls
}

func assignContainsNonOriginSendCall(s *ast.AssignStmt, unsafeIdent string) bool {
	for _, rhs := range s.Rhs {
		if exprContainsNonOriginSendCall(rhs, unsafeIdent) {
			return true
		}
	}
	return false
}

func declContainsNonOriginSendCall(d *ast.DeclStmt, unsafeIdent string) bool {
	found := false
	ast.Inspect(d, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if _, isOS := isOriginSendCall(call, unsafeIdent); !isOS {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func exprContainsNonOriginSendCall(expr ast.Expr, unsafeIdent string) bool {
	// An OriginSend().AmountOf("ugnot") chain only calls OriginSend and pure Coin methods,
	// whereas arbitrary helper calls like requireEOA(cur) could enforce an origin guard.
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if _, isOS := isOriginSendCall(call, unsafeIdent); isOS {
			return true
		}
		// Allow pure value-extraction method calls chained directly on OriginSend().
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if _, isOS := isOriginSendCall(sel.X, unsafeIdent); isOS {
				return true
			}
		}
		found = true
		return false
	})
	return found
}
