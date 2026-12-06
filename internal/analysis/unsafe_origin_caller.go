package analysis

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"

	"github.com/gnolang/gno/gnovm/pkg/parser"
	"github.com/jotel-dev/edgecase/internal/intake"
)

// DetectorUnsafeOriginCaller identifies Edgecase's chain/runtime/unsafe.OriginCaller
// authorization-guard detector.
const DetectorUnsafeOriginCaller = "analysis/unsafe-origin-caller"

// CheckUnsafeOriginCallerSnapshot verifies snap and inspects its production .gno
// files for chain/runtime/unsafe.OriginCaller() authorization comparisons lacking
// a dominating origin guard (runtime.AssertOriginCall(), or cur.IsCurrent() +
// cur.Previous().IsUserCall()).
//
// Benign non-authorization uses (event emission, logging, attribution, empty-address
// sanity checks) are ignored. Helper-mediated calls, closures, and uncertain control
// flow are reported as Incomplete. Any snapshot coverage gaps are propagated into
// Result.Incomplete.
func CheckUnsafeOriginCallerSnapshot(snap intake.Snapshot) (Result, error) {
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

	result, err := checkUnsafeOriginCallerFiles(files)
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

func checkUnsafeOriginCallerFiles(files []sourceFile) (Result, error) {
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
		analyzeUnsafeOriginCallerFile(set, parsed[i], &result)
	}
	return result, nil
}

func analyzeUnsafeOriginCallerFile(set *token.FileSet, pf parsedUnsafeFile, result *Result) {
	if pf.unsafeDot {
		result.Incomplete = append(result.Incomplete, Evidence{
			Reason: fmt.Sprintf("dot-imported %q in %s prevents reliable OriginCaller attribution", unsafeImportPath, pf.name),
		})
		return
	}
	if pf.unsafeIdent == "" {
		return
	}

	for _, decl := range pf.file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			for _, call := range findUnsafeMethodCalls(d, pf.unsafeIdent, "OriginCaller") {
				result.Incomplete = append(result.Incomplete, Evidence{
					Reason: "OriginCaller called in package-level declaration; authorization usage cannot be established",
					Start:  set.PositionFor(call.Pos(), false),
					End:    set.PositionFor(call.End(), false),
				})
			}
		case *ast.FuncDecl:
			analyzeUnsafeOriginCallerFunc(set, pf, d, result)
		}
	}
}

type originCallerAlias struct {
	guardedAtBind   bool
	uncertainAtBind bool
	invalidated     bool
}

func analyzeUnsafeOriginCallerFunc(set *token.FileSet, pf parsedUnsafeFile, fn *ast.FuncDecl, result *Result) {
	if fn.Body == nil {
		return
	}
	allCalls := findUnsafeMethodCalls(fn.Body, pf.unsafeIdent, "OriginCaller")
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

	curParam, isCrossing := crossingRealmParamOrBlank(fn)
	if !isCrossing {
		for _, call := range allCalls {
			emitIncomplete(call, "OriginCaller called in non-crossing function")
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
			Detector:       DetectorUnsafeOriginCaller,
		})
	}
	emitNodeIncomplete := func(n ast.Node, reason string) {
		if _, dup := seenPos[n.Pos()]; dup {
			return
		}
		seenPos[n.Pos()] = struct{}{}
		emitIncomplete(n, reason)
	}

	var (
		hasIsCurrent       bool
		hasIsUserCall      bool
		sawIsUserOnly      bool
		hasAssertOrigin    bool
		uncertainDominance bool
	)
	aliases := map[string]originCallerAlias{}

	isGuarded := func() bool {
		return hasAssertOrigin || (hasIsCurrent && hasIsUserCall)
	}

	isOriginCallerExpr := func(e ast.Expr) (isDirect bool, aliasName string, ok bool) {
		if _, isOC := isUnsafeMethodCall(e, pf.unsafeIdent, "OriginCaller"); isOC {
			return true, "", true
		}
		if id := ident(e); id != "" {
			if _, exists := aliases[id]; exists {
				return false, id, true
			}
		}
		return false, "", false
	}

	checkNode := func(node ast.Node, insideControlFlow bool) {
		// Closures cannot be statically proven safe.
		for _, call := range findUnsafeMethodCallsInClosures(node, pf.unsafeIdent, "OriginCaller") {
			emitNodeIncomplete(call, "unsafe.OriginCaller() inside closure cannot be statically proven guarded")
		}

		// Inspect comparisons and helper calls outside closures.
		ast.Inspect(node, func(n ast.Node) bool {
			if _, ok := n.(*ast.FuncLit); ok {
				return false
			}
			switch expr := n.(type) {
			case *ast.BinaryExpr:
				if expr.Op != token.EQL && expr.Op != token.NEQ {
					return true
				}
				var matchedAlias string
				var isDirect, ok bool
				var other ast.Expr
				if isDirect, matchedAlias, ok = isOriginCallerExpr(expr.X); ok {
					other = expr.Y
				} else if isDirect, matchedAlias, ok = isOriginCallerExpr(expr.Y); ok {
					other = expr.X
				}
				if !ok || isEmptyAddressExpr(other) {
					return true
				}
				if isGuarded() {
					return false
				}
				if !isDirect {
					al := aliases[matchedAlias]
					if al.guardedAtBind && !al.invalidated && !al.uncertainAtBind {
						return false
					}
					if al.invalidated || al.uncertainAtBind || insideControlFlow || uncertainDominance {
						emitNodeIncomplete(expr, "control flow, alias mutation, or prior call prevents reliable guard-dominance analysis for OriginCaller")
						return false
					}
				} else if insideControlFlow || uncertainDominance {
					emitNodeIncomplete(expr, "control flow or prior call prevents reliable guard-dominance analysis for OriginCaller")
					return false
				}

				switch {
				case sawIsUserOnly:
					emitFinding(expr, "unsafe.OriginCaller() used in authorization comparison with cur.Previous().IsUser(), which accepts ephemeral /e/ run realms; require cur.IsCurrent() + cur.Previous().IsUserCall() or runtime.AssertOriginCall()")
				case hasIsCurrent && !hasIsUserCall:
					emitFinding(expr, "unsafe.OriginCaller() used in authorization comparison with cur.IsCurrent() alone (does not exclude intermediary realms); require cur.Previous().IsUserCall() or runtime.AssertOriginCall()")
				default:
					emitFinding(expr, "unsafe.OriginCaller() used in authorization comparison without a dominating runtime.AssertOriginCall() or cur.IsCurrent() + cur.Previous().IsUserCall() guard")
				}
				return false

			case *ast.CallExpr:
				// Direct OriginCaller() call itself is not an unknown helper.
				if _, isOC := isUnsafeMethodCall(expr, pf.unsafeIdent, "OriginCaller"); isOC {
					return true
				}
				// Benign logging/event/string-conversion calls do not constitute authorization.
				if isBenignOriginCallerSink(expr) {
					return true
				}
				// Passing OriginCaller() or an alias into another function/method may be helper-mediated auth.
				for _, arg := range expr.Args {
					if _, _, ok := isOriginCallerExpr(arg); ok {
						if !isGuarded() {
							emitNodeIncomplete(expr, "OriginCaller passed to helper or external call; cannot statically verify authorization or guard dominance")
						}
						return false
					}
				}
			}
			return true
		})
	}

	for _, stmt := range fn.Body.List {
		if !uncertainDominance {
			if isAssertOriginCallStmt(stmt, runtimeIdent) {
				hasAssertOrigin = true
				continue
			}
			if curParam != "" {
				if ifStmt, ok := stmt.(*ast.IfStmt); ok && ifStmt.Init == nil && ifStmt.Else == nil && allowPanic && rejects(ifStmt.Body) {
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
		}

		switch s := stmt.(type) {
		case *ast.AssignStmt:
			// Simple local alias: caller := unsafe.OriginCaller() (or string(unsafe.OriginCaller()))
			if len(s.Lhs) == 1 && len(s.Rhs) == 1 && s.Tok == token.DEFINE {
				if lhsName := ident(s.Lhs[0]); lhsName != "" && lhsName != "_" && isSimpleOriginCallerAliasRHS(s.Rhs[0], pf.unsafeIdent) {
					if _, exists := aliases[lhsName]; !exists {
						aliases[lhsName] = originCallerAlias{
							guardedAtBind:   isGuarded(),
							uncertainAtBind: uncertainDominance,
						}
						continue
					}
				}
			}
			for _, rhs := range s.Rhs {
				checkNode(rhs, false)
			}
			for _, lhs := range s.Lhs {
				checkNode(lhs, false)
				if id := ident(lhs); id != "" {
					if al, exists := aliases[id]; exists {
						al.invalidated = true
						aliases[id] = al
					}
					if curParam != "" && id == curParam {
						uncertainDominance = true
					}
				}
			}
			if assignContainsNonUnsafeCall(s, pf.unsafeIdent, "OriginCaller") {
				uncertainDominance = true
			}
		case *ast.DeclStmt:
			checkNode(s, false)
			if declContainsNonUnsafeCall(s, pf.unsafeIdent, "OriginCaller") {
				uncertainDominance = true
			}
		case *ast.IncDecStmt:
			checkNode(s.X, false)
		case *ast.ReturnStmt:
			for _, r := range s.Results {
				checkNode(r, false)
			}
		case *ast.ExprStmt:
			checkNode(s.X, false)
			if exprContainsNonUnsafeCall(s.X, pf.unsafeIdent, "OriginCaller") {
				uncertainDominance = true
			}
		case *ast.IfStmt:
			if s.Init != nil {
				checkNode(s.Init, false)
			}
			checkNode(s.Cond, false)
			checkNode(s.Body, true)
			if s.Else != nil {
				checkNode(s.Else, true)
			}
			uncertainDominance = true
		default:
			checkNode(s, true)
			uncertainDominance = true
		}
	}
}

func crossingRealmParamOrBlank(fn *ast.FuncDecl) (string, bool) {
	if fn.Recv != nil || fn.Type == nil || fn.Type.Params == nil || len(fn.Type.Params.List) == 0 {
		return "", false
	}
	first := fn.Type.Params.List[0]
	if ident(first.Type) != "realm" {
		return "", false
	}
	if len(first.Names) == 0 {
		return "", true
	}
	if len(first.Names) != 1 {
		return "", false
	}
	name := first.Names[0].Name
	if name == "_" {
		return "", true
	}
	return name, true
}

func isUnsafeMethodCall(n ast.Node, unsafeIdent, method string) (*ast.CallExpr, bool) {
	call, ok := n.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return nil, false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != method || ident(sel.X) != unsafeIdent {
		return nil, false
	}
	return call, true
}

func findUnsafeMethodCalls(root ast.Node, unsafeIdent, method string) []*ast.CallExpr {
	var calls []*ast.CallExpr
	ast.Inspect(root, func(n ast.Node) bool {
		if call, ok := isUnsafeMethodCall(n, unsafeIdent, method); ok {
			calls = append(calls, call)
		}
		return true
	})
	return calls
}

func findUnsafeMethodCallsInClosures(root ast.Node, unsafeIdent, method string) []*ast.CallExpr {
	var calls []*ast.CallExpr
	ast.Inspect(root, func(n ast.Node) bool {
		if fl, ok := n.(*ast.FuncLit); ok {
			calls = append(calls, findUnsafeMethodCalls(fl.Body, unsafeIdent, method)...)
			return false
		}
		return true
	})
	return calls
}

func isSimpleOriginCallerAliasRHS(rhs ast.Expr, unsafeIdent string) bool {
	if _, ok := isUnsafeMethodCall(rhs, unsafeIdent, "OriginCaller"); ok {
		return true
	}
	if call, ok := rhs.(*ast.CallExpr); ok && len(call.Args) == 1 && ident(call.Fun) == "string" {
		if _, ok := isUnsafeMethodCall(call.Args[0], unsafeIdent, "OriginCaller"); ok {
			return true
		}
	}
	return false
}

func isEmptyAddressExpr(e ast.Expr) bool {
	if lit, ok := e.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		return lit.Value == `""` || lit.Value == "``"
	}
	if call, ok := e.(*ast.CallExpr); ok && len(call.Args) == 1 && ident(call.Fun) == "address" {
		return isEmptyAddressExpr(call.Args[0])
	}
	return false
}

func isBenignOriginCallerSink(call *ast.CallExpr) bool {
	if name := ident(call.Fun); name == "println" || name == "print" || name == "string" {
		return true
	}
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		pkgName := ident(sel.X)
		if pkgName == "chain" && sel.Sel.Name == "Emit" {
			return true
		}
		if pkgName == "fmt" && (sel.Sel.Name == "Sprintf" || sel.Sel.Name == "Println" || sel.Sel.Name == "Printf") {
			return true
		}
	}
	return false
}

func assignContainsNonUnsafeCall(s *ast.AssignStmt, unsafeIdent, method string) bool {
	for _, rhs := range s.Rhs {
		if exprContainsNonUnsafeCall(rhs, unsafeIdent, method) {
			return true
		}
	}
	return false
}

func declContainsNonUnsafeCall(d *ast.DeclStmt, unsafeIdent, method string) bool {
	found := false
	ast.Inspect(d, func(n ast.Node) bool {
		if found {
			return false
		}
		if call, ok := n.(*ast.CallExpr); ok {
			if _, isTarget := isUnsafeMethodCall(call, unsafeIdent, method); !isTarget {
				found = true
				return false
			}
		}
		return true
	})
	return found
}

func exprContainsNonUnsafeCall(expr ast.Expr, unsafeIdent, method string) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		if found {
			return false
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if _, isTarget := isUnsafeMethodCall(call, unsafeIdent, method); isTarget {
			return true
		}
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if _, isTarget := isUnsafeMethodCall(sel.X, unsafeIdent, method); isTarget {
				return true
			}
		}
		if isBenignOriginCallerSink(call) {
			return true
		}
		found = true
		return false
	})
	return found
}
