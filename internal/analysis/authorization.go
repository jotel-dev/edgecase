// Package analysis checks Edgecase's explicit owner-only configuration policy.
package analysis

import (
	"fmt"
	"go/ast"
	"go/token"
	"os"
	"path/filepath"
	"strings"

	"github.com/gnolang/gno/gnovm/pkg/parser"
	"github.com/jotel-dev/edgecase/internal/intake"
)

// Policy names an exported crossing setter, its protected string, and its owner address.
type Policy struct {
	Function, Protected, Owner string
}

type Evidence struct {
	Function, Protected, Reason string
	Start, End                  token.Position // End is exclusive.
}

// DetectorAuthorization identifies Edgecase's owner-only configuration policy detector.
const DetectorAuthorization = "analysis/authorization"

type Finding struct {
	Evidence
	Classification string
	Detector       string
}

type Result struct {
	Findings   []Finding
	Incomplete []Evidence
}

type sourceFile struct {
	name     string
	src      []byte
	fromDisk bool
}

func validatePolicy(p Policy) error {
	if !token.IsIdentifier(p.Function) || !ast.IsExported(p.Function) ||
		!token.IsIdentifier(p.Owner) || !token.IsIdentifier(p.Protected) ||
		p.Owner == p.Protected || p.Owner == "_" || p.Protected == "_" {
		return fmt.Errorf("expected an exported function and distinct owner and state identifiers")
	}
	return nil
}

// Check analyzes production files in one realm directory. Errors mean intake
// failed; an empty Findings slice alone says nothing about coverage.
func Check(dir string, p Policy) (Result, error) {
	if err := validatePolicy(p); err != nil {
		return Result{}, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return Result{}, err
	}
	var files []sourceFile
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".gno") || strings.HasSuffix(name, "_test.gno") || strings.HasSuffix(name, "_filetest.gno") {
			continue
		}
		files = append(files, sourceFile{name: filepath.Join(dir, name), fromDisk: true})
	}
	return checkFiles(files, p)
}

// CheckSnapshot verifies snap and analyzes its production .gno files in memory.
// Any snapshot coverage gaps are propagated into Result.Incomplete.
func CheckSnapshot(snap intake.Snapshot, p Policy) (Result, error) {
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
	result, err := checkFiles(files, p)
	if err != nil {
		return result, err
	}
	for _, gap := range snap.CoverageGaps {
		result.Incomplete = append(result.Incomplete, Evidence{
			Function:  p.Function,
			Protected: p.Protected,
			Reason:    "snapshot coverage gap: " + gap,
		})
	}
	return result, nil
}

func checkFiles(files []sourceFile, p Policy) (Result, error) {
	var result Result
	if err := validatePolicy(p); err != nil {
		return result, err
	}
	set := token.NewFileSet()
	var target *ast.FuncDecl
	var targetFile *ast.File
	var pkg string
	vars := map[string]string{}
	firstDeclaration := map[string]token.Position{}
	shadowed := false
	for _, sf := range files {
		var src any
		if !sf.fromDisk {
			if sf.src == nil {
				src = []byte{}
			} else {
				src = sf.src
			}
		}
		file, err := parser.ParseFile(set, sf.name, src, 0)
		if err != nil {
			return result, err
		}
		if pkg != "" && pkg != file.Name.Name {
			return result, fmt.Errorf("mixed production packages")
		}
		pkg = file.Name.Name
		for _, binding := range []string{p.Protected, p.Owner} {
			if obj := file.Scope.Lookup(binding); obj != nil {
				pos := set.PositionFor(obj.Pos(), false)
				if first, exists := firstDeclaration[binding]; exists {
					return result, fmt.Errorf("duplicate package declaration %q at %s (first declared at %s)", binding, pos, first)
				}
				firstDeclaration[binding] = pos
			}
		}
		for _, builtin := range []string{"realm", "panic", "address", "string"} {
			if file.Scope.Lookup(builtin) != nil {
				shadowed = true
			}
		}
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.Name == p.Function {
					if target != nil {
						return result, fmt.Errorf("duplicate function %s", p.Function)
					}
					target, targetFile = d, file
				}
			case *ast.GenDecl:
				if d.Tok != token.VAR {
					continue
				}
				for _, spec := range d.Specs {
					v := spec.(*ast.ValueSpec)
					for _, n := range v.Names {
						vars[n.Name] = ident(v.Type)
					}
				}
			}
		}
	}
	evidence := func(n ast.Node, reason string) Evidence {
		e := Evidence{Function: p.Function, Protected: p.Protected, Reason: reason}
		if n != nil {
			e.Start, e.End = set.PositionFor(n.Pos(), false), set.PositionFor(n.End(), false)
		}
		return e
	}
	incomplete := func(n ast.Node, reason string) {
		result.Incomplete = append(result.Incomplete, evidence(n, reason))
	}
	if target == nil {
		incomplete(nil, "target receiverless function unavailable")
		return result, nil
	}
	fields := target.Type.Params.List
	if shadowed || len(targetFile.Imports) != 0 || vars[p.Owner] != "address" || vars[p.Protected] != "string" ||
		target.Body == nil || target.Type.Results != nil || len(fields) != 2 ||
		len(fields[0].Names) != 1 || fields[0].Names[0].Name != "cur" || ident(fields[0].Type) != "realm" ||
		len(fields[1].Names) != 1 || ident(fields[1].Type) != "string" {
		incomplete(target, "unsupported setter signature, package bindings, or imports")
		return result, nil
	}
	value := fields[1].Names[0].Name
	reserved := func(name string) bool {
		return name == p.Owner || name == p.Protected || name == "panic" || name == "_"
	}
	if reserved("cur") || reserved(value) || value == "cur" {
		incomplete(target, "parameter shadows a required binding")
		return result, nil
	}

	// Only recognized statements can precede a classified write. Stop at the
	// first unknown effect: subsequent bindings and reachability are uncertain.
	caller := ""
	authorized := false
	currentFrame := false
	callerFromCurrentFrame := false
	for _, stmt := range target.Body.List {
		switch s := stmt.(type) {
		case *ast.IfStmt:
			if s.Init == nil && s.Else == nil && rejects(s.Body) {
				if neg, ok := s.Cond.(*ast.UnaryExpr); ok && neg.Op == token.NOT && ident(receiver(neg.X, "IsCurrent")) == "cur" {
					currentFrame = true
					continue
				}
				if cmp, ok := s.Cond.(*ast.BinaryExpr); ok && cmp.Op == token.NEQ && caller != "" && ident(cmp.X) == caller && ident(cmp.Y) == p.Owner {
					if !callerFromCurrentFrame {
						incomplete(s, "caller identity read before realm context validation")
						return result, nil
					}
					authorized = true
					continue
				}
			}
		case *ast.AssignStmt:
			if len(s.Lhs) != 1 || len(s.Rhs) != 1 {
				break
			}
			lhs, rhs := ident(s.Lhs[0]), s.Rhs[0]
			if s.Tok == token.DEFINE && caller == "" && lhs != "" && !reserved(lhs) && lhs != value && lhs != "cur" &&
				ident(receiver(receiver(rhs, "Address"), "Previous")) == "cur" {
				caller = lhs
				callerFromCurrentFrame = currentFrame
				continue
			}
			if s.Tok == token.ASSIGN && lhs == p.Protected && (ident(rhs) == value || stringLiteral(rhs)) {
				if !authorized {
					result.Findings = append(result.Findings, Finding{
						Evidence:       evidence(s, "direct write without a preceding terminating immediate-caller versus owner check"),
						Classification: "Potential",
						Detector:       DetectorAuthorization,
					})
				}
				continue
			}
		}
		incomplete(stmt, "unsupported control flow, binding, or mutation; analysis stopped at this statement")
		break
	}
	return result, nil
}

func ident(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func stringLiteral(e ast.Expr) bool {
	lit, ok := e.(*ast.BasicLit)
	return ok && lit.Kind == token.STRING
}

// receiver returns the receiver of a zero-argument method call.
func receiver(e ast.Expr, method string) ast.Expr {
	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return nil
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != method {
		return nil
	}
	return sel.X
}

func rejects(body *ast.BlockStmt) bool {
	if len(body.List) != 1 {
		return false
	}
	stmt, ok := body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := stmt.X.(*ast.CallExpr)
	return ok && ident(call.Fun) == "panic" && len(call.Args) == 1 && stringLiteral(call.Args[0])
}
