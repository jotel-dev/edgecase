package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/jotel-dev/edgecase/internal/analysis"
	"github.com/jotel-dev/edgecase/internal/assessment"
	"github.com/jotel-dev/edgecase/internal/intake"
	"github.com/jotel-dev/edgecase/internal/report"
)

const (
	exitOK       = 0
	exitFailure  = 1
	exitUsageErr = 2
)

type clientFactory func(assessment.Config) (*assessment.Client, error)

type targetKind int

const (
	targetLocalDir targetKind = iota
	targetAddress
	targetPackagePath
)

func main() {
	code := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr, assessment.NewClient, os.Getenv)
	os.Exit(code)
}

func run(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	newClient clientFactory,
	getenv func(string) string,
) int {
	if newClient == nil {
		newClient = assessment.NewClient
	}
	if getenv == nil {
		getenv = os.Getenv
	}

	if len(args) == 0 {
		printRootUsage(stderr)
		return exitUsageErr
	}
	if args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printRootUsage(stdout)
		return exitOK
	}
	if args[0] != "audit" {
		fmt.Fprintf(stderr, "unknown command %q\n\n", args[0])
		printRootUsage(stderr)
		return exitUsageErr
	}

	return runAudit(ctx, args[1:], stdout, stderr, newClient, getenv)
}

func runAudit(
	ctx context.Context,
	args []string,
	stdout io.Writer,
	stderr io.Writer,
	newClient clientFactory,
	getenv func(string) string,
) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		rpcEndpoint   string
		network       string
		chainDomain   string
		timeout       time.Duration
		format        string
		authFunc      string
		authProtected string
		authOwner     string
	)

	fs.StringVar(&rpcEndpoint, "rpc", "", "Gno RPC endpoint for deployed Realm assessment (fallback: EDGECASE_RPC)")
	fs.StringVar(&network, "network", "", "optional network name recorded in deployed report provenance")
	fs.StringVar(&chainDomain, "chain-domain", intake.DefaultChainDomain, "Gno chain domain for deployed package-path validation")
	fs.DurationVar(&timeout, "timeout", 0, "RPC request timeout for deployed assessment (0 uses assessment default)")
	fs.StringVar(&format, "format", "text", "output format: text or json")
	fs.StringVar(&authFunc, "auth-func", "", "optional exported function name for authorization analysis")
	fs.StringVar(&authProtected, "auth-protected", "", "optional protected state identifier for authorization analysis")
	fs.StringVar(&authOwner, "auth-owner", "", "optional owner identifier for authorization analysis")
	fs.Usage = func() {
		printAuditUsage(stderr, fs)
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsageErr
	}

	if fs.NArg() != 1 {
		fmt.Fprintf(stderr, "expected exactly 1 audit target, got %d\n\n", fs.NArg())
		printAuditUsage(stderr, fs)
		return exitUsageErr
	}

	format = strings.ToLower(strings.TrimSpace(format))
	if format != "text" && format != "json" {
		fmt.Fprintf(stderr, "invalid --format %q (expected text or json)\n", format)
		return exitUsageErr
	}
	if timeout < 0 {
		fmt.Fprintf(stderr, "invalid --timeout %s (must be >= 0)\n", timeout)
		return exitUsageErr
	}

	authPolicy, err := parseAuthPolicy(authFunc, authProtected, authOwner)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return exitUsageErr
	}

	target := fs.Arg(0)
	kind, err := classifyTarget(target, chainDomain)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return exitUsageErr
	}

	if rpcEndpoint == "" {
		rpcEndpoint = strings.TrimSpace(getenv("EDGECASE_RPC"))
	}
	if (kind == targetAddress || kind == targetPackagePath) && rpcEndpoint == "" {
		fmt.Fprintln(stderr, "--rpc or EDGECASE_RPC is required for deployed Realm targets")
		return exitUsageErr
	}

	var (
		snap intake.Snapshot
		meta *assessment.PackageMeta
	)

	switch kind {
	case targetLocalDir:
		snap, err = intake.LoadLocal(target)
		if err != nil {
			fmt.Fprintf(stderr, "local intake failed: %v\n", err)
			return exitFailure
		}
	case targetAddress, targetPackagePath:
		cfg := assessment.Config{
			Network:     network,
			RPCEndpoint: rpcEndpoint,
			ChainDomain: chainDomain,
			Timeout:     timeout,
		}
		client, cerr := newClient(cfg)
		if cerr != nil {
			fmt.Fprintf(stderr, "assessment client error: %v\n", cerr)
			return exitFailure
		}
		var res assessment.Result
		if kind == targetAddress {
			res, err = client.AssessAddress(ctx, target)
		} else {
			res, err = client.AssessPackagePath(ctx, target)
		}
		if err != nil {
			fmt.Fprintf(stderr, "deployed assessment failed: %v\n", err)
			return exitFailure
		}
		snap = res.Snapshot
		m := res.Meta
		meta = &m
	}

	analysisRes, err := analysis.AnalyzeSnapshot(snap, analysis.Options{
		AuthorizationPolicy: authPolicy,
	})
	if err != nil {
		fmt.Fprintf(stderr, "static analysis failed: %v\n", err)
		return exitFailure
	}

	rep, err := report.Build(snap, meta, analysisRes)
	if err != nil {
		fmt.Fprintf(stderr, "report build failed: %v\n", err)
		return exitFailure
	}

	switch format {
	case "json":
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			fmt.Fprintf(stderr, "encode json report: %v\n", err)
			return exitFailure
		}
	case "text":
		if err := writeTextReport(stdout, rep); err != nil {
			fmt.Fprintf(stderr, "write text report: %v\n", err)
			return exitFailure
		}
	}

	return exitOK
}

func parseAuthPolicy(fn, protected, owner string) (*analysis.Policy, error) {
	setCount := 0
	for _, v := range []string{fn, protected, owner} {
		if v != "" {
			setCount++
		}
	}
	if setCount == 0 {
		return nil, nil
	}
	if setCount != 3 {
		return nil, fmt.Errorf("--auth-func, --auth-protected, and --auth-owner must all be provided together")
	}
	return &analysis.Policy{
		Function:  fn,
		Protected: protected,
		Owner:     owner,
	}, nil
}

func classifyTarget(target, chainDomain string) (targetKind, error) {
	if target == "" || strings.TrimSpace(target) != target {
		return 0, fmt.Errorf("invalid empty or whitespace-padded target %q", target)
	}
	if chainDomain == "" {
		chainDomain = intake.DefaultChainDomain
	}

	if info, err := os.Stat(target); err == nil {
		if info.IsDir() {
			return targetLocalDir, nil
		}
		return 0, fmt.Errorf("local target %q is not a directory", target)
	}

	if looksLikeFilesystemPath(target) {
		return 0, fmt.Errorf("local directory %q does not exist", target)
	}

	if strings.HasPrefix(target, "g1") && !strings.Contains(target, "/") {
		return targetAddress, nil
	}

	if err := intake.ValidatePackagePath(target, chainDomain); err != nil {
		return 0, fmt.Errorf("invalid target %q: %w", target, err)
	}
	if strings.HasPrefix(target, chainDomain+"/p/") {
		return 0, fmt.Errorf("target %q is a /p/ package; Edgecase audits /r/ Realms (/p/ packages are analyzed as dependencies)", target)
	}
	return targetPackagePath, nil
}

func looksLikeFilesystemPath(target string) bool {
	if strings.HasPrefix(target, ".") || strings.HasPrefix(target, "/") || strings.HasPrefix(target, "\\") || strings.HasPrefix(target, "~") {
		return true
	}
	if strings.Contains(target, "\\") {
		return true
	}
	if len(target) >= 2 && ((target[0] >= 'a' && target[0] <= 'z') || (target[0] >= 'A' && target[0] <= 'Z')) && target[1] == ':' {
		return true
	}
	return false
}

func writeTextReport(w io.Writer, rep report.Report) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Target: %s (%s)\n", rep.Target.PackagePath, rep.Target.Origin)
	if rep.Target.PackageAddress != "" {
		fmt.Fprintf(&b, "Address: %s\n", rep.Target.PackageAddress)
	}
	if rep.Target.Origin == intake.OriginDeployed {
		if rep.Target.Network != "" {
			fmt.Fprintf(&b, "Network: %s\n", rep.Target.Network)
		}
		if rep.Target.ChainID != "" {
			fmt.Fprintf(&b, "Chain ID: %s\n", rep.Target.ChainID)
		}
		if rep.Target.BlockHeight > 0 {
			fmt.Fprintf(&b, "Block Height: %d\n", rep.Target.BlockHeight)
		}
		if rep.Target.RPCEndpoint != "" {
			fmt.Fprintf(&b, "RPC Endpoint: %s\n", rep.Target.RPCEndpoint)
		}
		if rep.PackageMeta != nil {
			fmt.Fprintf(&b, "Package Status: %s", rep.PackageMeta.Status)
			if rep.PackageMeta.Pending {
				b.WriteString(" (pending)")
			}
			b.WriteByte('\n')
			if rep.PackageMeta.Creator != "" {
				fmt.Fprintf(&b, "Creator: %s\n", rep.PackageMeta.Creator)
			}
		}
	}
	fmt.Fprintf(&b, "Snapshot Digest: %s\n", rep.Target.SnapshotDigest)
	fmt.Fprintf(&b, "Coverage: %s\n", rep.CoverageStatus)

	if rep.CoverageStatus == report.CoverageIncomplete {
		b.WriteString("WARNING: Coverage is incomplete; zero findings does not mean the Realm is safe.\n")
	}
	for _, gap := range rep.CoverageGaps {
		fmt.Fprintf(&b, "  - coverage gap: %s\n", gap)
	}
	for _, inc := range rep.Incomplete {
		loc := formatLocation(inc.Location)
		if loc != "" {
			fmt.Fprintf(&b, "  - incomplete [%s] (%s): %s\n", inc.Source, loc, inc.Reason)
		} else {
			fmt.Fprintf(&b, "  - incomplete [%s]: %s\n", inc.Source, inc.Reason)
		}
	}

	fmt.Fprintf(&b, "Findings: %d\n", len(rep.Findings))
	for i, f := range rep.Findings {
		loc := formatLocation(&f.Location)
		if loc != "" {
			fmt.Fprintf(&b, "  %d. [%s] %s (%s): %s\n", i+1, f.Classification, f.Detector, loc, f.Reason)
		} else {
			fmt.Fprintf(&b, "  %d. [%s] %s: %s\n", i+1, f.Classification, f.Detector, f.Reason)
		}
	}

	_, err := io.WriteString(w, b.String())
	return err
}

func formatLocation(loc *report.SourceLocation) string {
	if loc == nil {
		return ""
	}
	var parts []string
	if loc.Function != "" {
		parts = append(parts, "func="+loc.Function)
	}
	if loc.Protected != "" {
		parts = append(parts, "state="+loc.Protected)
	}
	if loc.Start.IsValid() {
		parts = append(parts, fmt.Sprintf("%s:%d:%d", loc.Start.Filename, loc.Start.Line, loc.Start.Column))
	}
	return strings.Join(parts, ", ")
}

func printRootUsage(w io.Writer) {
	fmt.Fprintln(w, "Edgecase — Gno smart-contract security auditing tool")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  edgecase audit [flags] <dir | g1-address | gno.land/r/...>")
}

func printAuditUsage(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintln(w, "Usage:")
	fmt.Fprintln(w, "  edgecase audit [flags] <dir | g1-address | gno.land/r/...>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fs.PrintDefaults()
}
