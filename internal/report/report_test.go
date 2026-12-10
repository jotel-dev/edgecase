package report

import (
	"bytes"
	"encoding/json"
	"go/token"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/jotel-dev/edgecase/internal/analysis"
	"github.com/jotel-dev/edgecase/internal/assessment"
	"github.com/jotel-dev/edgecase/internal/intake"
)

func buildTestDeployedSnapshot(t *testing.T, pkgPath string, files []intake.File, gaps []string) intake.Snapshot {
	t.Helper()
	snap, err := intake.BuildSnapshot(
		intake.OriginDeployed,
		"testnet",
		"onyx-1",
		"https://rpc.example:443",
		12345,
		pkgPath,
		time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC),
		files,
		gaps,
	)
	if err != nil {
		t.Fatalf("BuildSnapshot: %v", err)
	}
	return snap
}

func TestBuildLocalSnapshotReport(t *testing.T) {
	dir := filepath.Join("..", "..", "testdata", "fixtures", "vulnerable-config")
	snap, err := intake.LoadLocal(dir)
	if err != nil {
		t.Fatalf("LoadLocal: %v", err)
	}

	policy := analysis.Policy{Function: "UpdateConfig", Protected: "configValue", Owner: "owner"}
	res, err := analysis.CheckSnapshot(snap, policy)
	if err != nil {
		t.Fatalf("CheckSnapshot: %v", err)
	}

	rep, err := Build(snap, nil, res)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	if rep.Target.Origin != intake.OriginLocal || rep.Target.PackagePath != snap.PackagePath || rep.Target.SnapshotDigest != snap.Digest {
		t.Fatalf("unexpected local target provenance: %+v", rep.Target)
	}
	if rep.PackageMeta != nil {
		t.Fatalf("expected nil PackageMeta for local snapshot, got %+v", rep.PackageMeta)
	}
	if rep.CoverageStatus != CoverageComplete {
		t.Fatalf("expected CoverageComplete, got %q (gaps=%v, incomplete=%v)", rep.CoverageStatus, rep.CoverageGaps, rep.Incomplete)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(rep.Findings))
	}
	f := rep.Findings[0]
	if f.Classification != ClassificationPotential {
		t.Fatalf("expected ClassificationPotential, got %q", f.Classification)
	}
	if f.Severity != SeverityUnspecified {
		t.Fatalf("expected SeverityUnspecified, got %q", f.Severity)
	}
	if f.RuntimeEvidence != nil || f.Reproduction != "" || f.SuggestedFix != "" {
		t.Fatalf("expected no fabricated runtime evidence/reproduction/fix, got %+v", f)
	}
	if f.Location.Function != "UpdateConfig" || f.Location.Protected != "configValue" || !f.Location.Start.IsValid() {
		t.Fatalf("unexpected finding location: %+v", f.Location)
	}
}

func TestBuildDeployedSnapshotReportWithMetadata(t *testing.T) {
	const pkg = "gno.land/r/demo/config"
	f, err := intake.NewFile("config.gno", []byte("package config\n\nvar owner address\nvar configValue string\n\nfunc UpdateConfig(cur realm, v string) {\n\tconfigValue = v\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	snap := buildTestDeployedSnapshot(t, pkg, []intake.File{f}, nil)
	meta := &assessment.PackageMeta{
		Path:    pkg,
		Status:  assessment.StatusLive,
		Creator: "g1edq4dugw0sgat4zxcw9xardvuydqf6cgleuc8p",
		Height:  12300,
	}

	policy := analysis.Policy{Function: "UpdateConfig", Protected: "configValue", Owner: "owner"}
	res, err := analysis.CheckSnapshot(snap, policy)
	if err != nil {
		t.Fatalf("CheckSnapshot: %v", err)
	}

	rep, err := Build(snap, meta, res)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	if rep.Target.Origin != intake.OriginDeployed || rep.Target.ChainID != "onyx-1" || rep.Target.BlockHeight != 12345 {
		t.Fatalf("unexpected deployed provenance: %+v", rep.Target)
	}
	if rep.PackageMeta == nil || rep.PackageMeta.Creator != meta.Creator || rep.PackageMeta.Status != assessment.StatusLive {
		t.Fatalf("unexpected package metadata: %+v", rep.PackageMeta)
	}
	// Mutating caller's meta must not affect the built report.
	meta.Creator = "g1mutated"
	if rep.PackageMeta.Creator == "g1mutated" {
		t.Fatal("expected report to defensively copy PackageMeta")
	}
	if rep.CoverageStatus != CoverageComplete || len(rep.Findings) != 1 || rep.Findings[0].Classification != ClassificationPotential {
		t.Fatalf("unexpected report findings/coverage: %+v", rep)
	}
}

func TestBuildRejectsTamperedSnapshots(t *testing.T) {
	f, _ := intake.NewFile("a.gno", []byte("package demo\n"))
	base := buildTestDeployedSnapshot(t, "gno.land/r/demo/app", []intake.File{f}, nil)

	t.Run("tampered_file_data", func(t *testing.T) {
		tampered := base
		tampered.Files = append([]intake.File(nil), base.Files...)
		tampered.Files[0].Data = []byte("package demo // modified\n")
		if _, err := Build(tampered, nil, analysis.Result{}); err == nil {
			t.Fatal("expected tampered file data to be rejected")
		}
	})

	t.Run("tampered_package_address", func(t *testing.T) {
		tampered := base
		tampered.PackageAddress = "g1wymu47drhr0kuq2098m792lytgtj2nyx77yrsm"
		if _, err := Build(tampered, nil, analysis.Result{}); err == nil {
			t.Fatal("expected tampered package address to be rejected")
		}
	})

	t.Run("tampered_digest", func(t *testing.T) {
		tampered := base
		tampered.Digest = "0000000000000000000000000000000000000000000000000000000000000000"
		if _, err := Build(tampered, nil, analysis.Result{}); err == nil {
			t.Fatal("expected tampered digest to be rejected")
		}
	})
}

func TestBuildStaticFindingsRemainPotential(t *testing.T) {
	f, _ := intake.NewFile("a.gno", []byte("package demo\n"))
	snap := buildTestDeployedSnapshot(t, "gno.land/r/demo/app", []intake.File{f}, nil)

	res := analysis.Result{
		Findings: []analysis.Finding{
			{
				Evidence: analysis.Evidence{
					Function:  "SetVal",
					Protected: "val",
					Reason:    "missing owner check",
					Start:     token.Position{Filename: "a.gno", Line: 3, Column: 1},
					End:       token.Position{Filename: "a.gno", Line: 3, Column: 10},
				},
				// Even if an input claims Confirmed, Build must not promote static findings.
				Classification: "Confirmed",
			},
		},
	}

	rep, err := Build(snap, nil, res)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].Classification != ClassificationPotential {
		t.Fatalf("expected ClassificationPotential, got %+v", rep.Findings)
	}
	if rep.Findings[0].Detector != analysis.DetectorAuthorization {
		t.Fatalf("expected default detector %q, got %q", analysis.DetectorAuthorization, rep.Findings[0].Detector)
	}
}

func TestBuildPreservesDetectorIdentifier(t *testing.T) {
	f, err := intake.NewFile("shop.gno", []byte("package shop\nimport \"chain/runtime/unsafe\"\nvar c int64\nfunc Buy(cur realm) {\n\tc += unsafe.OriginSend().AmountOf(\"ugnot\")\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	snap := buildTestDeployedSnapshot(t, "gno.land/r/demo/shop", []intake.File{f}, nil)
	res, err := analysis.CheckUnsafeOriginSendSnapshot(snap)
	if err != nil {
		t.Fatalf("CheckUnsafeOriginSendSnapshot: %v", err)
	}
	rep, err := Build(snap, nil, res)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(rep.Findings))
	}
	if rep.Findings[0].Detector != analysis.DetectorUnsafeOriginSend {
		t.Fatalf("expected detector %q, got %q", analysis.DetectorUnsafeOriginSend, rep.Findings[0].Detector)
	}
	if rep.Findings[0].Classification != ClassificationPotential {
		t.Fatalf("expected ClassificationPotential, got %q", rep.Findings[0].Classification)
	}
}

func TestBuildPreservesOriginCallerDetectorIdentifier(t *testing.T) {
	f, err := intake.NewFile("admin.gno", []byte("package admin\nimport \"chain/runtime/unsafe\"\nvar owner address\nfunc SetPaused(cur realm) {\n\tif unsafe.OriginCaller() != owner {\n\t\tpanic(\"owner only\")\n\t}\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	snap := buildTestDeployedSnapshot(t, "gno.land/r/demo/admin", []intake.File{f}, nil)
	res, err := analysis.CheckUnsafeOriginCallerSnapshot(snap)
	if err != nil {
		t.Fatalf("CheckUnsafeOriginCallerSnapshot: %v", err)
	}
	rep, err := Build(snap, nil, res)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(rep.Findings))
	}
	if rep.Findings[0].Detector != analysis.DetectorUnsafeOriginCaller {
		t.Fatalf("expected detector %q, got %q", analysis.DetectorUnsafeOriginCaller, rep.Findings[0].Detector)
	}
	if rep.Findings[0].Classification != ClassificationPotential {
		t.Fatalf("expected ClassificationPotential, got %q", rep.Findings[0].Classification)
	}
}

func TestBuildPreservesBankerCapabilityLeakDetectorIdentifier(t *testing.T) {
	f, err := intake.NewFile("treasury.gno", []byte("package treasury\nimport \"chain/banker\"\nfunc GetBanker(cur realm) banker.Banker {\n\treturn banker.NewBanker(banker.BankerTypeRealmSend, cur)\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	snap := buildTestDeployedSnapshot(t, "gno.land/r/demo/treasury", []intake.File{f}, nil)
	res, err := analysis.CheckBankerCapabilityLeakSnapshot(snap)
	if err != nil {
		t.Fatalf("CheckBankerCapabilityLeakSnapshot: %v", err)
	}
	rep, err := Build(snap, nil, res)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(rep.Findings))
	}
	if rep.Findings[0].Detector != analysis.DetectorBankerCapabilityLeak {
		t.Fatalf("expected detector %q, got %q", analysis.DetectorBankerCapabilityLeak, rep.Findings[0].Detector)
	}
	if rep.Findings[0].Classification != ClassificationPotential {
		t.Fatalf("expected ClassificationPotential, got %q", rep.Findings[0].Classification)
	}
}

func TestBuildPreservesMutablePointerLeakDetectorIdentifier(t *testing.T) {
	f, err := intake.NewFile("store.gno", []byte("package store\nimport \"gno.land/p/nt/avl/v0\"\nvar balances = avl.NewTree()\nfunc GetBalances() *avl.Tree {\n\treturn balances\n}\n"))
	if err != nil {
		t.Fatal(err)
	}
	snap := buildTestDeployedSnapshot(t, "gno.land/r/demo/store", []intake.File{f}, nil)
	res, err := analysis.CheckMutablePointerLeakSnapshot(snap)
	if err != nil {
		t.Fatalf("CheckMutablePointerLeakSnapshot: %v", err)
	}
	rep, err := Build(snap, nil, res)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(rep.Findings))
	}
	if rep.Findings[0].Detector != analysis.DetectorMutablePointerLeak {
		t.Fatalf("expected detector %q, got %q", analysis.DetectorMutablePointerLeak, rep.Findings[0].Detector)
	}
	if rep.Findings[0].Classification != ClassificationPotential {
		t.Fatalf("expected ClassificationPotential, got %q", rep.Findings[0].Classification)
	}
}

func TestBuildEmptyFindingsWithIncompleteCoverage(t *testing.T) {
	f, _ := intake.NewFile("a.gno", []byte("package demo\n"))

	t.Run("snapshot_coverage_gaps", func(t *testing.T) {
		snap := buildTestDeployedSnapshot(t, "gno.land/r/demo/app", []intake.File{f}, []string{"unresolved external import: gno.land/p/nt/ufmt/v0"})
		rep, err := Build(snap, nil, analysis.Result{})
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if rep.CoverageStatus != CoverageIncomplete {
			t.Fatalf("expected CoverageIncomplete, got %q", rep.CoverageStatus)
		}
		if len(rep.Findings) != 0 || len(rep.CoverageGaps) != 1 {
			t.Fatalf("unexpected findings/gaps: %+v", rep)
		}
	})

	t.Run("analyzer_incomplete_entries", func(t *testing.T) {
		snap := buildTestDeployedSnapshot(t, "gno.land/r/demo/app", []intake.File{f}, nil)
		res := analysis.Result{
			Incomplete: []analysis.Evidence{
				{Function: "Update", Protected: "cfg", Reason: "unsupported control flow"},
			},
		}
		rep, err := Build(snap, nil, res)
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		if rep.CoverageStatus != CoverageIncomplete {
			t.Fatalf("expected CoverageIncomplete, got %q", rep.CoverageStatus)
		}
		if len(rep.Findings) != 0 || len(rep.Incomplete) != 1 || rep.Incomplete[0].Source != "analysis" {
			t.Fatalf("unexpected incomplete entries: %+v", rep)
		}
	})
}

func TestBuildDeterministicOutput(t *testing.T) {
	f, _ := intake.NewFile("a.gno", []byte("package demo\n"))
	snap := buildTestDeployedSnapshot(t, "gno.land/r/demo/app", []intake.File{f}, []string{"gap-1"})
	meta := &assessment.PackageMeta{Path: "gno.land/r/demo/app", Status: assessment.StatusLive}
	res := analysis.Result{
		Findings: []analysis.Finding{
			{Evidence: analysis.Evidence{Function: "F", Protected: "p", Reason: "r"}, Classification: "Potential"},
		},
		Incomplete: []analysis.Evidence{{Reason: "inc"}},
	}

	r1, err := Build(snap, meta, res)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := Build(snap, meta, res)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(r1, r2) {
		t.Fatalf("reports differ:\n%#v\nvs\n%#v", r1, r2)
	}
	b1, err := json.Marshal(r1)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := json.Marshal(r2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Fatalf("JSON differs:\n%s\nvs\n%s", b1, b2)
	}
}

func TestBuildOptionalPackageMetadataHandling(t *testing.T) {
	f, _ := intake.NewFile("a.gno", []byte("package demo\n"))
	deployedSnap := buildTestDeployedSnapshot(t, "gno.land/r/demo/app", []intake.File{f}, nil)

	// Nil metadata is valid for deployed snapshots (e.g., metadata omitted).
	rep, err := Build(deployedSnap, nil, analysis.Result{})
	if err != nil || rep.PackageMeta != nil {
		t.Fatalf("expected nil PackageMeta to succeed, got rep=%+v err=%v", rep, err)
	}

	// Empty or mismatched metadata path must be rejected.
	for _, meta := range []*assessment.PackageMeta{
		{Path: "", Status: assessment.StatusLive},
		{Path: "gno.land/r/demo/other", Status: assessment.StatusLive},
	} {
		if _, err := Build(deployedSnap, meta, analysis.Result{}); err == nil {
			t.Fatalf("expected error for PackageMeta path %q", meta.Path)
		}
	}

	// Deployed metadata attached to a local snapshot must be rejected.
	dir := filepath.Join("..", "..", "testdata", "fixtures", "vulnerable-config")
	localSnap, err := intake.LoadLocal(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Build(localSnap, &assessment.PackageMeta{Path: localSnap.PackagePath, Status: assessment.StatusLive}, analysis.Result{}); err == nil {
		t.Fatal("expected error when attaching deployed metadata to local snapshot")
	}
}
