// Package report assembles deterministic security assessment reports from
// verified source snapshots, optional deployed package metadata, and analysis results.
package report

import (
	"fmt"
	"go/token"
	"time"

	"github.com/jotel-dev/edgecase/internal/analysis"
	"github.com/jotel-dev/edgecase/internal/assessment"
	"github.com/jotel-dev/edgecase/internal/intake"
)

// Classification describes what available evidence establishes for a finding.
type Classification string

const (
	ClassificationPotential     Classification = "Potential"
	ClassificationConfirmed     Classification = "Confirmed"
	ClassificationInformational Classification = "Informational"
)

// Severity describes the assessed impact of a finding when supported by evidence.
type Severity string

const (
	SeverityUnspecified Severity = "Unspecified"
	SeverityCritical    Severity = "Critical"
	SeverityHigh        Severity = "High"
	SeverityMedium      Severity = "Medium"
	SeverityLow         Severity = "Low"
)

// CoverageStatus indicates whether snapshot retrieval and analysis covered the full target.
type CoverageStatus string

const (
	CoverageComplete   CoverageStatus = "Complete"
	CoverageIncomplete CoverageStatus = "Incomplete"
)

// FileProvenance records the name and SHA-256 hex digest of an assessed file.
type FileProvenance struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// Provenance captures verified target identity and snapshot origin metadata.
type Provenance struct {
	Origin         intake.Origin    `json:"origin"`
	Network        string           `json:"network,omitempty"`
	ChainID        string           `json:"chain_id,omitempty"`
	RPCEndpoint    string           `json:"rpc_endpoint,omitempty"`
	BlockHeight    int64            `json:"block_height,omitempty"`
	PackagePath    string           `json:"package_path"`
	PackageAddress string           `json:"package_address"`
	RetrievedAt    time.Time        `json:"retrieved_at"`
	SnapshotDigest string           `json:"snapshot_digest"`
	Files          []FileProvenance `json:"files"`
}

// SourceLocation identifies the analyzed function, state variable, and source span.
type SourceLocation struct {
	Function  string         `json:"function,omitempty"`
	Protected string         `json:"protected,omitempty"`
	Start     token.Position `json:"start,omitempty"`
	End       token.Position `json:"end,omitempty"`
}

// RuntimeEvidence records controlled verification output when a finding is executed.
type RuntimeEvidence struct {
	Verified    bool   `json:"verified"`
	ToolVersion string `json:"tool_version,omitempty"`
	Summary     string `json:"summary,omitempty"`
}

// Finding represents a single security finding in a report.
type Finding struct {
	Detector        string           `json:"detector"`
	Classification  Classification   `json:"classification"`
	Severity        Severity         `json:"severity"`
	Reason          string           `json:"reason"`
	Location        SourceLocation   `json:"location"`
	RuntimeEvidence *RuntimeEvidence `json:"runtime_evidence,omitempty"`
	Reproduction    string           `json:"reproduction,omitempty"`
	SuggestedFix    string           `json:"suggested_fix,omitempty"`
}

// IncompleteItem records an aspect of the target that could not be fully analyzed.
type IncompleteItem struct {
	Source   string          `json:"source"`
	Reason   string          `json:"reason"`
	Location *SourceLocation `json:"location,omitempty"`
}

// Report is the unified security assessment output for local and deployed Gno Realms.
type Report struct {
	Target         Provenance              `json:"target"`
	PackageMeta    *assessment.PackageMeta `json:"package_meta,omitempty"`
	CoverageStatus CoverageStatus          `json:"coverage_status"`
	Findings       []Finding               `json:"findings"`
	CoverageGaps   []string                `json:"coverage_gaps,omitempty"`
	Incomplete     []IncompleteItem        `json:"incomplete,omitempty"`
}

// Build verifies snap and constructs a deterministic Report from snap, optional
// deployed package metadata, and static analysis results.
func Build(snap intake.Snapshot, meta *assessment.PackageMeta, analysisRes analysis.Result) (Report, error) {
	if err := snap.Verify(); err != nil {
		return Report{}, err
	}
	if snap.Origin == intake.OriginLocal && meta != nil {
		return Report{}, fmt.Errorf("deployed package metadata cannot be attached to a local snapshot")
	}

	var copiedMeta *assessment.PackageMeta
	if meta != nil {
		if meta.Path != snap.PackagePath {
			return Report{}, fmt.Errorf("package metadata path %q does not match snapshot path %q", meta.Path, snap.PackagePath)
		}
		m := *meta
		copiedMeta = &m
	}

	files := make([]FileProvenance, len(snap.Files))
	for i, f := range snap.Files {
		files[i] = FileProvenance{
			Name:   f.Name,
			SHA256: f.SHA256,
		}
	}

	findings := make([]Finding, len(analysisRes.Findings))
	for i, f := range analysisRes.Findings {
		// Static analyzer findings must remain Potential until controlled verification
		// produces runtime evidence; never promote them to Confirmed here.
		classification := ClassificationPotential
		if f.Classification == string(ClassificationInformational) {
			classification = ClassificationInformational
		}
		detector := f.Detector
		if detector == "" {
			detector = analysis.DetectorAuthorization
		}
		findings[i] = Finding{
			Detector:       detector,
			Classification: classification,
			Severity:       SeverityUnspecified,
			Reason:         f.Reason,
			Location: SourceLocation{
				Function:  f.Function,
				Protected: f.Protected,
				Start:     f.Start,
				End:       f.End,
			},
		}
	}

	coverageGaps := append([]string(nil), snap.CoverageGaps...)

	incomplete := make([]IncompleteItem, 0, len(analysisRes.Incomplete))
	for _, inc := range analysisRes.Incomplete {
		var loc *SourceLocation
		if inc.Function != "" || inc.Protected != "" || inc.Start.IsValid() || inc.End.IsValid() {
			loc = &SourceLocation{
				Function:  inc.Function,
				Protected: inc.Protected,
				Start:     inc.Start,
				End:       inc.End,
			}
		}
		incomplete = append(incomplete, IncompleteItem{
			Source:   "analysis",
			Reason:   inc.Reason,
			Location: loc,
		})
	}

	coverageStatus := CoverageComplete
	if len(coverageGaps) > 0 || len(incomplete) > 0 {
		coverageStatus = CoverageIncomplete
	}

	return Report{
		Target: Provenance{
			Origin:         snap.Origin,
			Network:        snap.Network,
			ChainID:        snap.ChainID,
			RPCEndpoint:    snap.RPCEndpoint,
			BlockHeight:    snap.BlockHeight,
			PackagePath:    snap.PackagePath,
			PackageAddress: snap.PackageAddress,
			RetrievedAt:    snap.RetrievedAt,
			SnapshotDigest: snap.Digest,
			Files:          files,
		},
		PackageMeta:    copiedMeta,
		CoverageStatus: coverageStatus,
		Findings:       findings,
		CoverageGaps:   coverageGaps,
		Incomplete:     incomplete,
	}, nil
}
