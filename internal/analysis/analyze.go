package analysis

import (
	"strings"

	"github.com/jotel-dev/edgecase/internal/intake"
)

// Options configures a unified multi-detector static analysis run.
type Options struct {
	// AuthorizationPolicy optionally enables the owner-only configuration
	// authorization detector. When nil, only the policy-free Realm detectors run.
	AuthorizationPolicy *Policy
}

// AnalyzeSnapshot verifies snap once, runs all applicable static detectors in
// a fixed deterministic order over its production .gno files, and aggregates
// their findings and incomplete-coverage entries without duplicating snapshot
// coverage gaps.
func AnalyzeSnapshot(snap intake.Snapshot, opts Options) (Result, error) {
	if err := snap.Verify(); err != nil {
		return Result{}, err
	}
	if opts.AuthorizationPolicy != nil {
		if err := validatePolicy(*opts.AuthorizationPolicy); err != nil {
			return Result{}, err
		}
	}

	files := snapshotProductionFiles(snap)

	var combined Result
	detectors := []func([]sourceFile) (Result, error){
		checkUnsafeOriginSendFiles,
		checkUnsafeOriginCallerFiles,
		checkBankerCapabilityLeakFiles,
		checkMutablePointerLeakFiles,
	}
	for _, run := range detectors {
		res, err := run(files)
		if err != nil {
			return Result{}, err
		}
		combined.Findings = append(combined.Findings, res.Findings...)
		combined.Incomplete = append(combined.Incomplete, res.Incomplete...)
	}

	if opts.AuthorizationPolicy != nil {
		res, err := checkFiles(files, *opts.AuthorizationPolicy)
		if err != nil {
			return Result{}, err
		}
		combined.Findings = append(combined.Findings, res.Findings...)
		combined.Incomplete = append(combined.Incomplete, res.Incomplete...)
	}

	for _, gap := range snap.CoverageGaps {
		combined.Incomplete = append(combined.Incomplete, Evidence{
			Reason: "snapshot coverage gap: " + gap,
		})
	}

	return combined, nil
}

func snapshotProductionFiles(snap intake.Snapshot) []sourceFile {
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
	return files
}
