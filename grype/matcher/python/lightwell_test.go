package python

import (
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// TestMatcherPython_Lightwell drives Red Hat Lightwell matching for PyPI
// packages, whose builds carry a local version suffix (3.0.1+rhlw.1), through
// a DB with the upstream GHSA disclosure for PyPDF2 and the Lightwell advisory
// remediating its 3.0.1 line. The advisory is in the lightwell:python
// ecosystem, which a search rule (v6.KnownSearchRules) adds to the searches
// of a Lightwell build only.
//
// CVE-2023-36464 / GHSA-4vvm-4w3v-6mr8 flags PyPDF2 >= 2.2.0, <= 3.0.1 with
// no upstream fix.
func TestMatcherPython_Lightwell(t *testing.T) {
	const (
		upstreamGHSA   = "GHSA-4vvm-4w3v-6mr8"
		upstreamCVE    = "CVE-2023-36464"
		lightwell301   = "RHLW-2026-821eaab8409c2a61"
		unaffectedRule = "UnaffectedPackageEntry"
	)

	tests := []struct {
		name       string
		version    string
		suppressed bool // the Lightwell advisory clears the GHSA; else the GHSA matches
	}{
		{
			// not a Lightwell build, so the advisory is never searched
			name:    "upstream 3.0.1 matches upstream GHSA",
			version: "3.0.1",
		},
		{
			// not a Lightwell build, so the advisory is never searched
			name:    "upstream 3.0.2 matches upstream GHSA above lightwell range",
			version: "3.0.2",
		},
		{
			name:       "lightwell 3.0.1+rhlw.1 at the fix: NAK suppresses",
			version:    "3.0.1+rhlw.1",
			suppressed: true,
		},
		{
			name:       "lightwell 3.0.1+rhlw.2 above the fix: NAK suppresses",
			version:    "3.0.1+rhlw.2",
			suppressed: true,
		},
		{
			// an earlier line orders below the 3.0.1 line's fix
			name:    "lightwell 2.12.1+rhlw.1 below the fix: GHSA matches",
			version: "2.12.1+rhlw.1",
		},
	}

	dbtest.DBs(t, "lightwell-pypi").Run(func(t *testing.T, db *dbtest.DB) {
		matcher := NewPythonMatcher(MatcherConfig{})

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				p := dbtest.NewPackage("PyPDF2", tt.version, syftPkg.PythonPkg).
					WithLanguage(syftPkg.Python).
					Build()

				findings := db.Match(t, matcher, p)
				if !tt.suppressed {
					findings.SelectMatch(upstreamGHSA).
						SelectDetailByType(match.ExactDirectMatch).
						AsEcosystemSearch()
					return
				}

				findings.DoesNotHaveAnyVulnerabilities(upstreamGHSA, upstreamCVE)
				ignores := findings.Ignores()
				for _, id := range []string{lightwell301, upstreamGHSA, upstreamCVE} {
					ignores.SelectIgnoreRule(unaffectedRule, id).
						ForPackage("PyPDF2", tt.version).
						IncludesAliases()
				}
			})
		}
	})
}
