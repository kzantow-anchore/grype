package java

import (
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// TestMatcherJava_Lightwell drives Red Hat Lightwell matching for Maven
// packages through a DB that mixes the upstream GHSA disclosure for
// woodstox-core with the three real Lightwell advisories remediating it, one
// per base version line (5.0.3, 6.0.3, 6.2.2). The advisories are in the
// lightwell:maven ecosystem, which a search rule (v6.KnownSearchRules) adds to
// the searches of a Lightwell build only.
//
// CVE-2022-40152 / GHSA-3f7h-mf4q-vrm4 flags woodstox-core < 5.4.0 and
// >= 6.0.0 < 6.4.0. Every Lightwell build orders below the upstream fix, so
// the GHSA flags all of them. Each line is backported separately, so only the
// advisory for the build's own line may suppress it: each advisory's range
// ends below its line's numeric release with ".1" appended (< 6.0.3.1).
func TestMatcherJava_Lightwell(t *testing.T) {
	mk := func(version string) pkg.Package {
		return dbtest.NewPackage("woodstox-core", version, syftPkg.JavaPkg).
			WithLanguage(syftPkg.Java).
			WithMetadata(pkg.JavaMetadata{
				PomArtifactID: "woodstox-core",
				PomGroupID:    "com.fasterxml.woodstox",
			}).
			Build()
	}

	const (
		upstreamGHSA   = "GHSA-3f7h-mf4q-vrm4"
		upstreamCVE    = "CVE-2022-40152"
		lightwell603   = "RHLW-2026-403d1e66c95ef9bb"
		unaffectedRule = "UnaffectedPackageEntry"
	)

	dbtest.DBs(t, "lightwell-maven").Run(func(t *testing.T, db *dbtest.DB) {
		matcher := NewJavaMatcher(MatcherConfig{})

		// suppressed asserts that the build has no upstream finding, and that
		// each of the given Lightwell advisories removed it by shared identity.
		suppressed := func(t *testing.T, ver string, advisories ...string) {
			findings := db.Match(t, matcher, mk(ver))
			findings.DoesNotHaveAnyVulnerabilities(upstreamGHSA, upstreamCVE)
			ignores := findings.Ignores()
			for _, id := range append(advisories, upstreamGHSA, upstreamCVE) {
				ignores.SelectIgnoreRule(unaffectedRule, id).
					ForPackage("woodstox-core", ver).
					IncludesAliases()
			}
		}

		// Control: the upstream base version is still vulnerable. It is not a
		// Lightwell build, so it never searches the Lightwell advisories.
		t.Run("upstream woodstox-core 6.0.3 matches upstream GHSA", func(t *testing.T) {
			db.Match(t, matcher, mk("6.0.3")).
				SelectMatch(upstreamGHSA).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})

		// Control: upstream past the GHSA range is clean.
		t.Run("upstream woodstox-core 6.4.0 is clean", func(t *testing.T) {
			db.Match(t, matcher, mk("6.4.0")).IsEmpty()
		})

		// Below every advisory's fix: nothing suppresses the GHSA.
		t.Run("lightwell 5.0.2.rhlw-00001 below every fix: GHSA matches", func(t *testing.T) {
			db.Match(t, matcher, mk("5.0.2.rhlw-00001")).
				SelectMatch(upstreamGHSA).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})

		// NAK suppression: the build sits inside the GHSA range, and its own
		// line's advisory removes the GHSA by shared identity.
		t.Run("lightwell 6.0.3.rhlw-00001 at the fix: NAK suppresses", func(t *testing.T) {
			suppressed(t, "6.0.3.rhlw-00001", lightwell603)
		})

		// A later build on the same line stays covered.
		t.Run("lightwell 6.0.3.rhlw-00002 above the fix: NAK suppresses", func(t *testing.T) {
			suppressed(t, "6.0.3.rhlw-00002", lightwell603)
		})

		// Below the fix on its own line: the 6.2.2 line's fix is rhlw-00004.
		// It orders above the 5.0.3 and 6.0.3 fixes, but neither of those
		// advisories' ranges reaches past its own line.
		t.Run("lightwell 6.2.2.rhlw-00003 below its line's fix: GHSA matches", func(t *testing.T) {
			db.Match(t, matcher, mk("6.2.2.rhlw-00003")).
				SelectMatch(upstreamGHSA).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})

		// Cross-line isolation: a line without an advisory of its own.
		t.Run("lightwell 6.1.0.rhlw-00001 on an unremediated line: GHSA matches", func(t *testing.T) {
			db.Match(t, matcher, mk("6.1.0.rhlw-00001")).
				SelectMatch(upstreamGHSA).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})

		// The line ends at 6.0.3.1: a four part upstream release (as jackson
		// publishes) is a line of its own, ordering just past the 6.0.3 line.
		t.Run("lightwell 6.0.3.1-rhlw-00001 past the 6.0.3 line: GHSA matches", func(t *testing.T) {
			db.Match(t, matcher, mk("6.0.3.1-rhlw-00001")).
				SelectMatch(upstreamGHSA).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})
	})
}
