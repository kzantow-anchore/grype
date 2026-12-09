package osv

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/db/internal/provider/unmarshal"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal/osvmodel"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/syft/syft/pkg"
)

// TestLightwellTransform exercises the lightwell strategy against real
// records from github.com/project-lightwell/lightwell-osv, covering each
// remediation suffix shape and the multi-CVE release:
//
//   - woodstox-core: Maven, dot-separated suffix (6.0.3.rhlw-00001)
//   - spring-expression: Maven, one release backporting many CVEs
//   - netty-handler-proxy: Maven, dash-separated suffix (4.1.100.Final-rhlw-00001)
//   - thymeleaf: backport_base_version upstream holds the remediated version
//     itself, so the base must come from the fixed version's suffix
//   - pypdf2: PyPI local version suffix (3.0.1+rhlw.1)
//
// Each test confirms: the vulnerability carries every `upstream` ID in its
// aliases, exactly one UnaffectedPackageHandle is produced (NAK semantics)
// in the Lightwell ecosystem with the upstream package coordinates and
// version format, and the unaffected constraint runs from the remediated
// build to the end of its line.
func TestLightwellTransform(t *testing.T) {
	tests := []struct {
		name                string
		fixturePath         string
		expectedEcosystem   string
		expectedPkgName     string
		expectedUpstream    []string
		expectedFixVersion  string
		expectedLineEnd     string
		expectedVersionType string
	}{
		{
			name:                "Maven dot-separated suffix",
			fixturePath:         "testdata/RHLW-2026-403d1e66c95ef9bb.json",
			expectedEcosystem:   db.LightwellMavenEcosystem,
			expectedPkgName:     "com.fasterxml.woodstox:woodstox-core",
			expectedUpstream:    []string{"CVE-2022-40152", "GHSA-3f7h-mf4q-vrm4"},
			expectedFixVersion:  "6.0.3.rhlw-00001",
			expectedLineEnd:     "6.0.3.1",
			expectedVersionType: "maven",
		},
		{
			name:                "Maven multi-CVE release",
			fixturePath:         "testdata/RHLW-2026-25544e781d50b856.json",
			expectedEcosystem:   db.LightwellMavenEcosystem,
			expectedPkgName:     "org.springframework:spring-expression",
			expectedUpstream:    []string{"CVE-2023-20861", "CVE-2024-38808", "CVE-2025-41249", "GHSA-jmp9-x22r-554x"},
			expectedFixVersion:  "5.3.18.rhlw-00010",
			expectedLineEnd:     "5.3.18.1",
			expectedVersionType: "maven",
		},
		{
			name:                "Maven dash-separated suffix",
			fixturePath:         "testdata/RHLW-2026-05e60f2154dee59a.json",
			expectedEcosystem:   db.LightwellMavenEcosystem,
			expectedPkgName:     "io.netty:netty-handler-proxy",
			expectedFixVersion:  "4.1.100.Final-rhlw-00001",
			expectedLineEnd:     "4.1.100.1",
			expectedVersionType: "maven",
		},
		{
			name:                "line derived from fixed version, not backport_base_version",
			fixturePath:         "testdata/RHLW-2026-e0e5640c50ceea84.json",
			expectedEcosystem:   db.LightwellMavenEcosystem,
			expectedPkgName:     "org.thymeleaf:thymeleaf",
			expectedFixVersion:  "3.0.15.RELEASE-rhlw-00009",
			expectedLineEnd:     "3.0.15.1",
			expectedVersionType: "maven",
		},
		{
			name:                "PyPI local version suffix",
			fixturePath:         "testdata/RHLW-2026-821eaab8409c2a61.json",
			expectedEcosystem:   db.LightwellPythonEcosystem,
			expectedPkgName:     "pypdf2",
			expectedFixVersion:  "3.0.1+rhlw.1",
			expectedLineEnd:     "3.0.1.1",
			expectedVersionType: "python",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			vulns := loadFixture(t, test.fixturePath)
			require.Len(t, vulns, 1, "fixture should contain exactly one vulnerability")

			vuln := vulns[0]
			require.True(t, lightwellStrategy{}.Matches(vuln.ID), "ID prefix should match the lightwell strategy")

			entries, err := Transform(vuln, inputProviderState())
			require.NoError(t, err)
			require.Len(t, entries, 1, "one RelatedEntries wrapping the vuln + unaffected handle(s)")

			rel, ok := entries[0].Data.(transformers.RelatedEntries)
			require.True(t, ok, "entry data should be RelatedEntries")

			require.NotNil(t, rel.VulnerabilityHandle)
			require.NotNil(t, rel.VulnerabilityHandle.BlobValue)
			require.Equal(t, vuln.ID, rel.VulnerabilityHandle.Name)
			require.NotEmpty(t, vuln.Upstream)
			require.Subset(t, rel.VulnerabilityHandle.BlobValue.Aliases, vuln.Upstream)
			require.Subset(t, rel.VulnerabilityHandle.BlobValue.Aliases, test.expectedUpstream)
			for _, ref := range rel.VulnerabilityHandle.BlobValue.References {
				require.Empty(t, ref.ID, "lightwell ADVISORY references point at upstream pages, not at the lightwell advisory")
			}

			require.Len(t, rel.Related, 1, "lightwell NAK emits exactly one unaffected package handle per fixture")
			uph, ok := rel.Related[0].(db.UnaffectedPackageHandle)
			require.True(t, ok, "related entry must be UnaffectedPackageHandle (NAK), not AffectedPackageHandle")

			require.NotNil(t, uph.Package)
			require.Equal(t, test.expectedEcosystem, uph.Package.Ecosystem)
			require.Equal(t, test.expectedPkgName, uph.Package.Name)
			require.Nil(t, uph.OperatingSystem)

			require.NotNil(t, uph.BlobValue)
			require.Subset(t, uph.BlobValue.CVEs, vuln.Upstream,
				"NAK CVEs must include every upstream ID so the matcher's identity-match removes the upstream disclosure")

			require.Nil(t, uph.BlobValue.Qualifiers, "the ecosystem and the line-bounded range scope the record")

			require.Len(t, uph.BlobValue.Ranges, 1)
			rng := uph.BlobValue.Ranges[0]
			require.Equal(t, test.expectedVersionType, rng.Version.Type)
			require.Equal(t, ">= "+test.expectedFixVersion+", < "+test.expectedLineEnd, rng.Version.Constraint)
			require.NotNil(t, rng.Fix)
			require.Equal(t, test.expectedFixVersion, rng.Fix.Version)
		})
	}
}

func TestLightwellTransform_SkipsUnusableAffectedEntries(t *testing.T) {
	fixedRange := func(fixed string) []osvmodel.Range {
		return []osvmodel.Range{{
			Type:   osvmodel.RangeEcosystem,
			Events: []osvmodel.Event{{Introduced: "0"}, {Fixed: fixed}},
		}}
	}

	vuln := unmarshal.OSVVulnerability{}
	vuln.ID = "RHLW-2026-0000000000000000"
	vuln.Upstream = []string{"CVE-2024-0001"}
	vuln.Affected = []osvmodel.Affected{
		{
			// unsupported ecosystem
			Package: osvmodel.Package{Ecosystem: "Red Hat Lightwell:npm", Name: "left-pad"},
			Ranges:  fixedRange("1.3.0-rhlw-00001"),
		},
		{
			// not a scoped Lightwell ecosystem
			Package: osvmodel.Package{Ecosystem: "Maven", Name: "org.example:lib"},
			Ranges:  fixedRange("1.0.0.rhlw-00001"),
		},
		{
			// no suffix on the fix: no line to bound it to, even with backport_base_version
			Package: osvmodel.Package{Ecosystem: "Red Hat Lightwell:Maven", Name: "org.example:lib"},
			Ranges:  fixedRange("2.0.0.1"),
			DatabaseSpecific: map[string]any{
				"lightwell": map[string]any{"backport_base_version": "2.0.0"},
			},
		},
		{
			// kept; the name is normalized as PyPI's are (the DB compares names ignoring case)
			Package: osvmodel.Package{Ecosystem: "Red Hat Lightwell:PyPI", Name: "Other_Lib"},
			Ranges:  fixedRange("2.0.0+rhlw.3"),
		},
	}

	entries, err := Transform(vuln, inputProviderState())
	require.NoError(t, err)
	require.Len(t, entries, 1)

	rel, ok := entries[0].Data.(transformers.RelatedEntries)
	require.True(t, ok)
	require.Len(t, rel.Related, 1, "only the entry with a supported ecosystem and a Lightwell fix is kept")

	uph, ok := rel.Related[0].(db.UnaffectedPackageHandle)
	require.True(t, ok)
	require.Equal(t, db.LightwellPythonEcosystem, uph.Package.Ecosystem)
	require.Equal(t, "Other-Lib", uph.Package.Name)
	require.Len(t, uph.BlobValue.Ranges, 1)
	require.Equal(t, ">= 2.0.0+rhlw.3, < 2.0.0.1", uph.BlobValue.Ranges[0].Version.Constraint)
}

func TestLightwellEcosystem(t *testing.T) {
	tests := []struct {
		ecosystem string
		want      string
		wantType  pkg.Type
	}{
		{ecosystem: "Red Hat Lightwell:Maven", want: db.LightwellMavenEcosystem, wantType: pkg.JavaPkg},
		{ecosystem: "Red Hat Lightwell:PyPI", want: db.LightwellPythonEcosystem, wantType: pkg.PythonPkg},
		{ecosystem: "Red Hat Lightwell:npm"},
		{ecosystem: "Maven"},
		{ecosystem: "Red Hat:Maven"},
	}
	for _, tt := range tests {
		t.Run(tt.ecosystem, func(t *testing.T) {
			got, gotType := lightwellEcosystem(tt.ecosystem)
			require.Equal(t, tt.want, got)
			require.Equal(t, tt.wantType, gotType)
		})
	}
}

func TestLightwellUnaffectedRanges(t *testing.T) {
	tests := []struct {
		name   string
		events []osvmodel.Event
		want   []string
	}{
		{
			name:   "maven dot separated",
			events: []osvmodel.Event{{Introduced: "0"}, {Fixed: "6.0.3.rhlw-00001"}},
			want:   []string{">= 6.0.3.rhlw-00001, < 6.0.3.1"},
		},
		{
			name:   "maven dash separated, mixed case",
			events: []osvmodel.Event{{Introduced: "0"}, {Fixed: "4.1.100.Final-RHLW-00002"}},
			want:   []string{">= 4.1.100.Final-RHLW-00002, < 4.1.100.1"},
		},
		{
			name:   "maven flavored base",
			events: []osvmodel.Event{{Introduced: "0"}, {Fixed: "32.0.1.jre-rhlw-00001"}},
			want:   []string{">= 32.0.1.jre-rhlw-00001, < 32.0.1.1"},
		},
		{
			// 2.13.4.1 is its own upstream release, and its own line
			name:   "maven four part base",
			events: []osvmodel.Event{{Introduced: "0"}, {Fixed: "2.13.4.1-rhlw-00013"}},
			want:   []string{">= 2.13.4.1-rhlw-00013, < 2.13.4.1.1"},
		},
		{
			name:   "pypi local version",
			events: []osvmodel.Event{{Introduced: "0"}, {Fixed: "3.0.1+rhlw.1"}},
			want:   []string{">= 3.0.1+rhlw.1, < 3.0.1.1"},
		},
		{
			name:   "pypi two part base",
			events: []osvmodel.Event{{Introduced: "0"}, {Fixed: "1.0+rhlw.1"}},
			want:   []string{">= 1.0+rhlw.1, < 1.0.1"},
		},
		{
			name:   "a fix per line",
			events: []osvmodel.Event{{Introduced: "0"}, {Fixed: "5.0.3.rhlw-00002"}, {Introduced: "6.0.0"}, {Fixed: "6.0.3.rhlw-00001"}},
			want:   []string{">= 5.0.3.rhlw-00002, < 5.0.3.1", ">= 6.0.3.rhlw-00001, < 6.0.3.1"},
		},
		{
			name:   "a fix that is not a lightwell build is skipped",
			events: []osvmodel.Event{{Introduced: "0"}, {Fixed: "6.0.4"}},
		},
		{
			name:   "a bare suffix names no line",
			events: []osvmodel.Event{{Introduced: "0"}, {Fixed: "rhlw-00001"}},
		},
		{
			name:   "a base with no numeric release names no line",
			events: []osvmodel.Event{{Introduced: "0"}, {Fixed: "Final-rhlw-00001"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := osvmodel.Range{Type: osvmodel.RangeEcosystem, Events: tt.events}
			var got []string
			for _, rng := range lightwellUnaffectedRanges("RHLW-TEST", "pkg", r, "maven") {
				got = append(got, rng.Version.Constraint)
			}
			require.Equal(t, tt.want, got)
		})
	}
}
