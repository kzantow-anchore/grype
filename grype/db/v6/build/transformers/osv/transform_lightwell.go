package osv

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/anchore/grype/grype/db/data"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal/osvmodel"
	"github.com/anchore/grype/grype/db/provider"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/grype/grype/db/v6/build/transformers/internal"
	"github.com/anchore/grype/grype/db/v6/name"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/pkg"
)

// lightwellStrategy handles RHLW-* records from Red Hat Lightwell
// (github.com/project-lightwell/lightwell-osv). Lightwell backports upstream
// security fixes into an existing library version and republishes it with a
// remediation suffix (e.g. woodstox-core 6.0.3 -> 6.0.3.rhlw-00001). Each
// record covers one remediated release, so these records are *advisories*
// (NAK semantics): they suppress the upstream GHSA/NVD disclosures that still
// flag the Lightwell build, since it orders below the upstream fix version.
//
// Lightwell-specific decisions:
//   - The fixed CVEs and GHSAs live in `upstream` (`aliases` and `related` are
//     unused today, but merged in case they appear). The union becomes the
//     vulnerability blob's Aliases and the UnaffectedPackageHandle CVEs, so the
//     language matcher's NAK identity-match removes the upstream disclosure by
//     its own GHSA ID as well as by CVE.
//   - Records go in their own ecosystem (db.LightwellMavenEcosystem,
//     db.LightwellPythonEcosystem), which only a Lightwell build searches (see
//     db.KnownSearchRules), so a record never clears an ordinary upstream build.
//     Package names are the upstream coordinates, normalized as the upstream
//     ecosystem's are.
//   - Each record covers one build line: the upstream release Lightwell
//     backported into (6.0.3 for 6.0.3.rhlw-00001). OSV states the fix open
//     ended, but each line is backported separately, so a later line orders
//     above the fix without necessarily carrying it. Each unaffected range
//     therefore ends below the line's numeric release with ".1" appended
//     (>= 6.0.3.rhlw-00001, < 6.0.3.1): Maven and PEP 440 order every build of
//     the line below that, and the next line (6.0.3.1-rhlw-*, 6.0.4.rhlw-*) at
//     or above it.
//   - The line comes from the fixed version's suffix rather than from
//     database_specific.lightwell.backport_base_version, which spells the
//     upstream release as upstream does (5.6, 32.0.0-jre) where the build's
//     version pads and respells it (5.6.0.rhlw-00001, 32.0.0.jre-rhlw-00001).
//   - ADVISORY-typed references point at the upstream CVE/GHSA pages, not at
//     the Lightwell advisory, so refID stays empty.
type lightwellStrategy struct{}

const lightwellEcosystemPrefix = "Red Hat Lightwell:"

var (
	// lightwellBuild matches a Lightwell build's version, capturing the version it was built from. All of
	// these shapes are published:
	//
	//   - Maven, dot separated:  6.0.3.rhlw-00001
	//   - Maven, dash separated: 4.1.100.Final-rhlw-00001, 2.13.4.1-rhlw-00013
	//   - PyPI local version:    3.0.1+rhlw.1
	lightwellBuild = regexp.MustCompile(`(?i)^(.+)[.+-]rhlw[.-]\d+$`)

	// lightwellRelease is the numeric release that leads a version (4.1.100 of 4.1.100.Final)
	lightwellRelease = regexp.MustCompile(`^\d+(?:\.\d+)*`)
)

func (lightwellStrategy) Matches(id string) bool {
	return strings.HasPrefix(id, "RHLW-")
}

func (lightwellStrategy) Transform(vuln unmarshal.OSVVulnerability, state provider.State) ([]data.Entry, error) {
	severities, err := getSeverities(vuln)
	if err != nil {
		return nil, fmt.Errorf("unable to obtain severities: %w", err)
	}

	aliases := append([]string{}, vuln.Aliases...)
	aliases = append(aliases, vuln.Related...)
	aliases = append(aliases, vuln.Upstream...)

	in := []any{
		db.VulnerabilityHandle{
			Name:          vuln.ID,
			ProviderID:    state.Provider,
			Provider:      provider.Model(state),
			Status:        db.VulnerabilityActive,
			ModifiedDate:  &vuln.Modified,
			PublishedDate: &vuln.Published,
			BlobValue: &db.VulnerabilityBlob{
				ID:          vuln.ID,
				Description: vuln.Details,
				References:  lightwellReferences(vuln),
				Aliases:     aliases,
				Severities:  severities,
			},
		},
	}

	for _, uph := range lightwellUnaffectedPackages(vuln, aliases) {
		in = append(in, uph)
	}
	return transformers.NewEntries(in...), nil
}

func lightwellReferences(vuln unmarshal.OSVVulnerability) []db.Reference {
	var refs []db.Reference
	for _, ref := range vuln.References {
		refs = append(refs, db.Reference{
			URL:  ref.URL,
			Tags: []string{string(ref.Type)},
		})
	}
	return refs
}

func lightwellUnaffectedPackages(vuln unmarshal.OSVVulnerability, aliases []string) []db.UnaffectedPackageHandle {
	var uphs []db.UnaffectedPackageHandle
	for _, affected := range vuln.Affected {
		ecosystem, pkgType := lightwellEcosystem(affected.Package.Ecosystem)
		if ecosystem == "" {
			log.WithFields("id", vuln.ID, "ecosystem", affected.Package.Ecosystem, "package", affected.Package.Name).
				Warn("lightwell record uses an unsupported ecosystem; skipping (add a case to lightwellEcosystem to enable)")
			continue
		}

		var ranges []db.Range
		for _, r := range affected.Ranges {
			ranges = append(ranges, lightwellUnaffectedRanges(vuln.ID, affected.Package.Name, r, lightwellRangeType(pkgType))...)
		}
		if len(ranges) == 0 {
			continue
		}

		uphs = append(uphs, db.UnaffectedPackageHandle{
			Package: &db.Package{
				Ecosystem: ecosystem,
				Name:      name.Normalize(affected.Package.Name, pkgType),
			},
			BlobValue: &db.PackageBlob{
				CVEs:   aliases,
				Ranges: ranges,
			},
		})
	}
	sort.Sort(internal.ByUnaffectedPackage(uphs))
	return uphs
}

// lightwellUnaffectedRanges returns a range per fix of r, from the fixed build to the end of its line
// (e.g. ">= 6.0.3.rhlw-00002, < 6.0.3.1"). A fix that is not a Lightwell build names no line, so it is
// skipped: open ended, it would clear the builds of every later line.
func lightwellUnaffectedRanges(id, pkgName string, r osvmodel.Range, rangeType string) []db.Range {
	fixByVersion := extractFixAvailability(r)
	var ranges []db.Range
	for _, e := range r.Events {
		if e.Fixed == "" {
			continue
		}
		end := lightwellLineEnd(e.Fixed)
		if end == "" {
			log.WithFields("id", id, "package", pkgName, "fixed", e.Fixed).
				Warn("lightwell record has a fix that is not a lightwell build; skipping")
			continue
		}
		rng := createUnaffectedRange(e.Fixed, fixByVersion, rangeType)
		rng.Version.Constraint = fmt.Sprintf(">= %s, < %s", e.Fixed, end)
		ranges = append(ranges, rng)
	}
	return ranges
}

// lightwellLineEnd returns the first version past the build line of a Lightwell build: the numeric
// release of the version it was built from, with ".1" appended (6.0.3.rhlw-00001 -> 6.0.3.1,
// 4.1.100.Final-rhlw-00001 -> 4.1.100.1, 3.0.1+rhlw.1 -> 3.0.1.1). It is "" for a version that is not a
// Lightwell build. The qualifier is left out because Maven orders 4.1.100.Final.1 below the line's builds.
func lightwellLineEnd(version string) string {
	m := lightwellBuild.FindStringSubmatch(version)
	if m == nil {
		return ""
	}
	release := lightwellRelease.FindString(m[1])
	if release == "" {
		return ""
	}
	return release + ".1"
}

// lightwellEcosystem resolves the DB ecosystem and upstream package type from
// the scoped "Red Hat Lightwell:<ecosystem>" string. Records don't
// consistently carry a PURL qualifier set we could rely on instead, and a
// non-prefixed ecosystem on an RHLW-* record is upstream drift we want
// surfaced, not coerced.
func lightwellEcosystem(ecosystem string) (string, pkg.Type) {
	rest, ok := strings.CutPrefix(ecosystem, lightwellEcosystemPrefix)
	if !ok {
		return "", ""
	}
	switch strings.ToLower(rest) {
	case packageurl.TypeMaven:
		return db.LightwellMavenEcosystem, pkg.JavaPkg
	case packageurl.TypePyPi:
		return db.LightwellPythonEcosystem, pkg.PythonPkg
	}
	return "", ""
}

// lightwellRangeType maps to the version format of the package's ecosystem.
// Lightwell only publishes ECOSYSTEM ranges, whose generic "ecosystem" format
// can't order the remediation suffixes against upstream versions.
func lightwellRangeType(pkgType pkg.Type) string {
	switch pkgType {
	case pkg.JavaPkg:
		return "maven"
	case pkg.PythonPkg:
		return "python"
	}
	return "unknown"
}
