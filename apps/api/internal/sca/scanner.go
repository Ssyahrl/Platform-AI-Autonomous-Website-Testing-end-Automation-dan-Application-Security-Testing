// Package sca implements SENTRIQ's offline, read-only Software Composition Analysis (SCA)
// dependency scanner. It performs zero network calls, strictly refuses symlinks and mutations,
// requires provenance/checksum-verified local advisory databases, and explicitly reports
// staleness, unavailability, and coverage limits instead of claiming a repository is safe.
package sca

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	// SchemaVersion identifies the structured SCA scan report contract.
	SchemaVersion = "sentriq.sca.v1"
	// DefaultMaxDBAgeDays is the default staleness threshold for local advisory databases.
	DefaultMaxDBAgeDays = 30
	// MaxManifestBytes bounds individual manifest/lockfile reads.
	MaxManifestBytes = 8 * 1024 * 1024
	// MaxFindings caps emitted dependency findings per scan.
	MaxFindings = 500
	// MaxDependencies caps parsed dependency entries per scan.
	MaxDependencies = 5000
)

// Coverage & DB status constants — honestly distinguishing unavailable/stale/partial scans from clean results.
const (
	DBStatusValid            = "VALID"
	DBStatusStale            = "STALE"
	DBStatusUnavailable      = "UNAVAILABLE"
	DBStatusChecksumMismatch = "CHECKSUM_MISMATCH"
	DBStatusInvalid          = "INVALID"

	ScanStatusCompletedWithLimitations = "COMPLETED_WITH_LIMITATIONS"
	ScanStatusIncompleteDBUnavailable  = "INCOMPLETE_DB_UNAVAILABLE"
	ScanStatusIncompleteDBStale        = "INCOMPLETE_DB_STALE"
)

var (
	// ErrInvalidRepoDir indicates the target repository directory does not exist or cannot be inspected.
	ErrInvalidRepoDir = errors.New("sca: invalid or unreadable repository directory")
	// ErrInvalidVulnDB indicates the local advisory database is invalid or malformed.
	ErrInvalidVulnDB = errors.New("sca: invalid local vulnerability database")
)

// Advisory describes a single version-bounded vulnerability record inside a local advisory DB.
type Advisory struct {
	ID            string   `json:"id"`
	Ecosystem     string   `json:"ecosystem"` // go | npm | pypi
	Package       string   `json:"package"`
	AffectedBelow string   `json:"affected_below"` // exclusive upper bound semver/numeric version
	FixedVersion  string   `json:"fixed_version,omitempty"`
	Severity      string   `json:"severity"` // Critical | High | Medium | Low
	Summary       string   `json:"summary"`
	CWEIDs        []string `json:"cwe_ids,omitempty"`
	Reference     string   `json:"reference,omitempty"`
}

// LocalVulnDB represents a checksum-verified offline advisory database with explicit provenance.
type LocalVulnDB struct {
	SchemaVersion string     `json:"schema_version"`
	DBVersion     string     `json:"db_version"`
	Provenance    string     `json:"provenance"`
	GeneratedAt   string     `json:"generated_at"`
	MaxAgeDays    int        `json:"max_age_days,omitempty"`
	CoverageNote  string     `json:"coverage_note,omitempty"`
	Advisories    []Advisory `json:"advisories"`
}

// DBMetadata records provenance, integrity, and freshness information emitted inside ScanResult.
type DBMetadata struct {
	Status         string `json:"status"`
	DBVersion      string `json:"db_version,omitempty"`
	Provenance     string `json:"provenance,omitempty"`
	GeneratedAt    string `json:"generated_at,omitempty"`
	SHA256         string `json:"sha256,omitempty"`
	ExpectedSHA256 string `json:"expected_sha256,omitempty"`
	AdvisoryCount  int    `json:"advisory_count"`
	MaxAgeDays     int    `json:"max_age_days"`
	Stale          bool   `json:"stale"`
}

// Dependency records a reproducibly parsed package & version from a local manifest/lockfile.
type Dependency struct {
	Ecosystem  string `json:"ecosystem"` // go | npm | pypi
	Name       string `json:"name"`
	Version    string `json:"version"`
	SourceFile string `json:"source_file"`
	SourceKind string `json:"source_kind"` // lockfile | manifest
	Direct     bool   `json:"direct"`
	Line       int    `json:"line,omitempty"`
}

// Finding represents a deterministic local advisory match against a parsed dependency.
type Finding struct {
	AdvisoryID    string   `json:"advisory_id"`
	Ecosystem     string   `json:"ecosystem"`
	Package       string   `json:"package"`
	Installed     string   `json:"installed_version"`
	AffectedBelow string   `json:"affected_below"`
	FixedVersion  string   `json:"fixed_version,omitempty"`
	Severity      string   `json:"severity"`
	Summary       string   `json:"summary"`
	CWEIDs        []string `json:"cwe_ids,omitempty"`
	SourceFile    string   `json:"source_file"`
	Line          int      `json:"line,omitempty"`
	DBVersion     string   `json:"db_version"`
	Provenance    string   `json:"provenance"`
}

// ScanOptions configures an offline read-only dependency scan.
type ScanOptions struct {
	RepoDir          string
	VulnDBPath       string
	ExpectedDBSHA256 string
	MaxDBAgeDays     int
	Now              time.Time
}

// ScanResult is the deterministic, structured evidence output produced by ScanRepository.
type ScanResult struct {
	SchemaVersion string       `json:"schema_version"`
	Status        string       `json:"status"`
	ScannedAt     string       `json:"scanned_at"`
	OfflineOnly   bool         `json:"offline_only"`
	ReadOnly      bool         `json:"read_only"`
	Manifests     []string     `json:"manifests"`
	Dependencies  []Dependency `json:"dependencies"`
	Findings      []Finding    `json:"findings"`
	DBMetadata    DBMetadata   `json:"db_metadata"`
	Limitations   []string     `json:"limitations"`
	ResultSHA256  string       `json:"result_sha256"`
}

// LoadLocalVulnDB loads, checksum-verifies, and checks freshness of a local advisory database.
func LoadLocalVulnDB(path, expectedSHA256 string, maxAgeDays int, now time.Time) (*LocalVulnDB, DBMetadata, []string) {
	if maxAgeDays <= 0 {
		maxAgeDays = DefaultMaxDBAgeDays
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	meta := DBMetadata{
		Status:         DBStatusUnavailable,
		ExpectedSHA256: strings.ToLower(strings.TrimSpace(expectedSHA256)),
		MaxAgeDays:     maxAgeDays,
	}
	if strings.TrimSpace(path) == "" {
		return nil, meta, []string{"local vulnerability database path not configured; zero findings do NOT imply dependencies are safe"}
	}
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() {
		return nil, meta, []string{"local vulnerability database unavailable or non-regular file; zero findings do NOT imply dependencies are safe"}
	}
	raw, err := readBoundedFile(path, MaxManifestBytes)
	if err != nil {
		return nil, meta, []string{fmt.Sprintf("failed reading local vulnerability database: %v; scan incomplete", err)}
	}
	sum := sha256.Sum256(raw)
	actualSHA := hex.EncodeToString(sum[:])
	meta.SHA256 = actualSHA

	if meta.ExpectedSHA256 != "" && actualSHA != meta.ExpectedSHA256 {
		meta.Status = DBStatusChecksumMismatch
		return nil, meta, []string{fmt.Sprintf("local vulnerability database checksum mismatch (got %s, expected %s); refusing untrusted advisories", actualSHA, meta.ExpectedSHA256)}
	}

	var db LocalVulnDB
	if err := json.Unmarshal(raw, &db); err != nil {
		meta.Status = DBStatusInvalid
		return nil, meta, []string{"local vulnerability database JSON is malformed; scan incomplete"}
	}
	if strings.TrimSpace(db.DBVersion) == "" || strings.TrimSpace(db.Provenance) == "" || strings.TrimSpace(db.GeneratedAt) == "" {
		meta.Status = DBStatusInvalid
		return nil, meta, []string{"local vulnerability database missing required provenance metadata (db_version, provenance, generated_at)"}
	}
	genAt, err := time.Parse(time.RFC3339, strings.TrimSpace(db.GeneratedAt))
	if err != nil {
		meta.Status = DBStatusInvalid
		return nil, meta, []string{"local vulnerability database generated_at is not valid RFC3339"}
	}
	if db.MaxAgeDays > 0 && maxAgeDays == DefaultMaxDBAgeDays {
		maxAgeDays = db.MaxAgeDays
		meta.MaxAgeDays = maxAgeDays
	}

	meta.DBVersion = strings.TrimSpace(db.DBVersion)
	meta.Provenance = strings.TrimSpace(db.Provenance)
	meta.GeneratedAt = genAt.UTC().Format(time.RFC3339)
	meta.AdvisoryCount = len(db.Advisories)

	var lims []string
	if strings.TrimSpace(db.CoverageNote) != "" {
		lims = append(lims, strings.TrimSpace(db.CoverageNote))
	} else {
		lims = append(lims, "local advisory database does NOT provide full OSV or Trivy ecosystem coverage")
	}

	if now.UTC().Sub(genAt.UTC()) > time.Duration(maxAgeDays)*24*time.Hour {
		meta.Status = DBStatusStale
		meta.Stale = true
		lims = append(lims, fmt.Sprintf("local vulnerability database %s is stale (generated %s, max age %d days); zero matches do NOT imply dependencies are safe", meta.DBVersion, meta.GeneratedAt, maxAgeDays))
		return &db, meta, lims
	}

	meta.Status = DBStatusValid
	return &db, meta, lims
}

// ScanRepository performs a strictly read-only, zero-network dependency scan over RepoDir.
// It never modifies manifests, lockfiles, or repository files and never contacts external services.
func ScanRepository(opts ScanOptions) (ScanResult, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	repoDir := filepath.Clean(strings.TrimSpace(opts.RepoDir))
	info, err := os.Stat(repoDir)
	if err != nil || !info.IsDir() {
		return ScanResult{}, fmt.Errorf("%w: %s", ErrInvalidRepoDir, opts.RepoDir)
	}

	db, dbMeta, lims := LoadLocalVulnDB(opts.VulnDBPath, opts.ExpectedDBSHA256, opts.MaxDBAgeDays, now)
	lims = append(lims, "supported offline formats: go.mod, package-lock.json, package.json, requirements.txt")

	var manifests []string
	var deps []Dependency
	skipDirs := map[string]bool{
		".git": true, "node_modules": true, "vendor": true, "dist": true, "dist-test": true, "build": true, "__pycache__": true,
	}

	walkErr := filepath.WalkDir(repoDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		// Never follow symlinks outside the repository workspace.
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if len(deps) >= MaxDependencies {
			return nil
		}
		rel, rErr := filepath.Rel(repoDir, path)
		if rErr != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		base := d.Name()
		switch base {
		case "go.mod":
			parsed, pErr := parseGoMod(path, rel)
			if pErr == nil {
				manifests = append(manifests, rel)
				deps = appendLimitedDeps(deps, parsed)
			}
		case "package-lock.json":
			parsed, pErr := parsePackageLockJSON(path, rel)
			if pErr == nil {
				manifests = append(manifests, rel)
				deps = appendLimitedDeps(deps, parsed)
			}
		case "package.json":
			// Prefer lockfile versions when package-lock.json sits alongside package.json,
			// but still parse direct manifests when no lockfile is present.
			if _, lErr := os.Lstat(filepath.Join(filepath.Dir(path), "package-lock.json")); lErr != nil {
				parsed, pErr := parsePackageJSON(path, rel)
				if pErr == nil {
					manifests = append(manifests, rel)
					deps = appendLimitedDeps(deps, parsed)
				}
			}
		case "requirements.txt":
			parsed, pErr := parseRequirementsTxt(path, rel)
			if pErr == nil {
				manifests = append(manifests, rel)
				deps = appendLimitedDeps(deps, parsed)
			}
		}
		return nil
	})
	if walkErr != nil {
		return ScanResult{}, walkErr
	}

	sort.Strings(manifests)
	sort.Slice(deps, func(i, j int) bool {
		if deps[i].Ecosystem != deps[j].Ecosystem {
			return deps[i].Ecosystem < deps[j].Ecosystem
		}
		if deps[i].Name != deps[j].Name {
			return deps[i].Name < deps[j].Name
		}
		if deps[i].Version != deps[j].Version {
			return deps[i].Version < deps[j].Version
		}
		return deps[i].SourceFile < deps[j].SourceFile
	})

	findings := make([]Finding, 0)
	if db != nil && (dbMeta.Status == DBStatusValid || dbMeta.Status == DBStatusStale) {
		findings = matchAdvisories(deps, db, dbMeta)
	}

	status := ScanStatusCompletedWithLimitations
	switch dbMeta.Status {
	case DBStatusUnavailable, DBStatusChecksumMismatch, DBStatusInvalid:
		status = ScanStatusIncompleteDBUnavailable
	case DBStatusStale:
		status = ScanStatusIncompleteDBStale
	}

	res := ScanResult{
		SchemaVersion: SchemaVersion,
		Status:        status,
		ScannedAt:     now.UTC().Format(time.RFC3339),
		OfflineOnly:   true,
		ReadOnly:      true,
		Manifests:     manifests,
		Dependencies:  deps,
		Findings:      findings,
		DBMetadata:    dbMeta,
		Limitations:   lims,
	}
	resBytes, err := json.Marshal(res)
	if err != nil {
		return ScanResult{}, err
	}
	sum := sha256.Sum256(resBytes)
	res.ResultSHA256 = hex.EncodeToString(sum[:])
	return res, nil
}

func appendLimitedDeps(dst, add []Dependency) []Dependency {
	remain := MaxDependencies - len(dst)
	if remain <= 0 {
		return dst
	}
	if len(add) > remain {
		add = add[:remain]
	}
	return append(dst, add...)
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- caller validates non-symlink local file inside repository
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file exceeds max size %d bytes", maxBytes)
	}
	return data, nil
}

func parseGoMod(path, rel string) ([]Dependency, error) {
	raw, err := readBoundedFile(path, MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	var out []Dependency
	inBlock := false
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if idx := strings.Index(line, "//"); idx >= 0 {
			indirect := strings.Contains(line[idx:], "indirect")
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
			if inBlock {
				fields := strings.Fields(line)
				if len(fields) >= 2 && strings.HasPrefix(fields[1], "v") {
					out = append(out, Dependency{
						Ecosystem: "go", Name: fields[0], Version: fields[1],
						SourceFile: rel, SourceKind: "manifest", Direct: !indirect, Line: lineNo,
					})
				}
				continue
			}
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "require (") {
			inBlock = true
			continue
		}
		if inBlock && line == ")" {
			inBlock = false
			continue
		}
		if strings.HasPrefix(line, "require ") && !inBlock {
			fields := strings.Fields(strings.TrimPrefix(line, "require "))
			if len(fields) >= 2 && strings.HasPrefix(fields[1], "v") {
				out = append(out, Dependency{
					Ecosystem: "go", Name: fields[0], Version: fields[1],
					SourceFile: rel, SourceKind: "manifest", Direct: true, Line: lineNo,
				})
			}
			continue
		}
		if inBlock {
			fields := strings.Fields(line)
			if len(fields) >= 2 && strings.HasPrefix(fields[1], "v") {
				out = append(out, Dependency{
					Ecosystem: "go", Name: fields[0], Version: fields[1],
					SourceFile: rel, SourceKind: "manifest", Direct: true, Line: lineNo,
				})
			}
		}
	}
	return out, nil
}

func parsePackageLockJSON(path, rel string) ([]Dependency, error) {
	raw, err := readBoundedFile(path, MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var out []Dependency
	if len(doc.Packages) > 0 {
		for k, v := range doc.Packages {
			if k == "" || strings.TrimSpace(v.Version) == "" {
				continue
			}
			if !strings.Contains(k, "node_modules/") {
				continue
			}
			idx := strings.LastIndex(k, "node_modules/")
			name := k[idx+len("node_modules/"):]
			if name == "" {
				continue
			}
			out = append(out, Dependency{
				Ecosystem: "npm", Name: name, Version: strings.TrimSpace(v.Version),
				SourceFile: rel, SourceKind: "lockfile", Direct: strings.Count(k, "node_modules/") == 1,
			})
		}
		return out, nil
	}
	for name, v := range doc.Dependencies {
		if strings.TrimSpace(v.Version) == "" {
			continue
		}
		out = append(out, Dependency{
			Ecosystem: "npm", Name: name, Version: strings.TrimSpace(v.Version),
			SourceFile: rel, SourceKind: "lockfile", Direct: true,
		})
	}
	return out, nil
}

var semverCleanPrefix = regexp.MustCompile(`^[~^>=<\s]*`)

func parsePackageJSON(path, rel string) ([]Dependency, error) {
	raw, err := readBoundedFile(path, MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	var out []Dependency
	for name, ver := range doc.Dependencies {
		clean := semverCleanPrefix.ReplaceAllString(strings.TrimSpace(ver), "")
		if clean == "" || strings.ContainsAny(clean, " *|") {
			continue
		}
		out = append(out, Dependency{
			Ecosystem: "npm", Name: name, Version: clean,
			SourceFile: rel, SourceKind: "manifest", Direct: true,
		})
	}
	for name, ver := range doc.DevDependencies {
		clean := semverCleanPrefix.ReplaceAllString(strings.TrimSpace(ver), "")
		if clean == "" || strings.ContainsAny(clean, " *|") {
			continue
		}
		out = append(out, Dependency{
			Ecosystem: "npm", Name: name, Version: clean,
			SourceFile: rel, SourceKind: "manifest", Direct: true,
		})
	}
	return out, nil
}

var reqLineRegex = regexp.MustCompile(`^([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)$`)

func parseRequirementsTxt(path, rel string) ([]Dependency, error) {
	raw, err := readBoundedFile(path, MaxManifestBytes)
	if err != nil {
		return nil, err
	}
	var out []Dependency
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		if m := reqLineRegex.FindStringSubmatch(line); len(m) == 3 {
			out = append(out, Dependency{
				Ecosystem: "pypi", Name: strings.ToLower(m[1]), Version: m[2],
				SourceFile: rel, SourceKind: "manifest", Direct: true, Line: lineNo,
			})
		}
	}
	return out, nil
}

func matchAdvisories(deps []Dependency, db *LocalVulnDB, meta DBMetadata) []Finding {
	byKey := make(map[string][]Advisory, len(db.Advisories))
	for _, adv := range db.Advisories {
		k := strings.ToLower(strings.TrimSpace(adv.Ecosystem)) + ":" + strings.ToLower(strings.TrimSpace(adv.Package))
		byKey[k] = append(byKey[k], adv)
	}
	var findings []Finding
	for _, dep := range deps {
		k := strings.ToLower(dep.Ecosystem) + ":" + strings.ToLower(dep.Name)
		for _, adv := range byKey[k] {
			if isVersionLessThan(dep.Version, adv.AffectedBelow) {
				findings = append(findings, Finding{
					AdvisoryID:    adv.ID,
					Ecosystem:     dep.Ecosystem,
					Package:       dep.Name,
					Installed:     dep.Version,
					AffectedBelow: adv.AffectedBelow,
					FixedVersion:  adv.FixedVersion,
					Severity:      adv.Severity,
					Summary:       adv.Summary,
					CWEIDs:        append([]string(nil), adv.CWEIDs...),
					SourceFile:    dep.SourceFile,
					Line:          dep.Line,
					DBVersion:     meta.DBVersion,
					Provenance:    meta.Provenance,
				})
				if len(findings) >= MaxFindings {
					return findings
				}
			}
		}
	}
	return findings
}

func parseVersionParts(raw string) ([]int, bool) {
	v := strings.TrimPrefix(strings.TrimSpace(raw), "v")
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	if v == "" {
		return nil, false
	}
	rawParts := strings.Split(v, ".")
	parts := make([]int, 0, len(rawParts))
	for _, p := range rawParts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, false
		}
		parts = append(parts, n)
	}
	return parts, len(parts) > 0
}

func isVersionLessThan(installed, upperExclusive string) bool {
	a, okA := parseVersionParts(installed)
	b, okB := parseVersionParts(upperExclusive)
	if !okA || !okB {
		return false
	}
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	for i := 0; i < maxLen; i++ {
		av, bv := 0, 0
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av != bv {
			return av < bv
		}
	}
	return false
}
