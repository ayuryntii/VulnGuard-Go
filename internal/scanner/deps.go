package scanner

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ayuryntii/nexcore-secscan/internal/models"
)

type advisory struct {
	Ecosystem    string
	Package      string
	AffectedLt   string // strict upper bound (versions < AffectedLt are flagged)
	CVE          string
	Severity     models.Severity
	Title        string
	Remediation  string
}

// Curated embedded CVE advisory DB covering common Laravel/PHP, Node/NestJS, Go, and Python packages.
var curatedAdvisories = []advisory{
	{
		Ecosystem:   "Packagist",
		Package:     "laravel/framework",
		AffectedLt:  "11.36.0",
		CVE:         "CVE-2024-52301",
		Severity:    models.SeverityHigh,
		Title:       "Laravel Environment Manipulation via Query String (register_argc_argv)",
		Remediation: "Upgrade laravel/framework to >= 11.36.0 or >= 10.48.25.",
	},
	{
		Ecosystem:   "Packagist",
		Package:     "guzzlehttp/guzzle",
		AffectedLt:  "7.4.5",
		CVE:         "CVE-2022-31091",
		Severity:    models.SeverityMedium,
		Title:       "Guzzle Authorization Header Leak on Cross-Origin Redirect",
		Remediation: "Upgrade guzzlehttp/guzzle to >= 7.4.5.",
	},
	{
		Ecosystem:   "Packagist",
		Package:     "symfony/http-kernel",
		AffectedLt:  "7.0.10",
		CVE:         "CVE-2024-50342",
		Severity:    models.SeverityMedium,
		Title:       "Symfony HttpKernel Open Redirect / Host Validation Bypass",
		Remediation: "Upgrade symfony/http-kernel to >= 7.0.10 or latest patched release.",
	},
	{
		Ecosystem:   "npm",
		Package:     "axios",
		AffectedLt:  "1.7.4",
		CVE:         "CVE-2024-39338",
		Severity:    models.SeverityHigh,
		Title:       "Axios Server-Side Request Forgery (SSRF) via Unexpected Protocol-Relative URL",
		Remediation: "Upgrade axios to >= 1.7.4.",
	},
	{
		Ecosystem:   "npm",
		Package:     "jsonwebtoken",
		AffectedLt:  "9.0.0",
		CVE:         "CVE-2022-23529",
		Severity:    models.SeverityHigh,
		Title:       "jsonwebtoken Insecure Key Retrieval / Arbitrary File Read via Malicious secretOrPublicKey",
		Remediation: "Upgrade jsonwebtoken to >= 9.0.0 and restrict allowed algorithms.",
	},
	{
		Ecosystem:   "npm",
		Package:     "lodash",
		AffectedLt:  "4.17.21",
		CVE:         "CVE-2021-23337",
		Severity:    models.SeverityHigh,
		Title:       "Lodash Prototype Pollution & Command Injection in template()",
		Remediation: "Upgrade lodash to >= 4.17.21.",
	},
	{
		Ecosystem:   "npm",
		Package:     "express",
		AffectedLt:  "4.21.0",
		CVE:         "CVE-2024-43796",
		Severity:    models.SeverityMedium,
		Title:       "Express.js XSS via Untrusted Input Passed to response.redirect()",
		Remediation: "Upgrade express to >= 4.21.0.",
	},
	{
		Ecosystem:   "npm",
		Package:     "next",
		AffectedLt:  "15.2.3",
		CVE:         "CVE-2025-29927",
		Severity:    models.SeverityCritical,
		Title:       "Next.js Middleware Authorization Bypass via x-middleware-subrequest Header",
		Remediation: "Upgrade next to >= 15.2.3 (or 14.2.25+) immediately and strip x-middleware-subrequest at the edge.",
	},
	{
		Ecosystem:   "Go",
		Package:     "golang.org/x/net",
		AffectedLt:  "0.33.0",
		CVE:         "CVE-2024-45338",
		Severity:    models.SeverityHigh,
		Title:       "golang.org/x/net Non-linear Parsing / DoS in html.Parse",
		Remediation: "Run `go get golang.org/x/net@latest` (>= v0.33.0).",
	},
	{
		Ecosystem:   "PyPI",
		Package:     "urllib3",
		AffectedLt:  "2.2.2",
		CVE:         "CVE-2024-37891",
		Severity:    models.SeverityMedium,
		Title:       "urllib3 Proxy-Authorization Header Leak on Redirect",
		Remediation: "Upgrade urllib3 to >= 2.2.2.",
	},
	{
		Ecosystem:   "PyPI",
		Package:     "flask",
		AffectedLt:  "2.3.2",
		CVE:         "CVE-2023-30861",
		Severity:    models.SeverityHigh,
		Title:       "Flask Possible Disclosure of Permanent Session Cookie Due to Missing Vary: Cookie Header",
		Remediation: "Upgrade flask to >= 2.3.2.",
	},
}

type depPkg struct {
	Ecosystem string
	Name      string
	Version   string
	File      string
}

// RunDependencyAudit parses lock/manifest files and checks against curated CVEs (+ optional OSV.dev).
func RunDependencyAudit(repoPath string, onlineCVE bool) ([]models.Finding, int, error) {
	var packages []depPkg

	err := filepath.WalkDir(repoPath, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(repoPath, path)
		rel = filepath.ToSlash(rel)

		switch d.Name() {
		case "composer.json":
			packages = append(packages, parseComposerJSON(path, rel)...)
		case "composer.lock":
			packages = append(packages, parseComposerLock(path, rel)...)
		case "package.json":
			packages = append(packages, parsePackageJSON(path, rel)...)
		case "go.mod":
			packages = append(packages, parseGoMod(path, rel)...)
		case "requirements.txt":
			packages = append(packages, parseRequirementsTxt(path, rel)...)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}

	var findings []models.Finding
	now := time.Now().UTC().Format(time.RFC3339)
	seen := make(map[string]bool)

	for _, pkg := range packages {
		cleanVer := cleanSemver(pkg.Version)
		if cleanVer == "" {
			continue
		}
		for _, adv := range curatedAdvisories {
			if strings.EqualFold(pkg.Ecosystem, adv.Ecosystem) && strings.EqualFold(pkg.Name, adv.Package) {
				if compareSemver(cleanVer, adv.AffectedLt) < 0 {
					key := adv.CVE + "|" + pkg.File + "|" + pkg.Name
					if seen[key] {
						continue
					}
					seen[key] = true
					findings = append(findings, models.Finding{
						ID:          hashID(adv.CVE, pkg.File+"|"+pkg.Name, 0),
						RuleID:      "DEP-" + adv.CVE,
						Module:      "deps",
						Title:       fmt.Sprintf("Vulnerable Dependency %s@%s (%s)", pkg.Name, cleanVer, adv.CVE),
						Description: adv.Title,
						Category:    "Vulnerable & Outdated Components",
						OWASP:       "A06:2021 - Vulnerable and Outdated Components",
						CWE:         "CWE-1104",
						CVE:         adv.CVE,
						Severity:    adv.Severity,
						Confidence:  "HIGH",
						Target:      repoPath,
						File:        pkg.File,
						Evidence:    fmt.Sprintf("%s package %s version %s (< %s)", pkg.Ecosystem, pkg.Name, cleanVer, adv.AffectedLt),
						Remediation: adv.Remediation,
						References:  []string{"https://osv.dev/vulnerability/" + adv.CVE},
						DetectedAt:  now,
					})
				}
			}
		}
	}

	if onlineCVE && len(packages) > 0 {
		onlineFindings := queryOSVBatch(repoPath, packages, seen)
		findings = append(findings, onlineFindings...)
	}

	return findings, len(packages), nil
}

func parseComposerJSON(path, rel string) []depPkg {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc struct {
		Require map[string]string `json:"require"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	var out []depPkg
	for name, ver := range doc.Require {
		if name == "php" || strings.HasPrefix(name, "ext-") {
			continue
		}
		out = append(out, depPkg{Ecosystem: "Packagist", Name: name, Version: ver, File: rel})
	}
	return out
}

func parseComposerLock(path, rel string) []depPkg {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	var out []depPkg
	for _, p := range doc.Packages {
		out = append(out, depPkg{Ecosystem: "Packagist", Name: p.Name, Version: p.Version, File: rel})
	}
	return out
}

func parsePackageJSON(path, rel string) []depPkg {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	var out []depPkg
	for name, ver := range doc.Dependencies {
		out = append(out, depPkg{Ecosystem: "npm", Name: name, Version: ver, File: rel})
	}
	for name, ver := range doc.DevDependencies {
		out = append(out, depPkg{Ecosystem: "npm", Name: name, Version: ver, File: rel})
	}
	return out
}

func parseGoMod(path, rel string) []depPkg {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []depPkg
	sc := bufio.NewScanner(f)
	re := regexp.MustCompile(`^\s*([^\s]+)\s+v([0-9]+\.[0-9]+\.[0-9]+)`)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "//") || strings.HasPrefix(line, "module ") || strings.HasPrefix(line, "go ") {
			continue
		}
		if m := re.FindStringSubmatch(line); len(m) == 3 {
			out = append(out, depPkg{Ecosystem: "Go", Name: m[1], Version: m[2], File: rel})
		}
	}
	return out
}

func parseRequirementsTxt(path, rel string) []depPkg {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var out []depPkg
	sc := bufio.NewScanner(f)
	re := regexp.MustCompile(`^([A-Za-z0-9_.\-]+)\s*==\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)`)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if m := re.FindStringSubmatch(line); len(m) == 3 {
			out = append(out, depPkg{Ecosystem: "PyPI", Name: m[1], Version: m[2], File: rel})
		}
	}
	return out
}

func cleanSemver(raw string) string {
	re := regexp.MustCompile(`(\d+)\.(\d+)(?:\.(\d+))?`)
	m := re.FindStringSubmatch(raw)
	if len(m) == 0 {
		return ""
	}
	patch := "0"
	if m[3] != "" {
		patch = m[3]
	}
	return fmt.Sprintf("%s.%s.%s", m[1], m[2], patch)
}

func compareSemver(a, b string) int {
	pa := strings.Split(cleanSemver(a), ".")
	pb := strings.Split(cleanSemver(b), ".")
	if len(pa) != 3 || len(pb) != 3 {
		return 0
	}
	for i := 0; i < 3; i++ {
		na, _ := strconv.Atoi(pa[i])
		nb, _ := strconv.Atoi(pb[i])
		if na < nb {
			return -1
		}
		if na > nb {
			return 1
		}
	}
	return 0
}

func queryOSVBatch(repoPath string, pkgs []depPkg, seen map[string]bool) []models.Finding {
	type osvQuery struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Version string `json:"version"`
	}
	limit := len(pkgs)
	if limit > 30 {
		limit = 30
	}
	var queries []osvQuery
	var validPkgs []depPkg
	for i := 0; i < limit; i++ {
		ver := cleanSemver(pkgs[i].Version)
		if ver == "" {
			continue
		}
		var q osvQuery
		q.Package.Name = pkgs[i].Name
		q.Package.Ecosystem = pkgs[i].Ecosystem
		q.Version = ver
		queries = append(queries, q)
		validPkgs = append(validPkgs, pkgs[i])
	}
	if len(queries) == 0 {
		return nil
	}

	payload, _ := json.Marshal(map[string]any{"queries": queries})
	client := &http.Client{Timeout: 6 * time.Second}
	resp, err := client.Post("https://api.osv.dev/v1/querybatch", "application/json", bytes.NewReader(payload))
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}

	var result struct {
		Results []struct {
			Vulns []struct {
				ID string `json:"id"`
			} `json:"vulns"`
		} `json:"results"`
	}
	if json.NewDecoder(resp.Body).Decode(&result) != nil {
		return nil
	}

	var out []models.Finding
	now := time.Now().UTC().Format(time.RFC3339)
	for i, res := range result.Results {
		if i >= len(validPkgs) {
			break
		}
		pkg := validPkgs[i]
		for _, v := range res.Vulns {
			key := v.ID + "|" + pkg.File + "|" + pkg.Name
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, models.Finding{
				ID:          hashID(v.ID, pkg.File+"|"+pkg.Name, 0),
				RuleID:      "OSV-" + v.ID,
				Module:      "deps",
				Title:       fmt.Sprintf("OSV Advisory %s in %s@%s", v.ID, pkg.Name, cleanSemver(pkg.Version)),
				Description: fmt.Sprintf("Package %s (%s) matched live OSV.dev advisory %s.", pkg.Name, pkg.Ecosystem, v.ID),
				Category:    "Vulnerable & Outdated Components",
				OWASP:       "A06:2021 - Vulnerable and Outdated Components",
				CWE:         "CWE-1104",
				CVE:         v.ID,
				Severity:    models.SeverityHigh,
				Confidence:  "HIGH",
				Target:      repoPath,
				File:        pkg.File,
				Evidence:    fmt.Sprintf("OSV.dev match: %s@%s -> %s", pkg.Name, cleanSemver(pkg.Version), v.ID),
				Remediation: fmt.Sprintf("Inspect advisory https://osv.dev/vulnerability/%s and upgrade %s to a patched version.", v.ID, pkg.Name),
				References:  []string{"https://osv.dev/vulnerability/" + v.ID},
				DetectedAt:  now,
			})
		}
	}
	return out
}
