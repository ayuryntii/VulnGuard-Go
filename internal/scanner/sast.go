package scanner

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/ayuryntii/nexcore-secscan/internal/models"
)

type sastRule struct {
	ID          string
	Title       string
	Description string
	Category    string
	OWASP       string
	CWE         string
	Severity    models.Severity
	Confidence  string
	Extensions  []string // empty = all supported text files
	FileNames   []string // match specific filename (e.g. .env)
	Pattern     *regexp.Regexp
	Redact      bool
	Remediation string
}

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	".next":        true,
	"storage":      false,
	"__pycache__":  true,
	".venv":        true,
}

var supportedExts = map[string]bool{
	".php": true, ".blade.php": true, ".js": true, ".ts": true,
	".jsx": true, ".tsx": true, ".py": true, ".go": true,
	".env": true, ".yml": true, ".yaml": true, ".json": true,
	".xml": true, ".conf": true, ".config": true, ".sql": true,
	".sh": true,
}

func defaultSASTRules() []sastRule {
	return []sastRule{
		{
			ID:          "SEC-SECRET-001",
			Title:       "AWS Access Key ID Exposed",
			Description: "Hardcoded AWS Access Key ID detected in source code or configuration.",
			Category:    "Secret Exposure",
			OWASP:       "A07:2021 - Identification and Authentication Failures",
			CWE:         "CWE-798",
			Severity:    models.SeverityCritical,
			Confidence:  "HIGH",
			Pattern:     regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
			Redact:      true,
			Remediation: "Revoke the AWS key immediately via IAM, move secrets to environment variables or AWS Secrets Manager, and purge from Git history.",
		},
		{
			ID:          "SEC-SECRET-002",
			Title:       "Private Key Material Committed",
			Description: "PEM private key header detected in repository file.",
			Category:    "Secret Exposure",
			OWASP:       "A02:2021 - Cryptographic Failures",
			CWE:         "CWE-321",
			Severity:    models.SeverityCritical,
			Confidence:  "HIGH",
			Pattern:     regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`),
			Redact:      true,
			Remediation: "Remove private keys from source control immediately, rotate affected certificates/keys, and store keys in a vault.",
		},
		{
			ID:          "SEC-SECRET-003",
			Title:       "GitHub / Bearer Token Exposure",
			Description: "Potential GitHub personal access token or OAuth token detected.",
			Category:    "Secret Exposure",
			OWASP:       "A07:2021 - Identification and Authentication Failures",
			CWE:         "CWE-798",
			Severity:    models.SeverityCritical,
			Confidence:  "HIGH",
			Pattern:     regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{20,}`),
			Redact:      true,
			Remediation: "Revoke the exposed token in GitHub Settings and inject credentials via CI/CD encrypted secrets.",
		},
		{
			ID:          "SEC-SECRET-004",
			Title:       "Hardcoded JWT Secret / App Key",
			Description: "Hardcoded JWT secret, API secret, or Laravel APP_KEY found in code or tracked config.",
			Category:    "Secret Exposure",
			OWASP:       "A02:2021 - Cryptographic Failures",
			CWE:         "CWE-798",
			Severity:    models.SeverityHigh,
			Confidence:  "MEDIUM",
			Pattern:     regexp.MustCompile(`(?i)(jwt_secret|secret_key|api_secret|db_password|app_key)\s*[:=]\s*['"]?[A-Za-z0-9+/=_\-!@#$%^&*]{8,}['"]?`),
			Redact:      true,
			Remediation: "Load secrets exclusively from runtime environment variables (.env excluded via .gitignore) or a KMS/Vault.",
		},
		{
			ID:          "SEC-ENV-001",
			Title:       "Laravel / Node Debug Mode Enabled in Config",
			Description: "APP_DEBUG=true detected in configuration file, which can expose stack traces and environment variables.",
			Category:    "Security Misconfiguration",
			OWASP:       "A05:2021 - Security Misconfiguration",
			CWE:         "CWE-489",
			Severity:    models.SeverityHigh,
			Confidence:  "HIGH",
			Pattern:     regexp.MustCompile(`(?i)APP_DEBUG\s*=\s*true`),
			Remediation: "Set APP_DEBUG=false in production environments and ensure detailed error pages are disabled.",
		},
		{
			ID:          "SEC-SQLI-001",
			Title:       "Potential SQL Injection Sink (Raw Query Concatenation)",
			Description: "Unsanitized variable interpolation or concatenation inside raw SQL execution (Laravel DB::raw/select, PHP, JS, Python, Go).",
			Category:    "Injection (SQLi)",
			OWASP:       "A03:2021 - Injection",
			CWE:         "CWE-89",
			Severity:    models.SeverityHigh,
			Confidence:  "MEDIUM",
			Extensions:  []string{".php", ".js", ".ts", ".py", ".go"},
			Pattern:     regexp.MustCompile(`(?i)(DB::raw|DB::select|DB::statement|mysqli_query|\.query|cursor\.execute)\s*\([^)]*(\$[a-zA-Z_]|` + "`" + `[^` + "`" + `]*\$\{|\+\s*[a-zA-Z_]|%\s*\(|f["']SELECT)`),
			Remediation: "Use parameterized queries / prepared statements (e.g., Laravel Eloquent bindings DB::select('... WHERE id = ?', [$id]) or Go sql.DB placeholders).",
		},
		{
			ID:          "SEC-XSS-001",
			Title:       "Unescaped Output / Potential Cross-Site Scripting (XSS) Sink",
			Description: "Direct rendering of unescaped HTML via Blade {!! !!}, React dangerouslySetInnerHTML, or DOM innerHTML.",
			Category:    "Cross-Site Scripting (XSS)",
			OWASP:       "A03:2021 - Injection",
			CWE:         "CWE-79",
			Severity:    models.SeverityHigh,
			Confidence:  "MEDIUM",
			Extensions:  []string{".php", ".js", ".ts", ".jsx", ".tsx"},
			Pattern:     regexp.MustCompile(`(\{!!\s*\$|dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\()`),
			Remediation: "Use auto-escaping syntax ({{ $var }} in Blade, JSX text binding in React) or sanitize HTML strictly with DOMPurify/HTMLPurifier.",
		},
		{
			ID:          "SEC-CMDI-001",
			Title:       "Dangerous OS Command or Dynamic Code Execution",
			Description: "Use of shell/code execution functions (eval, exec, shell_exec, child_process.exec, os.system) that can lead to RCE if input is untrusted.",
			Category:    "Code / Command Injection",
			OWASP:       "A03:2021 - Injection",
			CWE:         "CWE-78",
			Severity:    models.SeverityHigh,
			Confidence:  "MEDIUM",
			Extensions:  []string{".php", ".js", ".ts", ".py", ".go"},
			Pattern:     regexp.MustCompile(`(?i)\b(shell_exec|passthru|system|proc_open|eval|os\.system|subprocess\.Popen|child_process\.exec)\s*\(`),
			Remediation: "Avoid eval() and shell wrappers. Use safe native APIs or pass explicit argument arrays without shell=true.",
		},
		{
			ID:          "SEC-CRYPTO-001",
			Title:       "Weak Cryptographic Hash Algorithm (MD5/SHA1)",
			Description: "Usage of MD5 or SHA1 detected; these algorithms are cryptographically broken for passwords or integrity.",
			Category:    "Cryptographic Weakness",
			OWASP:       "A02:2021 - Cryptographic Failures",
			CWE:         "CWE-328",
			Severity:    models.SeverityMedium,
			Confidence:  "MEDIUM",
			Extensions:  []string{".php", ".js", ".ts", ".py", ".go"},
			Pattern:     regexp.MustCompile(`(?i)\b(md5|sha1)\s*\(|crypto\.createHash\(['"](md5|sha1)['"]\)|hashlib\.(md5|sha1)`),
			Remediation: "Use Argon2id or bcrypt for passwords, and SHA-256/SHA-3 with HMAC for integrity verification.",
		},
		{
			ID:          "SEC-JWT-001",
			Title:       "Insecure JWT Verification / Weak Algorithm Configuration",
			Description: "Potential insecure JWT verification (alg: none, verify=False, or ignoreExpiration: true).",
			Category:    "Broken Authentication",
			OWASP:       "A07:2021 - Identification and Authentication Failures",
			CWE:         "CWE-347",
			Severity:    models.SeverityHigh,
			Confidence:  "HIGH",
			Extensions:  []string{".php", ".js", ".ts", ".py", ".go"},
			Pattern:     regexp.MustCompile(`(?i)(ignoreExpiration\s*:\s*true|verify_signature['"]?\s*:\s*False|alg['"]?\s*[:=]\s*['"]none['"]|algorithms\s*[:=]\s*\[['"]none['"])`),
			Remediation: "Enforce explicit strong algorithms (HS256/RS256/EdDSA), never allow 'none', and always validate token expiration (exp).",
		},
		{
			ID:          "SEC-CORS-001",
			Title:       "Permissive Wildcard CORS Policy",
			Description: "Wildcard CORS origin (*) configured in application code, potentially allowing unauthorized cross-origin access.",
			Category:    "Security Misconfiguration",
			OWASP:       "A05:2021 - Security Misconfiguration",
			CWE:         "CWE-942",
			Severity:    models.SeverityMedium,
			Confidence:  "MEDIUM",
			Extensions:  []string{".php", ".js", ".ts", ".py", ".go"},
			Pattern:     regexp.MustCompile(`(?i)(Access-Control-Allow-Origin['":\s]+\*|allowed_origins.*\*|enableCors\(\s*\{?\s*origin\s*:\s*true)`),
			Remediation: "Restrict CORS allowed origins to explicit, trusted domain allowlists rather than wildcard (*).",
		},
	}
}

// RunSAST scans a source repository concurrently using Go worker pools.
func RunSAST(repoPath string) ([]models.Finding, int, int, error) {
	info, err := os.Stat(repoPath)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("cannot access repo path %s: %w", repoPath, err)
	}
	if !info.IsDir() {
		return nil, 0, 0, fmt.Errorf("repo path %s is not a directory", repoPath)
	}

	var files []string
	var findings []models.Finding
	var mu sync.Mutex

	err = filepath.WalkDir(repoPath, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if skipDirs[name] {
				return filepath.SkipDir
			}
			return nil
		}

		// Flag sensitive tracked files directly
		rel, _ := filepath.Rel(repoPath, path)
		rel = filepath.ToSlash(rel)
		if name == ".env" || name == ".env.production" || strings.HasSuffix(name, ".pem") || strings.HasSuffix(name, ".key") {
			mu.Lock()
			findings = append(findings, models.Finding{
				ID:          hashID("SAST-FILE", rel, 0),
				RuleID:      "SEC-FILE-001",
				Module:      "sast",
				Title:       "Sensitive Environment or Key File Present in Repository",
				Description: fmt.Sprintf("Sensitive file '%s' found inside workspace. If committed to Git, secrets inside may be exposed.", rel),
				Category:    "Secret Exposure",
				OWASP:       "A05:2021 - Security Misconfiguration",
				CWE:         "CWE-538",
				Severity:    models.SeverityHigh,
				Confidence:  "HIGH",
				Target:      repoPath,
				File:        rel,
				Line:        1,
				Evidence:    "File detected: " + rel,
				Remediation: "Add .env, *.pem, and *.key to .gitignore and use .env.example with placeholder values only.",
				DetectedAt:  time.Now().UTC().Format(time.RFC3339),
			})
			mu.Unlock()
		}

		ext := strings.ToLower(filepath.Ext(name))
		if supportedExts[ext] || name == ".env" || strings.HasPrefix(name, ".env.") || name == "Dockerfile" {
			fInfo, statErr := d.Info()
			if statErr == nil && fInfo.Size() <= 2*1024*1024 { // skip > 2MB
				files = append(files, path)
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, 0, err
	}

	rules := defaultSASTRules()
	jobs := make(chan string, len(files))
	for _, f := range files {
		jobs <- f
	}
	close(jobs)

	workers := runtime.NumCPU()
	if workers < 2 {
		workers = 2
	}
	if workers > 8 {
		workers = 8
	}

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for path := range jobs {
				fileFindings := scanFileSAST(repoPath, path, rules)
				if len(fileFindings) > 0 {
					mu.Lock()
					findings = append(findings, fileFindings...)
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()

	checksRun := len(files) * len(rules)
	return findings, len(files), checksRun, nil
}

func scanFileSAST(repoRoot, fullPath string, rules []sastRule) []models.Finding {
	f, err := os.Open(fullPath)
	if err != nil {
		return nil
	}
	defer f.Close()

	rel, _ := filepath.Rel(repoRoot, fullPath)
	rel = filepath.ToSlash(rel)
	ext := strings.ToLower(filepath.Ext(fullPath))
	now := time.Now().UTC().Format(time.RFC3339)

	var out []models.Finding
	sc := bufio.NewScanner(f)
	// Support longer minified/config lines up to 256KB
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024)

	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") && !strings.Contains(trimmed, "APP_DEBUG") {
			// Skip ordinary comments except env-like assignments
			if !strings.Contains(trimmed, "BEGIN ") {
				continue
			}
		}

		for _, rule := range rules {
			if !ruleAppliesToExt(rule, ext, filepath.Base(fullPath)) {
				continue
			}
			if loc := rule.Pattern.FindString(line); loc != "" {
				ev := trimmed
				if rule.Redact {
					ev = redactSnippet(trimmed, loc)
				}
				if len(ev) > 180 {
					ev = ev[:180] + "..."
				}
				out = append(out, models.Finding{
					ID:          hashID(rule.ID, rel, lineNo),
					RuleID:      rule.ID,
					Module:      "sast",
					Title:       rule.Title,
					Description: rule.Description,
					Category:    rule.Category,
					OWASP:       rule.OWASP,
					CWE:         rule.CWE,
					Severity:    rule.Severity,
					Confidence:  rule.Confidence,
					Target:      repoRoot,
					File:        rel,
					Line:        lineNo,
					Evidence:    ev,
					Remediation: rule.Remediation,
					DetectedAt:  now,
				})
			}
		}
	}
	return out
}

func ruleAppliesToExt(rule sastRule, ext, base string) bool {
	if len(rule.Extensions) == 0 {
		return true
	}
	for _, allowed := range rule.Extensions {
		if ext == allowed || strings.HasSuffix(strings.ToLower(base), allowed) {
			return true
		}
	}
	return false
}

func redactSnippet(line, matched string) string {
	if len(matched) <= 8 {
		return strings.ReplaceAll(line, matched, "***REDACTED***")
	}
	masked := matched[:4] + strings.Repeat("*", 6) + matched[len(matched)-2:]
	return strings.ReplaceAll(line, matched, masked)
}

func hashID(ruleID, target string, line int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d", ruleID, target, line)))
	return hex.EncodeToString(sum[:8])
}
