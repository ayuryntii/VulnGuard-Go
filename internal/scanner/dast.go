package scanner

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/ayuryntii/nexcore-secscan/internal/models"
)

type headerCheck struct {
	Header      string
	RuleID      string
	Title       string
	Severity    models.Severity
	CWE         string
	Remediation string
}

var securityHeaders = []headerCheck{
	{
		Header:      "Strict-Transport-Security",
		RuleID:      "DAST-HDR-001",
		Title:       "Missing HTTP Strict-Transport-Security (HSTS) Header",
		Severity:    models.SeverityMedium,
		CWE:         "CWE-319",
		Remediation: "Add header `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` on HTTPS responses.",
	},
	{
		Header:      "Content-Security-Policy",
		RuleID:      "DAST-HDR-002",
		Title:       "Missing Content-Security-Policy (CSP) Header",
		Severity:    models.SeverityMedium,
		CWE:         "CWE-693",
		Remediation: "Define a strict Content-Security-Policy to mitigate XSS and unauthorized script execution.",
	},
	{
		Header:      "X-Frame-Options",
		RuleID:      "DAST-HDR-003",
		Title:       "Missing X-Frame-Options Header (Clickjacking Risk)",
		Severity:    models.SeverityLow,
		CWE:         "CWE-1021",
		Remediation: "Set `X-Frame-Options: DENY` or `SAMEORIGIN` (or use CSP `frame-ancestors`).",
	},
	{
		Header:      "X-Content-Type-Options",
		RuleID:      "DAST-HDR-004",
		Title:       "Missing X-Content-Type-Options Header",
		Severity:    models.SeverityLow,
		CWE:         "CWE-16",
		Remediation: "Set `X-Content-Type-Options: nosniff` to prevent MIME-type sniffing.",
	},
	{
		Header:      "Referrer-Policy",
		RuleID:      "DAST-HDR-005",
		Title:       "Missing Referrer-Policy Header",
		Severity:    models.SeverityInfo,
		CWE:         "CWE-200",
		Remediation: "Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.",
	},
}

type sensitiveProbe struct {
	Path      string
	RuleID    string
	Title     string
	Severity  models.Severity
	Signature string
	CWE       string
}

var sensitiveProbes = []sensitiveProbe{
	{Path: "/.env", RuleID: "DAST-EXP-001", Title: "Exposed .env Environment File", Severity: models.SeverityCritical, Signature: "=", CWE: "CWE-538"},
	{Path: "/.git/HEAD", RuleID: "DAST-EXP-002", Title: "Exposed Git Repository Metadata (.git/HEAD)", Severity: models.SeverityHigh, Signature: "ref:", CWE: "CWE-538"},
	{Path: "/phpinfo.php", RuleID: "DAST-EXP-003", Title: "Exposed phpinfo() Diagnostic Page", Severity: models.SeverityHigh, Signature: "PHP Version", CWE: "CWE-200"},
	{Path: "/composer.json", RuleID: "DAST-EXP-004", Title: "Exposed composer.json Dependency Manifest", Severity: models.SeverityLow, Signature: "\"require\"", CWE: "CWE-200"},
	{Path: "/package.json", RuleID: "DAST-EXP-005", Title: "Exposed package.json Dependency Manifest", Severity: models.SeverityLow, Signature: "\"dependencies\"", CWE: "CWE-200"},
	{Path: "/swagger.json", RuleID: "DAST-EXP-006", Title: "Publicly Accessible Swagger/OpenAPI Specification", Severity: models.SeverityInfo, Signature: "\"openapi\"", CWE: "CWE-200"},
}

// RunDAST performs safe, non-destructive HTTP security posture, TLS, cookie, CORS, and exposure checks.
func RunDAST(rawURL string) ([]models.Finding, int, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, 0, fmt.Errorf("invalid target URL %q (must start with http:// or https://)", rawURL)
	}

	baseURL := strings.TrimRight(parsed.String(), "/")
	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS10},
		},
	}

	var findings []models.Finding
	checksRun := 0
	now := time.Now().UTC().Format(time.RFC3339)

	// 1. Primary GET request for headers, cookies, server banners
	req, _ := http.NewRequest(http.MethodGet, baseURL, nil)
	req.Header.Set("User-Agent", "NexCore-SecScan/1.0 (Authorized DevSecOps Posture Audit)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to reach target %s: %w", baseURL, err)
	}
	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	resp.Body.Close()

	// Check missing security headers
	for _, hc := range securityHeaders {
		checksRun++
		if resp.Header.Get(hc.Header) == "" {
			if hc.Header == "Strict-Transport-Security" && parsed.Scheme != "https" {
				// Still report plaintext HTTP transport below
				continue
			}
			findings = append(findings, models.Finding{
				ID:          hashID(hc.RuleID, baseURL, 0),
				RuleID:      hc.RuleID,
				Module:      "dast",
				Title:       hc.Title,
				Description: fmt.Sprintf("Response from %s is missing the %s security header.", baseURL, hc.Header),
				Category:    "Security Misconfiguration",
				OWASP:       "A05:2021 - Security Misconfiguration",
				CWE:         hc.CWE,
				Severity:    hc.Severity,
				Confidence:  "HIGH",
				Target:      baseURL,
				Evidence:    fmt.Sprintf("HTTP %d without %s header", resp.StatusCode, hc.Header),
				Remediation: hc.Remediation,
				DetectedAt:  now,
			})
		}
	}

	// Plaintext HTTP warning
	checksRun++
	if parsed.Scheme == "http" {
		findings = append(findings, models.Finding{
			ID:          hashID("DAST-TLS-000", baseURL, 0),
			RuleID:      "DAST-TLS-000",
			Module:      "dast",
			Title:       "Unencrypted HTTP Transport Used",
			Description: "Target URL uses plaintext HTTP instead of HTTPS, exposing traffic to interception.",
			Category:    "Cryptographic Failures",
			OWASP:       "A02:2021 - Cryptographic Failures",
			CWE:         "CWE-319",
			Severity:    models.SeverityMedium,
			Confidence:  "HIGH",
			Target:      baseURL,
			Evidence:    "Scheme: http://",
			Remediation: "Enforce HTTPS with TLS 1.2/1.3 and redirect all HTTP traffic to HTTPS.",
			DetectedAt:  now,
		})
	}

	// Server version banner disclosure
	checksRun++
	if srv := resp.Header.Get("Server"); srv != "" && strings.ContainsAny(srv, "0123456789") {
		findings = append(findings, models.Finding{
			ID:          hashID("DAST-INFO-001", baseURL, 0),
			RuleID:      "DAST-INFO-001",
			Module:      "dast",
			Title:       "Server Version Banner Disclosed",
			Description: "HTTP Server header discloses software name and version, aiding attacker fingerprinting.",
			Category:    "Information Disclosure",
			OWASP:       "A05:2021 - Security Misconfiguration",
			CWE:         "CWE-200",
			Severity:    models.SeverityLow,
			Confidence:  "HIGH",
			Target:      baseURL,
			Evidence:    "Server: " + srv,
			Remediation: "Disable detailed server tokens (e.g., `server_tokens off;` in Nginx).",
			DetectedAt:  now,
		})
	}
	if xpb := resp.Header.Get("X-Powered-By"); xpb != "" {
		findings = append(findings, models.Finding{
			ID:          hashID("DAST-INFO-002", baseURL, 0),
			RuleID:      "DAST-INFO-002",
			Module:      "dast",
			Title:       "X-Powered-By Technology Fingerprinting Header Exposed",
			Description: "X-Powered-By header exposes backend framework/runtime version.",
			Category:    "Information Disclosure",
			OWASP:       "A05:2021 - Security Misconfiguration",
			CWE:         "CWE-200",
			Severity:    models.SeverityLow,
			Confidence:  "HIGH",
			Target:      baseURL,
			Evidence:    "X-Powered-By: " + xpb,
			Remediation: "Remove X-Powered-By header (e.g., `app.disable('x-powered-by')` or Helmet in Express/NestJS).",
			DetectedAt:  now,
		})
	}

	// Cookie security flags
	checksRun++
	for _, c := range resp.Cookies() {
		var issues []string
		if !c.HttpOnly {
			issues = append(issues, "missing HttpOnly")
		}
		if parsed.Scheme == "https" && !c.Secure {
			issues = append(issues, "missing Secure")
		}
		if c.SameSite == http.SameSiteDefaultMode || c.SameSite == http.SameSiteNoneMode {
			issues = append(issues, "weak/missing SameSite")
		}
		if len(issues) > 0 {
			findings = append(findings, models.Finding{
				ID:          hashID("DAST-COOKIE-001", baseURL+"|"+c.Name, 0),
				RuleID:      "DAST-COOKIE-001",
				Module:      "dast",
				Title:       fmt.Sprintf("Cookie '%s' Missing Security Attributes", c.Name),
				Description: "Session or application cookie lacks recommended hardening flags.",
				Category:    "Session Management",
				OWASP:       "A07:2021 - Identification and Authentication Failures",
				CWE:         "CWE-614",
				Severity:    models.SeverityMedium,
				Confidence:  "HIGH",
				Target:      baseURL,
				Evidence:    fmt.Sprintf("Cookie %s: %s", c.Name, strings.Join(issues, ", ")),
				Remediation: "Set HttpOnly, Secure, and SameSite=Lax or Strict on all sensitive cookies.",
				DetectedAt:  now,
			})
		}
	}

	// 2. CORS Misconfiguration probe (passive origin test)
	checksRun++
	corsReq, _ := http.NewRequest(http.MethodGet, baseURL, nil)
	corsReq.Header.Set("Origin", "https://untrusted-audit.example")
	if corsResp, cErr := client.Do(corsReq); cErr == nil {
		acao := corsResp.Header.Get("Access-Control-Allow-Origin")
		acac := corsResp.Header.Get("Access-Control-Allow-Credentials")
		corsResp.Body.Close()
		if (acao == "https://untrusted-audit.example" || acao == "*") && strings.EqualFold(acac, "true") {
			findings = append(findings, models.Finding{
				ID:          hashID("DAST-CORS-001", baseURL, 0),
				RuleID:      "DAST-CORS-001",
				Module:      "dast",
				Title:       "High-Risk CORS Origin Reflection with Credentials Enabled",
				Description: "Target reflects arbitrary Origin header while allowing credentials, enabling cross-site data theft.",
				Category:    "Broken Access Control",
				OWASP:       "A01:2021 - Broken Access Control",
				CWE:         "CWE-942",
				Severity:    models.SeverityHigh,
				Confidence:  "HIGH",
				Target:      baseURL,
				Evidence:    fmt.Sprintf("Access-Control-Allow-Origin: %s | Allow-Credentials: %s", acao, acac),
				Remediation: "Validate Origin against an explicit server-side allowlist and avoid combining wildcard/reflected origins with Allow-Credentials: true.",
				DetectedAt:  now,
			})
		}
	}

	// 3. TLS certificate inspection if HTTPS
	if parsed.Scheme == "https" {
		checksRun++
		tlsFindings := inspectTLS(parsed.Host, baseURL, now)
		findings = append(findings, tlsFindings...)
	}

	// 4. Safe sensitive path exposure probes (concurrent)
	var baselineLen = len(bodyBytes)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, probe := range sensitiveProbes {
		checksRun++
		wg.Add(1)
		go func(p sensitiveProbe) {
			defer wg.Done()
			probeURL := baseURL + p.Path
			pr, err := client.Get(probeURL)
			if err != nil {
				return
			}
			defer pr.Body.Close()
			if pr.StatusCode != http.StatusOK {
				return
			}
			ct := strings.ToLower(pr.Header.Get("Content-Type"))
			data, _ := io.ReadAll(io.LimitReader(pr.Body, 32*1024))
			body := string(data)

			// Guard against SPA catch-all / custom 200 HTML error pages
			if strings.Contains(ct, "text/html") && p.Path != "/phpinfo.php" {
				return
			}
			if len(data) == baselineLen && baselineLen > 0 && p.Path != "/phpinfo.php" {
				return
			}
			if p.Signature != "" && !strings.Contains(body, p.Signature) {
				return
			}

			mu.Lock()
			findings = append(findings, models.Finding{
				ID:          hashID(p.RuleID, probeURL, 0),
				RuleID:      p.RuleID,
				Module:      "dast",
				Title:       p.Title,
				Description: fmt.Sprintf("Sensitive resource %s returned HTTP 200 with expected content signature.", p.Path),
				Category:    "Sensitive Data Exposure",
				OWASP:       "A05:2021 - Security Misconfiguration",
				CWE:         p.CWE,
				Severity:    p.Severity,
				Confidence:  "HIGH",
				Target:      probeURL,
				Evidence:    fmt.Sprintf("GET %s -> HTTP %d (%d bytes)", p.Path, pr.StatusCode, len(data)),
				Remediation: fmt.Sprintf("Block public web server access to %s and remove sensitive artifacts from webroot.", p.Path),
				DetectedAt:  now,
			})
			mu.Unlock()
		}(probe)
	}
	wg.Wait()

	return findings, checksRun, nil
}

func inspectTLS(host, targetURL, now string) []models.Finding {
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", host, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return nil
	}
	defer conn.Close()

	state := conn.ConnectionState()
	var out []models.Finding

	if state.Version < tls.VersionTLS12 {
		out = append(out, models.Finding{
			ID:          hashID("DAST-TLS-001", targetURL, 0),
			RuleID:      "DAST-TLS-001",
			Module:      "dast",
			Title:       "Deprecated TLS Protocol Version Supported",
			Description: "Server negotiated a deprecated TLS version (< TLS 1.2).",
			Category:    "Cryptographic Failures",
			OWASP:       "A02:2021 - Cryptographic Failures",
			CWE:         "CWE-326",
			Severity:    models.SeverityHigh,
			Confidence:  "HIGH",
			Target:      targetURL,
			Evidence:    fmt.Sprintf("Negotiated TLS version: 0x%x", state.Version),
			Remediation: "Disable TLS 1.0 and TLS 1.1; enforce TLS 1.2 and TLS 1.3 only.",
			DetectedAt:  now,
		})
	}

	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		daysLeft := time.Until(cert.NotAfter).Hours() / 24
		if daysLeft < 0 {
			out = append(out, models.Finding{
				ID:          hashID("DAST-TLS-002", targetURL, 0),
				RuleID:      "DAST-TLS-002",
				Module:      "dast",
				Title:       "Expired SSL/TLS Certificate",
				Description: "The server TLS certificate has expired.",
				Category:    "Cryptographic Failures",
				OWASP:       "A02:2021 - Cryptographic Failures",
				CWE:         "CWE-298",
				Severity:    models.SeverityHigh,
				Confidence:  "HIGH",
				Target:      targetURL,
				Evidence:    fmt.Sprintf("Expired on %s", cert.NotAfter.Format(time.RFC3339)),
				Remediation: "Renew the TLS certificate immediately (e.g., via Let's Encrypt / ACME).",
				DetectedAt:  now,
			})
		} else if daysLeft < 14 {
			out = append(out, models.Finding{
				ID:          hashID("DAST-TLS-003", targetURL, 0),
				RuleID:      "DAST-TLS-003",
				Module:      "dast",
				Title:       "TLS Certificate Expiring Soon",
				Description: fmt.Sprintf("Server TLS certificate expires in %.0f days.", daysLeft),
				Category:    "Security Misconfiguration",
				OWASP:       "A02:2021 - Cryptographic Failures",
				CWE:         "CWE-298",
				Severity:    models.SeverityMedium,
				Confidence:  "HIGH",
				Target:      targetURL,
				Evidence:    fmt.Sprintf("NotAfter: %s", cert.NotAfter.Format(time.RFC3339)),
				Remediation: "Schedule automated certificate renewal before expiration.",
				DetectedAt:  now,
			})
		}
	}
	return out
}
