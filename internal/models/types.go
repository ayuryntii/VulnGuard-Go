package models

import "time"

// Severity represents finding risk severity aligned with CVSS/SARIF tiers.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityInfo     Severity = "INFO"
)

// ScanMode determines which scanner modules run.
type ScanMode string

const (
	ModeRepo ScanMode = "repo"
	ModeWeb  ScanMode = "web"
	ModeJWT  ScanMode = "jwt"
	ModeFull ScanMode = "full"
)

// Finding represents a single detected security issue or misconfiguration.
type Finding struct {
	ID          string   `json:"id"`
	RuleID      string   `json:"rule_id"`
	Module      string   `json:"module"` // sast, deps, dast, jwt
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Category    string   `json:"category"`
	OWASP       string   `json:"owasp,omitempty"`
	CWE         string   `json:"cwe,omitempty"`
	CVE         string   `json:"cve,omitempty"`
	Severity    Severity `json:"severity"`
	Confidence  string   `json:"confidence"` // HIGH, MEDIUM, LOW
	Target      string   `json:"target"`
	File        string   `json:"file,omitempty"`
	Line        int      `json:"line,omitempty"`
	Evidence    string   `json:"evidence,omitempty"`
	Remediation string   `json:"remediation"`
	References  []string `json:"references,omitempty"`
	DetectedAt  string   `json:"detected_at"`
}

// ScanSummary aggregates counts and overall risk posture.
type ScanSummary struct {
	TotalFindings int            `json:"total_findings"`
	BySeverity    map[string]int `json:"by_severity"`
	ByModule      map[string]int `json:"by_module"`
	RiskScore     int            `json:"risk_score"` // 0 - 100
	Grade         string         `json:"grade"`      // A, B, C, D, F
	FilesScanned  int            `json:"files_scanned"`
	ChecksRun     int            `json:"checks_run"`
	DurationMs    int64          `json:"duration_ms"`
}

// ScanReport is the canonical output produced by a scan execution.
type ScanReport struct {
	ScanID      string            `json:"scan_id"`
	ProjectName string            `json:"project_name"`
	Mode        ScanMode          `json:"mode"`
	Target      string            `json:"target"`
	Status      string            `json:"status"`
	StartedAt   time.Time         `json:"started_at"`
	CompletedAt time.Time         `json:"completed_at"`
	Summary     ScanSummary       `json:"summary"`
	Findings    []Finding         `json:"findings"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// ScanRequest defines parameters for triggering a scan via CLI or API.
type ScanRequest struct {
	ProjectName string `json:"project_name"`
	Mode        string `json:"mode"` // repo, web, full, jwt
	RepoPath    string `json:"repo_path,omitempty"`
	TargetURL   string `json:"target_url,omitempty"`
	JWTToken    string `json:"jwt_token,omitempty"`
	OnlineCVE   bool   `json:"online_cve,omitempty"`
	WebhookURL  string `json:"webhook_url,omitempty"`
	WebhookType string `json:"webhook_type,omitempty"` // cybergov, nexcore-soc, generic
	WebhookSecret string `json:"webhook_secret,omitempty"`
}

// WebhookDelivery records a webhook dispatch attempt.
type WebhookDelivery struct {
	ID         string    `json:"id"`
	ScanID     string    `json:"scan_id"`
	TargetType string    `json:"target_type"`
	URL        string    `json:"url"`
	StatusCode int       `json:"status_code"`
	Success    bool      `json:"success"`
	Error      string    `json:"error,omitempty"`
	SentAt     time.Time `json:"sent_at"`
}
