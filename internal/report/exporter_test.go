package report

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ayuryntii/nexcore-secscan/internal/models"
)

func TestToSARIFAndMarkdown(t *testing.T) {
	rep := &models.ScanReport{
		ScanID:      "SCAN-TEST01",
		ProjectName: "Cirebon-CyberGov",
		Mode:        models.ModeRepo,
		Target:      "./demo-target",
		StartedAt:   time.Now().UTC(),
		CompletedAt: time.Now().UTC(),
		Summary: models.ScanSummary{
			TotalFindings: 1,
			BySeverity:    map[string]int{"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
			RiskScore:     25,
			Grade:         "D",
		},
		Findings: []models.Finding{
			{
				ID:          "f1",
				RuleID:      "SEC-SECRET-001",
				Module:      "sast",
				Title:       "AWS Access Key ID Exposed",
				Description: "Hardcoded AWS key",
				OWASP:       "A07:2021",
				CWE:         "CWE-798",
				Severity:    models.SeverityCritical,
				Confidence:  "HIGH",
				Target:      "./demo-target",
				File:        ".env",
				Line:        3,
				Evidence:    "AKIA******12",
				Remediation: "Revoke key",
			},
		},
	}

	sarifBytes, err := ToSARIF(rep)
	if err != nil {
		t.Fatalf("ToSARIF error: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(sarifBytes, &parsed); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if parsed["version"] != "2.1.0" {
		t.Fatalf("unexpected SARIF version: %v", parsed["version"])
	}

	md := ToMarkdown(rep)
	if !strings.Contains(md, "SEC-SECRET-001") {
		t.Fatalf("expected markdown to contain rule ID")
	}
}
