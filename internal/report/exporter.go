package report

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/ayuryntii/nexcore-secscan/internal/models"
)

// ToJSON serializes a ScanReport as indented JSON.
func ToJSON(r *models.ScanReport) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// SARIF 2.1.0 schema structs (compatible with GitHub Code Scanning & DefectDojo)
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string              `json:"id"`
	Name             string              `json:"name"`
	ShortDescription sarifMessage        `json:"shortDescription"`
	FullDescription  sarifMessage        `json:"fullDescription"`
	Help             sarifMessage        `json:"help"`
	Properties       sarifRuleProperties `json:"properties,omitempty"`
}

type sarifRuleProperties struct {
	Tags            []string `json:"tags,omitempty"`
	SecuritySeverity string  `json:"security-severity,omitempty"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
	Properties map[string]any `json:"properties,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// ToSARIF converts a ScanReport into SARIF v2.1.0 JSON format.
func ToSARIF(r *models.ScanReport) ([]byte, error) {
	ruleSeen := make(map[string]bool)
	var rules []sarifRule
	var results []sarifResult

	for _, f := range r.Findings {
		if !ruleSeen[f.RuleID] {
			ruleSeen[f.RuleID] = true
			var tags []string
			if f.OWASP != "" {
				tags = append(tags, f.OWASP)
			}
			if f.CWE != "" {
				tags = append(tags, f.CWE)
			}
			if f.CVE != "" {
				tags = append(tags, f.CVE)
			}
			rules = append(rules, sarifRule{
				ID:               f.RuleID,
				Name:             f.Title,
				ShortDescription: sarifMessage{Text: f.Title},
				FullDescription:  sarifMessage{Text: f.Description},
				Help:             sarifMessage{Text: f.Remediation},
				Properties: sarifRuleProperties{
					Tags:             tags,
					SecuritySeverity: severityToCVSS(f.Severity),
				},
			})
		}

		uri := f.File
		if uri == "" {
			uri = f.Target
		}
		loc := sarifLocation{
			PhysicalLocation: sarifPhysicalLocation{
				ArtifactLocation: sarifArtifactLocation{URI: uri},
			},
		}
		if f.Line > 0 {
			loc.PhysicalLocation.Region = &sarifRegion{StartLine: f.Line}
		}

		results = append(results, sarifResult{
			RuleID:  f.RuleID,
			Level:   severityToSARIFLevel(f.Severity),
			Message: sarifMessage{Text: fmt.Sprintf("%s — Evidence: %s", f.Description, f.Evidence)},
			Locations: []sarifLocation{loc},
			Properties: map[string]any{
				"module":     f.Module,
				"severity":   f.Severity,
				"confidence": f.Confidence,
				"owasp":      f.OWASP,
				"cwe":        f.CWE,
			},
		})
	}

	if rules == nil {
		rules = []sarifRule{}
	}
	if results == nil {
		results = []sarifResult{}
	}

	doc := sarifLog{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "NexCore-SecScan",
						InformationURI: "https://github.com/ayuryntii/nexcore-secscan",
						Version:        "1.0.0",
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// ToMarkdown renders a concise human-readable security audit report.
func ToMarkdown(r *models.ScanReport) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# NexCore SecScan Security Report (%s)\n\n", r.ScanID))
	b.WriteString(fmt.Sprintf("- **Project:** %s\n", r.ProjectName))
	b.WriteString(fmt.Sprintf("- **Target:** `%s`\n", r.Target))
	b.WriteString(fmt.Sprintf("- **Mode:** `%s`\n", r.Mode))
	b.WriteString(fmt.Sprintf("- **Grade:** **%s** (Risk Score: %d/100)\n", r.Summary.Grade, r.Summary.RiskScore))
	b.WriteString(fmt.Sprintf("- **Total Findings:** %d (Critical: %d, High: %d, Medium: %d, Low: %d, Info: %d)\n\n",
		r.Summary.TotalFindings,
		r.Summary.BySeverity["CRITICAL"],
		r.Summary.BySeverity["HIGH"],
		r.Summary.BySeverity["MEDIUM"],
		r.Summary.BySeverity["LOW"],
		r.Summary.BySeverity["INFO"],
	))

	if len(r.Findings) == 0 {
		b.WriteString("No security issues detected.\n")
		return b.String()
	}

	b.WriteString("| Severity | Rule | Module | Location | Title |\n")
	b.WriteString("| :--- | :--- | :--- | :--- | :--- |\n")
	for _, f := range r.Findings {
		loc := f.File
		if loc == "" {
			loc = f.Target
		}
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", loc, f.Line)
		}
		b.WriteString(fmt.Sprintf("| %s | `%s` | %s | `%s` | %s |\n", f.Severity, f.RuleID, f.Module, loc, f.Title))
	}
	return b.String()
}

func severityToSARIFLevel(s models.Severity) string {
	switch s {
	case models.SeverityCritical, models.SeverityHigh:
		return "error"
	case models.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func severityToCVSS(s models.Severity) string {
	switch s {
	case models.SeverityCritical:
		return "9.5"
	case models.SeverityHigh:
		return "7.8"
	case models.SeverityMedium:
		return "5.5"
	case models.SeverityLow:
		return "3.1"
	default:
		return "1.0"
	}
}
