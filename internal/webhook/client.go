package webhook

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ayuryntii/nexcore-secscan/internal/models"
)

// Dispatch sends a scan report to Cirebon-CyberGov, NexCore-SOC-Intelligence, or a generic webhook endpoint.
func Dispatch(targetURL, targetType, secret string, report *models.ScanReport) models.WebhookDelivery {
	delivery := models.WebhookDelivery{
		ID:         newDeliveryID(),
		ScanID:     report.ScanID,
		TargetType: normalizeTargetType(targetType),
		URL:        strings.TrimSpace(targetURL),
		SentAt:     time.Now().UTC(),
	}

	if delivery.URL == "" {
		delivery.Error = "webhook URL is empty"
		return delivery
	}

	payloadObj := buildPayload(delivery.TargetType, report)
	body, err := json.Marshal(payloadObj)
	if err != nil {
		delivery.Error = err.Error()
		return delivery
	}

	client := &http.Client{Timeout: 8 * time.Second}
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequest(http.MethodPost, delivery.URL, bytes.NewReader(body))
		if err != nil {
			delivery.Error = err.Error()
			return delivery
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "NexCore-SecScan-Webhook/1.0")
		req.Header.Set("X-NexCore-Event", "scan.completed")
		req.Header.Set("X-NexCore-Delivery", delivery.ID)

		if secret != "" {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write(body)
			req.Header.Set("X-NexCore-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(300 * time.Millisecond)
			continue
		}
		resp.Body.Close()
		delivery.StatusCode = resp.StatusCode
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			delivery.Success = true
			delivery.Error = ""
			return delivery
		}
		lastErr = fmt.Errorf("remote endpoint returned HTTP %d", resp.StatusCode)
	}

	if lastErr != nil {
		delivery.Error = lastErr.Error()
	}
	return delivery
}

func normalizeTargetType(t string) string {
	switch strings.ToLower(strings.TrimSpace(t)) {
	case "cybergov", "cirebon-cybergov":
		return "cirebon-cybergov"
	case "nexcore-soc", "soc", "nexcore-soc-intelligence":
		return "nexcore-soc"
	default:
		return "generic"
	}
}

func buildPayload(targetType string, report *models.ScanReport) map[string]any {
	switch targetType {
	case "cirebon-cybergov":
		// Formatted for GRC / Vulnerability Management & Risk Audit ingestion (Laravel API)
		vulns := make([]map[string]any, 0, len(report.Findings))
		for _, f := range report.Findings {
			vulns = append(vulns, map[string]any{
				"external_id":   f.ID,
				"rule_code":     f.RuleID,
				"title":         f.Title,
				"category":      f.Category,
				"owasp_mapping": f.OWASP,
				"cwe_id":        f.CWE,
				"cve_id":        f.CVE,
				"severity":      strings.ToLower(string(f.Severity)),
				"asset_target":  f.Target,
				"file_path":     f.File,
				"line_number":   f.Line,
				"evidence":      f.Evidence,
				"remediation":   f.Remediation,
				"status":        "open",
			})
		}
		return map[string]any{
			"source":          "NexCore-SecScan",
			"integration":     "Cirebon-CyberGov",
			"scan_id":         report.ScanID,
			"asset_name":      report.ProjectName,
			"audit_grade":     report.Summary.Grade,
			"risk_score":      report.Summary.RiskScore,
			"severity_counts": report.Summary.BySeverity,
			"vulnerabilities": vulns,
			"scanned_at":      report.CompletedAt.Format(time.RFC3339),
		}

	case "nexcore-soc":
		// Formatted for SOC Threat Monitoring & Incident Alerts
		alerts := make([]map[string]any, 0, len(report.Findings))
		for _, f := range report.Findings {
			alerts = append(alerts, map[string]any{
				"alert_id":    f.ID,
				"signature":   f.RuleID,
				"title":       f.Title,
				"severity":    f.Severity,
				"module":      f.Module,
				"target":      f.Target,
				"indicator":   f.Evidence,
				"detected_at": f.DetectedAt,
			})
		}
		return map[string]any{
			"feed":       "NexCore-SecScan-Telemetry",
			"platform":   "NexCore-SOC-Intelligence",
			"scan_id":    report.ScanID,
			"project":    report.ProjectName,
			"risk_score": report.Summary.RiskScore,
			"alerts":     alerts,
			"timestamp":  report.CompletedAt.Format(time.RFC3339),
		}

	default:
		return map[string]any{
			"event":  "scan.completed",
			"report": report,
		}
	}
}

func newDeliveryID() string {
	var b [5]byte
	_, _ = rand.Read(b[:])
	return "WH-" + strings.ToUpper(hex.EncodeToString(b[:]))
}
