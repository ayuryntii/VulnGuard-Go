package scanner

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ayuryntii/nexcore-secscan/internal/models"
)

// Execute runs the requested scan mode and builds a complete ScanReport.
func Execute(req models.ScanRequest) (*models.ScanReport, error) {
	started := time.Now().UTC()
	mode := models.ScanMode(strings.ToLower(strings.TrimSpace(req.Mode)))
	if mode == "" {
		switch {
		case req.RepoPath != "" && req.TargetURL != "":
			mode = models.ModeFull
		case req.TargetURL != "":
			mode = models.ModeWeb
		case req.JWTToken != "":
			mode = models.ModeJWT
		default:
			mode = models.ModeRepo
		}
	}

	projectName := strings.TrimSpace(req.ProjectName)
	if projectName == "" {
		projectName = "NexCore-Audit-Target"
	}

	var allFindings []models.Finding
	filesScanned := 0
	checksRun := 0
	targetLabel := ""

	switch mode {
	case models.ModeRepo:
		if req.RepoPath == "" {
			return nil, fmt.Errorf("repo_path is required for repo scan")
		}
		targetLabel = req.RepoPath
		sastFindings, fCount, sChecks, err := RunSAST(req.RepoPath)
		if err != nil {
			return nil, err
		}
		depFindings, dChecks, err := RunDependencyAudit(req.RepoPath, req.OnlineCVE)
		if err != nil {
			return nil, err
		}
		allFindings = append(allFindings, sastFindings...)
		allFindings = append(allFindings, depFindings...)
		filesScanned = fCount
		checksRun = sChecks + dChecks

	case models.ModeWeb:
		if req.TargetURL == "" {
			return nil, fmt.Errorf("target_url is required for web scan")
		}
		targetLabel = req.TargetURL
		dastFindings, dChecks, err := RunDAST(req.TargetURL)
		if err != nil {
			return nil, err
		}
		allFindings = append(allFindings, dastFindings...)
		checksRun = dChecks

	case models.ModeJWT:
		if req.JWTToken == "" {
			return nil, fmt.Errorf("jwt_token is required for jwt audit")
		}
		targetLabel = "JWT Security Audit"
		jwtFindings, jChecks, err := RunJWTAudit(req.JWTToken)
		if err != nil {
			return nil, err
		}
		allFindings = append(allFindings, jwtFindings...)
		checksRun = jChecks

	case models.ModeFull:
		if req.RepoPath == "" && req.TargetURL == "" {
			return nil, fmt.Errorf("at least repo_path or target_url is required for full scan")
		}
		var targets []string
		if req.RepoPath != "" {
			targets = append(targets, req.RepoPath)
			sastFindings, fCount, sChecks, err := RunSAST(req.RepoPath)
			if err != nil {
				return nil, err
			}
			depFindings, dChecks, err := RunDependencyAudit(req.RepoPath, req.OnlineCVE)
			if err != nil {
				return nil, err
			}
			allFindings = append(allFindings, sastFindings...)
			allFindings = append(allFindings, depFindings...)
			filesScanned += fCount
			checksRun += sChecks + dChecks
		}
		if req.TargetURL != "" {
			targets = append(targets, req.TargetURL)
			dastFindings, dChecks, err := RunDAST(req.TargetURL)
			if err != nil {
				return nil, err
			}
			allFindings = append(allFindings, dastFindings...)
			checksRun += dChecks
		}
		if req.JWTToken != "" {
			jwtFindings, jChecks, err := RunJWTAudit(req.JWTToken)
			if err == nil {
				allFindings = append(allFindings, jwtFindings...)
				checksRun += jChecks
			}
		}
		targetLabel = strings.Join(targets, " + ")

	default:
		return nil, fmt.Errorf("unsupported scan mode %q (valid: repo, web, jwt, full)", req.Mode)
	}

	sortFindings(allFindings)
	completed := time.Now().UTC()
	summary := buildSummary(allFindings, filesScanned, checksRun, completed.Sub(started).Milliseconds())

	return &models.ScanReport{
		ScanID:      newScanID(),
		ProjectName: projectName,
		Mode:        mode,
		Target:      targetLabel,
		Status:      "COMPLETED",
		StartedAt:   started,
		CompletedAt: completed,
		Summary:     summary,
		Findings:    allFindings,
		Metadata: map[string]string{
			"engine":  "NexCore-SecScan",
			"version": "1.0.0",
		},
	}, nil
}

func buildSummary(findings []models.Finding, filesScanned, checksRun int, durationMs int64) models.ScanSummary {
	sevCounts := map[string]int{
		"CRITICAL": 0,
		"HIGH":     0,
		"MEDIUM":   0,
		"LOW":      0,
		"INFO":     0,
	}
	modCounts := map[string]int{}
	penalty := 0

	for _, f := range findings {
		sevCounts[string(f.Severity)]++
		modCounts[f.Module]++
		switch f.Severity {
		case models.SeverityCritical:
			penalty += 25
		case models.SeverityHigh:
			penalty += 15
		case models.SeverityMedium:
			penalty += 7
		case models.SeverityLow:
			penalty += 3
		case models.SeverityInfo:
			penalty += 1
		}
	}

	if penalty > 100 {
		penalty = 100
	}
	grade := "A"
	switch {
	case penalty >= 75 || sevCounts["CRITICAL"] > 0:
		grade = "F"
		if sevCounts["CRITICAL"] == 1 && penalty < 75 {
			grade = "D"
		}
	case penalty >= 50:
		grade = "D"
	case penalty >= 25:
		grade = "C"
	case penalty >= 10:
		grade = "B"
	}

	return models.ScanSummary{
		TotalFindings: len(findings),
		BySeverity:    sevCounts,
		ByModule:      modCounts,
		RiskScore:     penalty,
		Grade:         grade,
		FilesScanned:  filesScanned,
		ChecksRun:     checksRun,
		DurationMs:    durationMs,
	}
}

func sortFindings(findings []models.Finding) {
	weight := map[models.Severity]int{
		models.SeverityCritical: 5,
		models.SeverityHigh:     4,
		models.SeverityMedium:   3,
		models.SeverityLow:      2,
		models.SeverityInfo:     1,
	}
	sort.SliceStable(findings, func(i, j int) bool {
		if weight[findings[i].Severity] != weight[findings[j].Severity] {
			return weight[findings[i].Severity] > weight[findings[j].Severity]
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}

func newScanID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "SCAN-" + strings.ToUpper(hex.EncodeToString(b[:]))
}
