package scanner

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/ayuryntii/nexcore-secscan/internal/models"
)

var weakJWTSecrets = []string{
	"secret", "password", "123456", "12345678", "jwt_secret", "supersecret",
	"changeme", "admin", "nexcore", "cirebon", "laravel", "mysecret",
	"qwerty", "default", "secret123", "token_secret", "dev-secret",
}

// RunJWTAudit inspects a JWT for structural, algorithm, expiration, and weak-secret issues.
func RunJWTAudit(token string) ([]models.Finding, int, error) {
	token = strings.TrimSpace(token)
	token = strings.TrimPrefix(token, "Bearer ")
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, 0, fmt.Errorf("invalid JWT format: expected 3 dot-separated segments, got %d", len(parts))
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, 0, fmt.Errorf("invalid JWT header base64url: %w", err)
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, 0, fmt.Errorf("invalid JWT payload base64url: %w", err)
	}

	var header map[string]any
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, 0, fmt.Errorf("invalid JWT header JSON: %w", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, 0, fmt.Errorf("invalid JWT payload JSON: %w", err)
	}

	var findings []models.Finding
	now := time.Now().UTC().Format(time.RFC3339)
	checks := 4

	alg, _ := header["alg"].(string)
	if strings.EqualFold(alg, "none") || alg == "" {
		findings = append(findings, models.Finding{
			ID:          hashID("JWT-ALG-001", token[:minInt(16, len(token))], 0),
			RuleID:      "JWT-ALG-001",
			Module:      "jwt",
			Title:       "Insecure JWT Algorithm ('none' or Missing)",
			Description: "JWT header uses 'alg: none' or omits the algorithm, allowing signature bypass if accepted by backend.",
			Category:    "Broken Authentication",
			OWASP:       "A07:2021 - Identification and Authentication Failures",
			CWE:         "CWE-347",
			Severity:    models.SeverityCritical,
			Confidence:  "HIGH",
			Target:      "JWT Token Audit",
			Evidence:    fmt.Sprintf("Header alg=%q", alg),
			Remediation: "Reject 'none' tokens server-side and enforce an explicit allowlist such as HS256/RS256/EdDSA.",
			DetectedAt:  now,
		})
	}

	// Check missing or expired exp claim
	expRaw, hasExp := claims["exp"]
	if !hasExp {
		findings = append(findings, models.Finding{
			ID:          hashID("JWT-EXP-001", token[:minInt(16, len(token))], 0),
			RuleID:      "JWT-EXP-001",
			Module:      "jwt",
			Title:       "JWT Missing Expiration ('exp') Claim",
			Description: "Token does not specify an 'exp' claim, making leaked tokens valid indefinitely.",
			Category:    "Broken Authentication",
			OWASP:       "A07:2021 - Identification and Authentication Failures",
			CWE:         "CWE-613",
			Severity:    models.SeverityHigh,
			Confidence:  "HIGH",
			Target:      "JWT Token Audit",
			Evidence:    "Claim 'exp' not present in payload",
			Remediation: "Always include a short-lived 'exp' claim (e.g., 15–60 minutes) and use refresh token rotation.",
			DetectedAt:  now,
		})
	} else if expFloat, ok := expRaw.(float64); ok {
		expTime := time.Unix(int64(expFloat), 0)
		if time.Now().After(expTime) {
			findings = append(findings, models.Finding{
				ID:          hashID("JWT-EXP-002", token[:minInt(16, len(token))], 0),
				RuleID:      "JWT-EXP-002",
				Module:      "jwt",
				Title:       "JWT Token Is Expired",
				Description: "Provided JWT token expiration timestamp is in the past.",
				Category:    "Session Management",
				OWASP:       "A07:2021 - Identification and Authentication Failures",
				CWE:         "CWE-613",
				Severity:    models.SeverityInfo,
				Confidence:  "HIGH",
				Target:      "JWT Token Audit",
				Evidence:    "Expired at " + expTime.UTC().Format(time.RFC3339),
				Remediation: "Ensure backend middleware strictly enforces 'exp' verification.",
				DetectedAt:  now,
			})
		}
	}

	// Check sensitive claims in payload
	sensitiveKeys := []string{"password", "passwd", "secret", "pin", "private_key", "credit_card"}
	for k := range claims {
		kl := strings.ToLower(k)
		for _, sk := range sensitiveKeys {
			if strings.Contains(kl, sk) {
				findings = append(findings, models.Finding{
					ID:          hashID("JWT-DATA-001", k, 0),
					RuleID:      "JWT-DATA-001",
					Module:      "jwt",
					Title:       fmt.Sprintf("Sensitive Claim '%s' Stored in Unencrypted JWT Payload", k),
					Description: "JWT payloads are Base64URL-encoded (not encrypted) and readable by anyone holding the token.",
					Category:    "Sensitive Data Exposure",
					OWASP:       "A02:2021 - Cryptographic Failures",
					CWE:         "CWE-200",
					Severity:    models.SeverityHigh,
					Confidence:  "HIGH",
					Target:      "JWT Token Audit",
					Evidence:    fmt.Sprintf("Payload contains claim key: %s", k),
					Remediation: "Remove sensitive data from JWT claims or use JWE (encrypted JWT).",
					DetectedAt:  now,
				})
			}
		}
	}

	// Check HS256 weak secret against small built-in audit dictionary
	if strings.EqualFold(alg, "HS256") {
		signingInput := parts[0] + "." + parts[1]
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err == nil {
			for _, candidate := range weakJWTSecrets {
				checks++
				mac := hmac.New(sha256.New, []byte(candidate))
				mac.Write([]byte(signingInput))
				if hmac.Equal(mac.Sum(nil), sig) {
					findings = append(findings, models.Finding{
						ID:          hashID("JWT-KEY-001", candidate, 0),
						RuleID:      "JWT-KEY-001",
						Module:      "jwt",
						Title:       "Weak / Dictionary-Guessable HS256 JWT Signing Secret",
						Description: "The JWT HMAC-SHA256 signature verified against a common weak secret, allowing token forgery.",
						Category:    "Cryptographic Failures",
						OWASP:       "A02:2021 - Cryptographic Failures",
						CWE:         "CWE-798",
						Severity:    models.SeverityCritical,
						Confidence:  "HIGH",
						Target:      "JWT Token Audit",
						Evidence:    fmt.Sprintf("Verified with weak secret pattern (length %d)", len(candidate)),
						Remediation: "Rotate the signing key immediately to a CSPRNG secret >= 256 bits (32+ random bytes) or migrate to asymmetric RS256/EdDSA.",
						DetectedAt:  now,
					})
					break
				}
			}
		}
	}

	return findings, checks, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
