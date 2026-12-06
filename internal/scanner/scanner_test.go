package scanner

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/ayuryntii/nexcore-secscan/internal/models"
)

func TestRunSASTAndDependencyAudit(t *testing.T) {
	tmp := t.TempDir()
	_ = os.WriteFile(filepath.Join(tmp, ".env"), []byte("APP_DEBUG=true\nJWT_SECRET=weaksecret1234\n"), 0644)
	_ = os.WriteFile(filepath.Join(tmp, "composer.json"), []byte(`{"require":{"laravel/framework":"11.20.0"}}`), 0644)
	_ = os.WriteFile(filepath.Join(tmp, "Vuln.php"), []byte("<?php\n$q = DB::select(\"SELECT * FROM users WHERE id = \" . $id);\n"), 0644)
	_ = os.WriteFile(filepath.Join(tmp, "view.blade.php"), []byte("<div>{!! $html !!}</div>"), 0644)

	rep, err := Execute(models.ScanRequest{
		ProjectName: "Unit-Test-Repo",
		Mode:        "repo",
		RepoPath:    tmp,
	})
	if err != nil {
		t.Fatalf("Execute repo failed: %v", err)
	}
	if rep.Summary.TotalFindings < 5 {
		t.Fatalf("expected >= 5 findings, got %d", rep.Summary.TotalFindings)
	}
	if rep.Summary.ByModule["sast"] == 0 || rep.Summary.ByModule["deps"] == 0 {
		t.Fatalf("expected both sast and deps findings, got %+v", rep.Summary.ByModule)
	}
}

func TestRunDAST(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.env" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("APP_KEY=test\nDB_PASS=123\n"))
			return
		}
		if r.Header.Get("Origin") != "" {
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		w.Header().Set("Server", "Apache/2.4.51")
		http.SetCookie(w, &http.Cookie{Name: "SESSIONID", Value: "abc"})
		_, _ = w.Write([]byte("<html><body>OK</body></html>"))
	}))
	defer ts.Close()

	findings, checks, err := RunDAST(ts.URL)
	if err != nil {
		t.Fatalf("RunDAST failed: %v", err)
	}
	if checks == 0 {
		t.Fatal("expected checks > 0")
	}

	rules := map[string]bool{}
	for _, f := range findings {
		rules[f.RuleID] = true
	}
	for _, expected := range []string{"DAST-HDR-002", "DAST-CORS-001", "DAST-COOKIE-001", "DAST-EXP-001", "DAST-INFO-001"} {
		if !rules[expected] {
			t.Errorf("expected rule %s to be detected, got rules: %+v", expected, rules)
		}
	}
}

func TestRunJWTAudit(t *testing.T) {
	// Construct an HS256 JWT signed with "secret" and missing exp
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","password":"123"}`))
	mac := hmac.New(sha256.New, []byte("secret"))
	mac.Write([]byte(hdr + "." + pay))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	token := hdr + "." + pay + "." + sig

	findings, _, err := RunJWTAudit(token)
	if err != nil {
		t.Fatalf("RunJWTAudit failed: %v", err)
	}
	rules := map[string]bool{}
	for _, f := range findings {
		rules[f.RuleID] = true
	}
	for _, expected := range []string{"JWT-EXP-001", "JWT-DATA-001", "JWT-KEY-001"} {
		if !rules[expected] {
			t.Errorf("expected rule %s, got %+v", expected, rules)
		}
	}
}
