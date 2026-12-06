package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ayuryntii/nexcore-secscan/internal/storage"
)

func TestWebServerEndpointsAndUI(t *testing.T) {
	store := storage.NewStore("")
	srv := NewServer(store, "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Embedded Web UI root
	resp, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", resp.StatusCode)
	}

	// 2. Health endpoint
	hResp, err := http.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatalf("GET /api/health failed: %v", err)
	}
	hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/health, got %d", hResp.StatusCode)
	}

	// 3. Demo scan (runs SAST + Deps + dispatches webhook to mock-receiver)
	dResp, err := http.Post(ts.URL+"/api/demo-scan", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("POST /api/demo-scan failed: %v", err)
	}
	defer dResp.Body.Close()
	if dResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 on /api/demo-scan, got %d", dResp.StatusCode)
	}
	var body struct {
		Report struct {
			ScanID  string `json:"scan_id"`
			Summary struct {
				TotalFindings int `json:"total_findings"`
			} `json:"summary"`
		} `json:"report"`
		Delivery struct {
			Success    bool `json:"success"`
			StatusCode int  `json:"status_code"`
		} `json:"delivery"`
	}
	if err := json.NewDecoder(dResp.Body).Decode(&body); err != nil {
		t.Fatalf("decode demo-scan response: %v", err)
	}
	if body.Report.ScanID == "" || body.Report.Summary.TotalFindings == 0 {
		t.Fatalf("unexpected demo scan output: %+v", body)
	}
	if !body.Delivery.Success || body.Delivery.StatusCode != http.StatusAccepted {
		t.Fatalf("expected webhook delivery to mock-receiver to succeed with 202, got %+v", body.Delivery)
	}

	// 4. Export SARIF from API
	expResp, err := http.Get(ts.URL + "/api/scans/" + body.Report.ScanID + "/export?format=sarif")
	if err != nil {
		t.Fatalf("GET export sarif failed: %v", err)
	}
	expResp.Body.Close()
	if expResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on SARIF export, got %d", expResp.StatusCode)
	}
}
