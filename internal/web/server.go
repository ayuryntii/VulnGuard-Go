package web

import (
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ayuryntii/nexcore-secscan/internal/models"
	"github.com/ayuryntii/nexcore-secscan/internal/report"
	"github.com/ayuryntii/nexcore-secscan/internal/scanner"
	"github.com/ayuryntii/nexcore-secscan/internal/storage"
	"github.com/ayuryntii/nexcore-secscan/internal/webhook"
)

//go:embed static/*
var staticFS embed.FS

// Server serves the embedded Web UI and DevSecOps REST API.
type Server struct {
	store          *storage.Store
	demoRepoPath   string
	mu             sync.Mutex
	receivedEvents []receivedWebhook
}

type receivedWebhook struct {
	ReceivedAt string         `json:"received_at"`
	Event      string         `json:"event"`
	Signature  string         `json:"signature,omitempty"`
	Payload    map[string]any `json:"payload"`
}

// NewServer creates a configured HTTP handler.
func NewServer(store *storage.Store, demoRepoPath string) *Server {
	return &Server{
		store:        store,
		demoRepoPath: demoRepoPath,
	}
}

// Handler returns the root http.Handler with all routes wired.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/scans", s.handleScans)
	mux.HandleFunc("/api/scans/", s.handleScanByID)
	mux.HandleFunc("/api/demo-scan", s.handleDemoScan)
	mux.HandleFunc("/api/webhooks/deliveries", s.handleDeliveries)
	mux.HandleFunc("/api/webhooks/dispatch", s.handleDispatchWebhook)
	mux.HandleFunc("/api/webhooks/mock-receiver", s.handleMockReceiver)

	sub, err := fs.Sub(staticFS, "static")
	if err == nil {
		mux.Handle("/", http.FileServer(http.FS(sub)))
	}

	return withSecurityHeaders(mux)
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"engine":         "NexCore-SecScan",
		"version":        "1.0.0",
		"demo_available": s.demoRepoPath != "",
		"time":           time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleScans(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		reports := s.store.ListReports()
		if reports == nil {
			reports = []*models.ScanReport{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"scans": reports})

	case http.MethodPost:
		var req models.ScanRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request: " + err.Error()})
			return
		}
		rep, err := scanner.Execute(req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		s.store.SaveReport(rep)

		var delivery *models.WebhookDelivery
		if strings.TrimSpace(req.WebhookURL) != "" {
			d := webhook.Dispatch(req.WebhookURL, req.WebhookType, req.WebhookSecret, rep)
			s.store.SaveDelivery(d)
			delivery = &d
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"report":   rep,
			"delivery": delivery,
		})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleScanByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	trimmed := strings.TrimPrefix(r.URL.Path, "/api/scans/")
	parts := strings.Split(strings.Trim(trimmed, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing scan id"})
		return
	}
	scanID := parts[0]
	rep, ok := s.store.GetReport(scanID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "scan report not found"})
		return
	}

	if len(parts) == 2 && parts[1] == "export" {
		format := strings.ToLower(r.URL.Query().Get("format"))
		switch format {
		case "sarif":
			data, err := report.ToSARIF(rep)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/sarif+json")
			w.Header().Set("Content-Disposition", "attachment; filename="+scanID+".sarif.json")
			_, _ = w.Write(data)
			return
		case "md", "markdown":
			md := report.ToMarkdown(rep)
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			w.Header().Set("Content-Disposition", "attachment; filename="+scanID+".md")
			_, _ = w.Write([]byte(md))
			return
		default:
			data, err := report.ToJSON(rep)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Disposition", "attachment; filename="+scanID+".json")
			_, _ = w.Write(data)
			return
		}
	}

	writeJSON(w, http.StatusOK, rep)
}

func (s *Server) handleDemoScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	targetRepo := s.demoRepoPath
	if targetRepo == "" {
		// Create temporary sample workspace if none was passed
		tmpDir, err := os.MkdirTemp("", "nexcore-demo-*")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		defer os.RemoveAll(tmpDir)
		seedDemoWorkspace(tmpDir)
		targetRepo = tmpDir
	}

	req := models.ScanRequest{
		ProjectName: "Cirebon-CyberGov (Demo Target)",
		Mode:        "repo",
		RepoPath:    targetRepo,
	}
	rep, err := scanner.Execute(req)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	s.store.SaveReport(rep)

	// Dispatch internally to the built-in mock receiver to demonstrate Cirebon-CyberGov integration
	selfURL := "http://" + r.Host + "/api/webhooks/mock-receiver"
	d := webhook.Dispatch(selfURL, "cirebon-cybergov", "demo-hmac-secret", rep)
	s.store.SaveDelivery(d)

	writeJSON(w, http.StatusCreated, map[string]any{
		"report":   rep,
		"delivery": d,
	})
}

func (s *Server) handleDeliveries(w http.ResponseWriter, r *http.Request) {
	deliveries := s.store.ListDeliveries()
	if deliveries == nil {
		deliveries = []models.WebhookDelivery{}
	}
	s.mu.Lock()
	received := make([]receivedWebhook, len(s.receivedEvents))
	copy(received, s.receivedEvents)
	s.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"deliveries": deliveries,
		"received":   received,
	})
}

func (s *Server) handleDispatchWebhook(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var body struct {
		ScanID string `json:"scan_id"`
		URL    string `json:"url"`
		Type   string `json:"type"`
		Secret string `json:"secret"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	rep, ok := s.store.GetReport(body.ScanID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "scan_id not found"})
		return
	}
	d := webhook.Dispatch(body.URL, body.Type, body.Secret, rep)
	s.store.SaveDelivery(d)
	writeJSON(w, http.StatusOK, d)
}

func (s *Server) handleMockReceiver(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		s.mu.Lock()
		out := make([]receivedWebhook, len(s.receivedEvents))
		copy(out, s.receivedEvents)
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"events": out})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var payload map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&payload); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	evt := receivedWebhook{
		ReceivedAt: time.Now().UTC().Format(time.RFC3339),
		Event:      r.Header.Get("X-NexCore-Event"),
		Signature:  r.Header.Get("X-NexCore-Signature"),
		Payload:    payload,
	}
	s.mu.Lock()
	s.receivedEvents = append([]receivedWebhook{evt}, s.receivedEvents...)
	if len(s.receivedEvents) > 20 {
		s.receivedEvents = s.receivedEvents[:20]
	}
	s.mu.Unlock()

	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":  "ingested",
		"message": "Simulated Cirebon-CyberGov / NexCore-SOC ingestion succeeded",
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func seedDemoWorkspace(dir string) {
	_ = os.WriteFile(filepath.Join(dir, ".env"), []byte("APP_NAME=DemoAudit\nAPP_DEBUG=true\nJWT_SECRET=supersecret123\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "composer.json"), []byte(`{"require":{"laravel/framework":"11.20.0","guzzlehttp/guzzle":"7.4.0"}}`), 0644)
	_ = os.WriteFile(filepath.Join(dir, "AuthController.php"), []byte("<?php\n$rows = DB::select(\"SELECT * FROM users WHERE email = '\" . $email . \"'\");\necho md5($password);\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, "dashboard.blade.php"), []byte("<div>{!! $userBio !!}</div>\n"), 0644)
}
