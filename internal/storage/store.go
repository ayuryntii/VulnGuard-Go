package storage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"github.com/ayuryntii/nexcore-secscan/internal/models"
)

// Store keeps scan reports and webhook deliveries in memory with optional JSON disk persistence.
type Store struct {
	mu         sync.RWMutex
	filePath   string
	reports    []*models.ScanReport
	deliveries []models.WebhookDelivery
}

type persistedData struct {
	Reports    []*models.ScanReport     `json:"reports"`
	Deliveries []models.WebhookDelivery `json:"deliveries"`
}

// NewStore initializes a Store backed by diskPath (empty string disables disk persistence).
func NewStore(diskPath string) *Store {
	s := &Store{filePath: diskPath}
	if diskPath != "" {
		s.load()
	}
	return s
}

func (s *Store) SaveReport(r *models.ScanReport) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Prepend newest first; retain latest 50
	s.reports = append([]*models.ScanReport{r}, s.reports...)
	if len(s.reports) > 50 {
		s.reports = s.reports[:50]
	}
	s.save()
}

func (s *Store) ListReports() []*models.ScanReport {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*models.ScanReport, len(s.reports))
	copy(out, s.reports)
	return out
}

func (s *Store) GetReport(scanID string) (*models.ScanReport, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.reports {
		if r.ScanID == scanID {
			return r, true
		}
	}
	return nil, false
}

func (s *Store) SaveDelivery(d models.WebhookDelivery) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.deliveries = append([]models.WebhookDelivery{d}, s.deliveries...)
	if len(s.deliveries) > 100 {
		s.deliveries = s.deliveries[:100]
	}
	s.save()
}

func (s *Store) ListDeliveries() []models.WebhookDelivery {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]models.WebhookDelivery, len(s.deliveries))
	copy(out, s.deliveries)
	return out
}

func (s *Store) load() {
	data, err := os.ReadFile(s.filePath)
	if err != nil {
		return
	}
	var pd persistedData
	if json.Unmarshal(data, &pd) == nil {
		s.reports = pd.Reports
		s.deliveries = pd.Deliveries
	}
}

func (s *Store) save() {
	if s.filePath == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(s.filePath), 0755)
	payload, err := json.MarshalIndent(persistedData{
		Reports:    s.reports,
		Deliveries: s.deliveries,
	}, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(s.filePath, payload, 0644)
}
