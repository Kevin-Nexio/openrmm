package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/config"
	"github.com/p1ngu/rmm/internal/hub"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/patches"
	"github.com/p1ngu/rmm/internal/protocol"
	"github.com/p1ngu/rmm/internal/remote"
	"github.com/p1ngu/rmm/internal/store"
)

func TestRebootHeartbeatToScopedAPI(t *testing.T) {
	f := newBulkFixture(t)
	s := &Server{store: f.st, hub: hub.New()}
	lease := s.hub.Add(f.a1, nil)
	heartbeat := func(data string) {
		t.Helper()
		raw, _ := json.Marshal(protocol.Envelope{Type: protocol.MsgHeartbeat, Data: json.RawMessage(data)})
		s.handleAgentFrame(f.ctx, f.a1, lease, raw)
	}
	get := func() models.Agent {
		t.Helper()
		rr := f.do(f.scoped, http.MethodGet, "/api/devices/"+f.a1, nil)
		if rr.Code != 200 {
			t.Fatalf("device: %d %s", rr.Code, rr.Body.String())
		}
		var a models.Agent
		if err := json.Unmarshal(rr.Body.Bytes(), &a); err != nil {
			t.Fatal(err)
		}
		return a
	}
	heartbeat(`{"reboot":{"status":"required","reason":"kernel update","boot_id":"boot-one"}}`)
	a := get()
	if !a.RebootPending || a.RebootCheckedAt == nil || a.RebootPendingSince == nil || a.RebootReason != "kernel update" {
		t.Fatalf("observation absent: %+v", a)
	}
	since := *a.RebootPendingSince
	for _, data := range []string{`{}`, `{"reboot":null}`, `{"reboot":{"status":"unknown","reason":"access denied"}}`, `{"reboot":false}`} {
		heartbeat(data)
		a = get()
		if !a.RebootPending || !a.RebootPendingSince.Equal(since) {
			t.Fatalf("legacy/unknown cleared observation: %s", data)
		}
	}
	rr := f.do(f.scoped, http.MethodGet, "/api/devices", nil)
	var list struct {
		Devices []models.Agent `json:"devices"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, d := range list.Devices {
		if d.ID == f.b1 {
			t.Fatal("cross-client device leaked")
		}
		if d.ID == f.a1 {
			found = d.RebootPending && d.RebootStatus == "unknown"
		}
	}
	if !found {
		t.Fatal("list lost reboot observation")
	}
	if rr = f.do(f.scoped, http.MethodGet, "/api/devices/"+f.b1, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("scope: %d", rr.Code)
	}
	heartbeat(`{"reboot":{"status":"not_required","reason":"no marker","boot_id":"boot-one"}}`)
	a = get()
	if a.RebootPending || a.RebootPendingSince != nil || a.RebootStatus != "not_required" || a.RebootObservedAt != nil {
		t.Fatalf("negative observation: %+v", a)
	}
	rr = f.do(f.scoped, http.MethodGet, "/api/reports/compliance", nil)
	if rr.Code != 200 {
		t.Fatalf("compliance: %d %s", rr.Code, rr.Body.String())
	}
	var report struct {
		Rows []models.ComplianceRow `json:"rows"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	found = false
	for _, r := range report.Rows {
		if r.AgentID == f.b1 {
			t.Fatal("compliance scope leaked")
		}
		if r.AgentID == f.a1 {
			found = r.RebootStatus == "not_required" && r.RebootCheckedAt != nil
		}
	}
	if !found {
		t.Fatalf("compliance omitted observation: %s", rr.Body.String())
	}
	// An offline endpoint with zero missing patches and no confirmed pending
	// reboot remains compliant, while its reboot observation freshness reports false.
	if err := f.st.UpsertPatchReport(f.ctx, f.a1, &protocol.PatchReportMsg{OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"online", "offline"} {
		if err := f.st.SetAgentStatus(f.ctx, f.a1, state); err != nil {
			t.Fatal(err)
		}
		rr = f.do(f.scoped, http.MethodGet, "/api/reports/compliance", nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("compliance status %d", rr.Code)
		}
		if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		for _, row := range report.Rows {
			if row.AgentID == f.a1 {
				wantFresh := state == "online"
				if row.AgentStatus != state || row.Status != "compliant" || row.RebootObservationFresh == nil || *row.RebootObservationFresh != wantFresh {
					t.Fatalf("fresh %s compliance: %+v", state, row)
				}
			}
		}
	}
}

func TestRebootEndpointGuardsAndAudit(t *testing.T) {
	f := newBulkFixture(t)
	h := hub.New()
	srv := New(&config.Config{APIRateLimit: 10000}, f.st, h, nil, nil, remote.NewRelay(), nil, nil, patches.New(f.st, h))
	router := srv.Router()
	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/devices/"+f.a1+"/reboot", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+f.admin)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// Malformed JSON body must fail closed with 400 rather than defaulting force=false.
	if rr := post(`{"force":`); rr.Code != http.StatusBadRequest {
		t.Fatalf("malformed body status = %d, want 400 (%s)", rr.Code, rr.Body.String())
	}

	// Offline device returns a coded 503 error instead of masking behind internal server error.
	rr := post(``)
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), `"device_offline"`) {
		t.Fatalf("offline reboot = %d %s", rr.Code, rr.Body.String())
	}

	// Live in-memory remote presence blocks reboot even without an active DB ticket.
	outbound := h.Add(f.a1, nil)
	leave := srv.Presence().Join(remote.Viewer{
		SessionID: "sess-e2e",
		AgentID:   f.a1,
		User:      "tech-1",
		Kind:      "native",
		Since:     time.Now().Add(-15 * time.Minute),
	})
	defer leave()
	if rr = post(``); rr.Code != http.StatusConflict {
		t.Fatalf("live presence status = %d, want 409 (%s)", rr.Code, rr.Body.String())
	}

	// Force override succeeds and records force + interrupted_remote_session in audit.
	if rr = post(`{"force":true}`); rr.Code != http.StatusAccepted {
		t.Fatalf("forced reboot = %d %s", rr.Code, rr.Body.String())
	}
	if len(outbound) != 1 {
		t.Fatalf("queued reboot frames = %d, want 1", len(outbound))
	}
	entries, _, err := f.st.ListAudit(f.ctx, store.AuditFilter{Action: "reboot", Target: f.a1, Limit: 20})
	if err != nil {
		t.Fatal(err)
	}
	audited := false
	for _, e := range entries {
		if e.Action == "reboot" && e.Target == f.a1 {
			var detail map[string]any
			if err := json.Unmarshal(e.Detail, &detail); err != nil {
				t.Fatalf("audit detail json: %v", err)
			}
			if detail["force"] == true && detail["interrupted_remote_session"] == true {
				audited = true
			}
		}
	}
	if !audited {
		t.Fatalf("forced reboot did not audit force/interrupted_remote_session: %+v", entries)
	}
}
