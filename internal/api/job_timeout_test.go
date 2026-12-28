package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/ai"
	"github.com/p1ngu/rmm/internal/auth"
	"github.com/p1ngu/rmm/internal/config"
	"github.com/p1ngu/rmm/internal/hub"
	"github.com/p1ngu/rmm/internal/jobs"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/remote"
	"github.com/p1ngu/rmm/internal/store"
)

// decodeTaskPayload reads timeout_sec however its key is spelled, so the value
// validated is the value stored: an omitted one takes the fallback (the default
// on create, the task's own limit on update), and anything explicit is checked.
func TestDecodeTaskPayload(t *testing.T) {
	task, err := decodeTaskPayload([]byte(`{"name":"Backup","schedule_kind":"interval","interval_sec":3600}`), 14400)
	if err != nil || task.TimeoutSec != 14400 || task.Name != "Backup" || task.IntervalSec != 3600 {
		t.Fatalf("omitted = (%+v, %v), want the fallback 14400 and the other fields decoded", task, err)
	}
	for raw, want := range map[string]int{
		`{"name":"Backup","timeout_sec":7200}`: 7200,
		`{"name":"Backup","TIMEOUT_SEC":3600}`: 3600,
		`{"name":"Backup","Timeout_Sec":5}`:    5,
	} {
		task, err := decodeTaskPayload([]byte(raw), models.DefaultJobTimeoutSec)
		if err != nil || task.TimeoutSec != want {
			t.Errorf("%s = (%d, %v), want %d", raw, task.TimeoutSec, err, want)
		}
	}
	for _, raw := range []string{
		`{"timeout_sec":0}`,
		`{"timeout_sec":null}`,
		`{"timeout_sec":-1}`,
		`{"timeout_sec":4}`,
		`{"timeout_sec":86401}`,
		`{"timeout_sec":"600"}`,
		`{"timeout_sec":600.5}`,
		`{"TIMEOUT_SEC":0}`,
		`{"TIMEOUT_SEC":999999}`,
		`{"timeout_sec":600,"TIMEOUT_SEC":86400}`,
	} {
		_, err := decodeTaskPayload([]byte(raw), models.DefaultJobTimeoutSec)
		if err == nil || !strings.Contains(err.Error(), "timeout_sec") {
			t.Errorf("%s: err = %v, want a timeout_sec error", raw, err)
		}
	}
	// Anything else malformed stays the generic answer it was.
	if _, err := decodeTaskPayload([]byte(`{"name":`), 600); err == nil || err.Error() != "invalid body" {
		t.Errorf("malformed body: err = %v, want invalid body", err)
	}
	if _, err := decodeTaskPayload([]byte(`{"interval_sec":"x"}`), 600); err == nil || err.Error() != "invalid body" {
		t.Errorf("mistyped field: err = %v, want invalid body", err)
	}
}

// CI-only PostgreSQL integration test through the real HTTP router: verifies
// migration 047, task timeout creation/update/preservation/run-now copy, and
// ad-hoc, library-script, and bulk job timeout validation and persistence.
func TestJobAndTaskTimeoutsE2E(t *testing.T) {
	url := os.Getenv("RMM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("RMM_TEST_DATABASE_URL is not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	st := newTestStore(t, url)
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}

	client, err := st.CreateClient(ctx, "TimeoutCo "+uuid.NewString()[:8])
	must(err)
	site, err := st.CreateSite(ctx, client.ID, "DC1")
	must(err)
	agent, err := st.CreateAgent(ctx, "SRV-"+uuid.NewString()[:8], "linux", "amd64", "0.13.1", "tok-"+uuid.NewString(), &site.ID, nil)
	must(err)
	script, err := st.CreateScript(ctx, &models.Script{Name: "Backup " + uuid.NewString()[:6], Category: "Backup", Shell: "bash", Body: "echo backup"})
	must(err)

	h := hub.New()
	cfg := &config.Config{APIRateLimit: 100000, SettingsEncryptionKey: "synthetic-timeout-key"}
	chat := ai.NewEngine(ai.NewClient("", "", ""), st, nil, nil, cfg)
	srv := New(cfg, st, h, jobs.New(st, h).WithSettings(cfg), remote.NewManager(st, h, "", "", "", false, false), remote.NewRelay(), chat, nil, nil)
	handler := srv.Router()

	u, err := st.CreateUserWithScopes(ctx, "admin-"+uuid.NewString(), "hash", models.RoleAdmin, nil)
	must(err)
	token := auth.NewToken()
	must(st.CreateSession(ctx, u.ID, auth.Hash(token), time.Now().Add(time.Hour)))
	authz := "Bearer " + token

	call := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, strings.NewReader(string(b)))
		req.RemoteAddr = "198.51.100.42:1234"
		req.Header.Set("Authorization", authz)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Task create with custom timeout + invalid rejection. An explicit null and
	// a key spelled in capitals are validated too, and the answer names the
	// field rather than passing on a database constraint error.
	for _, bad := range []map[string]any{{"timeout_sec": 0}, {"timeout_sec": nil}, {"TIMEOUT_SEC": 0}, {"TIMEOUT_SEC": 999999}} {
		body := map[string]any{"name": "Bad timeout", "agent_id": agent.ID, "shell": "bash", "script": "echo 1", "schedule_kind": "interval", "interval_sec": 3600}
		for k, v := range bad {
			body[k] = v
		}
		rec := call("POST", "/api/tasks", body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "timeout_sec must be") {
			t.Fatalf("POST /api/tasks %v = %d %s, want 400 naming timeout_sec", bad, rec.Code, rec.Body.String())
		}
	}

	rec := call("POST", "/api/tasks", map[string]any{
		"name": "VPS Backup", "agent_id": agent.ID, "shell": "bash", "script": "echo backup",
		"schedule_kind": "interval", "interval_sec": 3600, "timeout_sec": 7200,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/tasks status = %d: %s", rec.Code, rec.Body.String())
	}
	var task models.Task
	must(json.Unmarshal(rec.Body.Bytes(), &task))
	if task.TimeoutSec != 7200 {
		t.Fatalf("created task timeout_sec = %d, want 7200", task.TimeoutSec)
	}

	// PUT omitting timeout_sec preserves 7200; explicit invalid returns 400.
	rec = call("PUT", "/api/tasks/"+task.ID, map[string]any{
		"name": "VPS Backup v2", "shell": "bash", "script": "echo backup",
		"schedule_kind": "interval", "interval_sec": 3600, "enabled": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/tasks omit timeout status = %d: %s", rec.Code, rec.Body.String())
	}
	must(json.Unmarshal(rec.Body.Bytes(), &task))
	if task.TimeoutSec != 7200 {
		t.Fatalf("PUT without timeout_sec changed timeout to %d, want 7200", task.TimeoutSec)
	}

	for _, bad := range []map[string]any{{"timeout_sec": 86401}, {"timeout_sec": nil}} {
		body := map[string]any{"name": "VPS Backup v2", "shell": "bash", "script": "echo backup", "schedule_kind": "interval", "interval_sec": 3600, "enabled": true}
		for k, v := range bad {
			body[k] = v
		}
		if rec := call("PUT", "/api/tasks/"+task.ID, body); rec.Code != http.StatusBadRequest {
			t.Fatalf("PUT /api/tasks %v status = %d, want 400", bad, rec.Code)
		}
	}
	// A capitalised key is the same field: it changes the limit, not ignored.
	rec = call("PUT", "/api/tasks/"+task.ID, map[string]any{
		"name": "VPS Backup v2", "shell": "bash", "script": "echo backup",
		"schedule_kind": "interval", "interval_sec": 3600, "enabled": true, "TIMEOUT_SEC": 3600,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/tasks TIMEOUT_SEC status = %d: %s", rec.Code, rec.Body.String())
	}
	must(json.Unmarshal(rec.Body.Bytes(), &task))
	if task.TimeoutSec != 3600 {
		t.Fatalf("PUT with TIMEOUT_SEC=3600 left timeout at %d", task.TimeoutSec)
	}
	rec = call("PUT", "/api/tasks/"+task.ID, map[string]any{
		"name": "VPS Backup v2", "shell": "bash", "script": "echo backup",
		"schedule_kind": "interval", "interval_sec": 3600, "enabled": true, "timeout_sec": 7200,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/tasks timeout_sec=7200 status = %d: %s", rec.Code, rec.Body.String())
	}
	must(json.Unmarshal(rec.Body.Bytes(), &task))

	// Manual "Run now" copies task's 7200s timeout onto the created job.
	rec = call("POST", "/api/tasks/"+task.ID+"/run", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/tasks/{id}/run status = %d: %s", rec.Code, rec.Body.String())
	}
	agentJobs, err := st.ListJobs(ctx, agent.ID, 10)
	must(err)
	if len(agentJobs) == 0 || agentJobs[0].TimeoutSec != 7200 {
		t.Fatalf("run-now job timeout_sec = %+v, want 7200", agentJobs)
	}
	// The run is on record as the person's, with the limit it runs under.
	// The detail is stored as jsonb, which Postgres hands back reformatted, so
	// it is compared decoded.
	entries, _, err := st.ListAudit(ctx, store.AuditFilter{Action: "task.start", Target: task.ID, Limit: 5})
	must(err)
	var startDetail struct {
		TimeoutSec int `json:"timeout_sec"`
		Queued     int `json:"queued"`
	}
	if len(entries) != 1 {
		t.Fatalf("task.start audit = %+v, want one entry", entries)
	}
	if entries[0].Actor != u.ID || json.Unmarshal(entries[0].Detail, &startDetail) != nil || startDetail.TimeoutSec != 7200 || startDetail.Queued != 1 {
		t.Fatalf("task.start audit by %s detail %s, want by %s with timeout_sec 7200 and queued 1", entries[0].Actor, entries[0].Detail, u.ID)
	}
	// The run waits for the offline agent, so the scheduler must not start the
	// task again over it.
	if active, err := st.HasActiveTaskJob(ctx, task.ID, agent.ID); err != nil || !active {
		t.Fatalf("HasActiveTaskJob with a pending run = (%v, %v), want true", active, err)
	}

	// Ad-hoc job: custom timeout + invalid rejected.
	for _, bad := range []any{4, nil, "600"} {
		if rec := call("POST", "/api/jobs", map[string]any{
			"agent_id": agent.ID, "shell": "bash", "script": "echo hi", "description": "bad", "timeout_sec": bad,
		}); rec.Code != http.StatusBadRequest {
			t.Fatalf("POST /api/jobs timeout_sec=%v status = %d, want 400", bad, rec.Code)
		}
	}
	rec = call("POST", "/api/jobs", map[string]any{
		"agent_id": agent.ID, "shell": "bash", "script": "echo hi", "description": "long", "timeout_sec": 3600,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/jobs status = %d: %s", rec.Code, rec.Body.String())
	}
	var adHoc models.Job
	must(json.Unmarshal(rec.Body.Bytes(), &adHoc))
	if adHoc.TimeoutSec != 3600 {
		t.Fatalf("ad-hoc job timeout_sec = %d, want 3600", adHoc.TimeoutSec)
	}

	// Library script run: custom timeout + invalid rejected.
	for _, bad := range []any{0, nil} {
		rec := call("POST", "/api/devices/"+agent.ID+"/run-script", map[string]any{"script_id": script.ID, "timeout_sec": bad})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "timeout_sec must be") {
			t.Fatalf("run-script timeout_sec=%v = %d %s, want 400 naming timeout_sec", bad, rec.Code, rec.Body.String())
		}
	}
	rec = call("POST", "/api/devices/"+agent.ID+"/run-script", map[string]any{
		"script_id": script.ID, "timeout_sec": 1800,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("run-script status = %d: %s", rec.Code, rec.Body.String())
	}
	var libJob models.Job
	must(json.Unmarshal(rec.Body.Bytes(), &libJob))
	if libJob.TimeoutSec != 1800 {
		t.Fatalf("library job timeout_sec = %d, want 1800", libJob.TimeoutSec)
	}

	// Bulk deploy: custom timeout + invalid rejected.
	for _, bad := range []any{90000, nil} {
		rec := call("POST", "/api/jobs/bulk", map[string]any{
			"agent_ids": []string{agent.ID}, "shell": "bash", "script": "echo bulk", "description": "bad", "timeout_sec": bad,
		})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "timeout_sec must be") {
			t.Fatalf("POST /api/jobs/bulk timeout_sec=%v = %d %s, want 400 naming timeout_sec", bad, rec.Code, rec.Body.String())
		}
	}
	rec = call("POST", "/api/jobs/bulk", map[string]any{
		"agent_ids": []string{agent.ID}, "shell": "bash", "script": "echo bulk", "description": "bulk long", "timeout_sec": 5400,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/jobs/bulk status = %d: %s", rec.Code, rec.Body.String())
	}
	var bulkResp struct {
		Batches []struct {
			BatchID string `json:"batch_id"`
		} `json:"batches"`
	}
	must(json.Unmarshal(rec.Body.Bytes(), &bulkResp))
	batchJobs, err := st.ListJobsByBatch(ctx, bulkResp.Batches[0].BatchID)
	must(err)
	if len(batchJobs) != 1 || batchJobs[0].TimeoutSec != 5400 {
		t.Fatalf("bulk job timeout_sec = %+v, want 5400", batchJobs)
	}
}
