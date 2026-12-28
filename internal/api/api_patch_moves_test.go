package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/config"
	"github.com/p1ngu/rmm/internal/hub"
	"github.com/p1ngu/rmm/internal/models"
	"github.com/p1ngu/rmm/internal/patches"
	"github.com/p1ngu/rmm/internal/protocol"
)

// A patch is approved for a site and declined for one of its departments. A
// device that joins the department, by any of the routes that move devices,
// shows the patch as declined and is not sent it. A device that stays is.
func TestMovedDeviceIsNotSentADeclinedPatchIntegration(t *testing.T) {
	f := newPolicyAPIFixture(t)
	h := hub.New()
	f.handler = (&Server{cfg: &config.Config{APIRateLimit: 10000}, store: f.store, hub: h, patches: patches.New(f.store, h)}).Router()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	client, err := f.store.CreateClient(ctx, "moves-"+uuid.NewString()[:8])
	must(err)
	office, err := f.store.CreateSite(ctx, client.ID, "Office")
	must(err)
	plant, err := f.store.CreateSite(ctx, client.ID, "Plant")
	must(err)
	erp, err := f.store.CreateGroup(ctx, "ERP", &office.ID)
	must(err)
	kb := "KB" + uuid.NewString()[:8]
	add := func(name string) (id string, frames <-chan []byte) {
		t.Helper()
		agent, err := f.store.CreateAgent(ctx, name, "windows", "amd64", "0.15.0", "tok-"+uuid.NewString(), &office.ID, nil)
		must(err)
		must(f.store.UpsertPatchReport(ctx, agent.ID, &protocol.PatchReportMsg{OS: "windows", Patches: []protocol.PatchItem{
			{Identifier: kb, Title: "Cumulative Update", Classification: protocol.PatchSecurity},
		}}))
		return agent.ID, h.Add(agent.ID, nil)
	}
	send := func(method, target, body string, want int) {
		t.Helper()
		if rec := f.do(method, target, body); rec.Code != want {
			t.Fatalf("%s %s %s: %d %s, want %d", method, target, body, rec.Code, rec.Body, want)
		}
	}
	status := func(id string) string {
		t.Helper()
		rec := f.do(http.MethodGet, "/api/devices/"+id+"/patches", "")
		var out struct {
			Patches []models.AgentPatch `json:"patches"`
		}
		must(json.Unmarshal(rec.Body.Bytes(), &out))
		if rec.Code != http.StatusOK || len(out.Patches) != 1 {
			t.Fatalf("patches of %s: %d %s", id, rec.Code, rec.Body)
		}
		return out.Patches[0].Status
	}

	stays, staysFrames := add("stays")
	rows, err := f.store.ListAgentPatches(ctx, stays)
	must(err)
	approve := "/api/patches/" + rows[0].PatchID + "/approve"
	send(http.MethodPost, approve, `{"scope_type":"site","scope_id":"`+office.ID+`","decision":"approve"}`, http.StatusOK)
	send(http.MethodPost, approve, `{"scope_type":"group","scope_id":"`+erp.ID+`","decision":"decline"}`, http.StatusOK)
	send(http.MethodPost, approve, `{"scope_type":"site","scope_id":"`+plant.ID+`","decision":"decline"}`, http.StatusOK)

	for name, move := range map[string]func(id string){
		"department": func(id string) {
			send(http.MethodPatch, "/api/devices/"+id+"/group", `{"group_id":"`+erp.ID+`"}`, http.StatusOK)
		},
		"site": func(id string) {
			send(http.MethodPatch, "/api/devices/"+id+"/site", `{"site_id":"`+plant.ID+`"}`, http.StatusOK)
		},
		"bulk": func(id string) {
			send(http.MethodPost, "/api/devices/bulk/move", `{"agent_ids":["`+id+`"],"site_id":"`+office.ID+`","group_id":"`+erp.ID+`"}`, http.StatusOK)
		},
	} {
		id, frames := add("moves-" + name)
		if got := status(id); got != models.PatchStatusApproved {
			t.Fatalf("%s, before the move: %s", name, got)
		}
		move(id)
		if got := status(id); got != models.PatchStatusExcluded {
			t.Fatalf("%s, after the move: %s, want it declined", name, got)
		}
		for _, body := range []string{`{}`, `{"identifiers":["` + kb + `"]}`} {
			send(http.MethodPost, "/api/devices/"+id+"/patches/install", body, http.StatusConflict)
		}
		if len(frames) != 0 {
			t.Fatalf("%s: the device was sent %s", name, <-frames)
		}
	}

	send(http.MethodPost, "/api/devices/"+stays+"/patches/install", `{}`, http.StatusAccepted)
	var envelope protocol.Envelope
	var install protocol.PatchInstallMsg
	must(json.Unmarshal(<-staysFrames, &envelope))
	must(json.Unmarshal(envelope.Data, &install))
	if envelope.Type != protocol.MsgPatchInstall || !slices.Equal(install.Identifiers, []string{kb}) {
		t.Fatalf("the device that stayed was sent %s %+v", envelope.Type, install)
	}
}
