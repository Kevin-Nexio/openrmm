package hub

import "testing"

func TestDockerCapabilityBelongsToConnection(t *testing.T) {
	h := New()
	old := h.Add("agent", nil)
	if h.SupportsDocker("agent") || h.SendDockerCheck("agent", []byte("check")) {
		t.Fatal("legacy connection accepted new check")
	}
	if !h.SetDockerSupport("agent", old, true) || !h.SendDockerCheck("agent", []byte("check")) {
		t.Fatal("capable connection not enabled")
	}
	<-old
	current := h.Add("agent", nil)
	if h.SupportsDocker("agent") || h.SendDockerCheck("agent", []byte("check")) {
		t.Fatal("replacement inherited capability")
	}
	if h.SetDockerSupport("agent", old, true) {
		t.Fatal("displaced lease changed capability")
	}
	if !h.SetDockerSupport("agent", current, true) {
		t.Fatal("current lease refused")
	}
	h.SetDockerSupport("agent", current, false)
	if h.SupportsDocker("agent") {
		t.Fatal("disabled collection retained capability")
	}
	h.Remove("agent", current)
	if h.SupportsDocker("agent") {
		t.Fatal("offline retained capability")
	}
}

func TestBroadcastAndDockerReset(t *testing.T) {
	h := New()
	free, busy := h.Add("free", nil), h.Add("busy", nil)
	for len(busy) < cap(busy) {
		busy <- nil
	}
	h.SetDockerSupport("free", free, true)
	h.SetDockerSupport("busy", busy, true)
	if missed := h.Broadcast([]byte("notice")); missed != 1 || string(<-free) != "notice" {
		t.Fatalf("missed=%d", missed)
	}
	h.ResetDockerSupport()
	if h.SupportsDocker("free") || h.SupportsDocker("busy") || !h.IsCurrent("free", free) {
		t.Fatal("reset kept a capability or lost a connection")
	}
}
