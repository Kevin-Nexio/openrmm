package api

import (
	"context"
	"testing"
	"time"

	"github.com/p1ngu/rmm/internal/remote"
)

func TestHasLiveNativeRemoteSessionUsesInMemoryPresence(t *testing.T) {
	presence := remote.NewPresence()
	s := &Server{presence: presence}

	leave := presence.Join(remote.Viewer{
		SessionID: "sess-1",
		AgentID:   "agent-1",
		User:      "operator-1",
		Kind:      "native",
		// Session long past the 2-minute one-time ticket TTL must still be protected.
		Since: time.Now().Add(-30 * time.Minute),
	})
	live, err := s.hasLiveNativeRemoteSession(context.Background(), "agent-1")
	if err != nil || !live {
		t.Fatalf("live presence not detected: live=%v err=%v", live, err)
	}
	leave()
	if len(s.Presence().ForAgent("agent-1")) != 0 {
		t.Fatal("viewer remained attached after leave")
	}
}
