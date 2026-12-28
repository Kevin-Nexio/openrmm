package patches

import (
	"context"
	"testing"

	"github.com/p1ngu/rmm/internal/protocol"
)

// A dispatch with no feature updates still carries their empty request. There
// is nothing to release for it, so requeue must not reach the database: the
// nil store here would panic.
func TestRequeueSkipsAnEmptyRequest(t *testing.T) {
	if err := (&Service{}).requeue(context.Background(), "agent", protocol.PatchInstallMsg{RequestID: "unused"}); err != nil {
		t.Fatal(err)
	}
}
