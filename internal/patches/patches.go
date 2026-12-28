// Package patches dispatches patch scan/install/reboot messages to agents and
// records their reports/results. It is the server-side counterpart of the
// agent's patch scanner, and is shared by the API and the scheduler so the
// install guardrail (only approved patches are dispatched) lives in one place.
package patches

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/google/uuid"

	"github.com/p1ngu/rmm/internal/hub"
	"github.com/p1ngu/rmm/internal/protocol"
	"github.com/p1ngu/rmm/internal/store"
)

var (
	// ErrOffline is returned when a dispatch targets an agent that isn't connected.
	ErrOffline = hub.ErrOffline
	// ErrRebootRequested identifies a conflicting request or automatic episode.
	ErrRebootRequested = errors.New("a reboot was already requested within the last 15 minutes")
	// ErrNoApproved is returned when none of the requested patches are currently
	// approved for the endpoint. This is intentionally not treated as "install all".
	ErrNoApproved = errors.New("no approved patches available for this device")
)

// Service brokers patch messages between the server and agents.
type Service struct {
	store *store.Store
	hub   *hub.Hub
}

// New builds the patch service.
func New(s *store.Store, h *hub.Hub) *Service { return &Service{store: s, hub: h} }

func (s *Service) send(agentID, typ string, payload any) error {
	data, _ := json.Marshal(payload)
	frame, _ := json.Marshal(protocol.Envelope{Type: typ, Data: data})
	return s.hub.Enqueue(agentID, frame)
}

// DispatchScan asks an online agent to scan for missing patches.
func (s *Service) DispatchScan(ctx context.Context, agentID string, refresh bool) (string, error) {
	id := uuid.NewString()
	if err := s.store.ReservePatchScan(ctx, agentID, id, refresh); err != nil {
		return "", err
	}
	if sendErr := s.send(agentID, protocol.MsgPatchScan, protocol.PatchScanMsg{RequestID: id, RefreshMetadata: refresh}); sendErr != nil {
		code := "scan_failed"
		if errors.Is(sendErr, ErrOffline) {
			code = "offline"
		}
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := s.store.FailPatchScan(releaseCtx, agentID, id, code); err != nil {
			return "", errors.Join(sendErr, err)
		}
		return "", sendErr
	}
	return id, nil
}

// DispatchInstall claims approved patches before delivery and always sends their
// explicit identifiers. This prevents unapproved patches and duplicate requests
// from reaching an endpoint package manager. Windows feature updates go in a
// request of their own, sent after the other patches, so the agent can give
// them the longer time they need without giving it to every patch. The agent
// runs one install request at a time.
func (s *Service) DispatchInstall(ctx context.Context, agentID string, identifiers []string) error {
	patches, featureUpdates, err := s.store.ClaimApprovedPatches(ctx, agentID, identifiers)
	if err != nil {
		return err
	}
	if len(patches.Identifiers) == 0 && len(featureUpdates.Identifiers) == 0 {
		return ErrNoApproved
	}
	if len(patches.Identifiers) > 0 {
		if err := s.sendInstall(ctx, agentID, patches); err != nil {
			if cleanupErr := s.requeue(ctx, agentID, featureUpdates); cleanupErr != nil {
				return errors.Join(err, cleanupErr)
			}
			return err
		}
	}
	if len(featureUpdates.Identifiers) > 0 {
		if err := s.sendInstall(ctx, agentID, featureUpdates); err != nil {
			if len(patches.Identifiers) == 0 {
				return err
			}
			// The other patches are on their way. The feature updates went back
			// to approved, for the next install.
			log.Printf("patches: feature updates for %s not sent: %v", agentID, err)
		}
	}
	return nil
}

// sendInstall sends one claimed install request, and releases the claim when
// the request cannot be queued.
func (s *Service) sendInstall(ctx context.Context, agentID string, claimed protocol.PatchInstallMsg) error {
	if err := s.send(agentID, protocol.MsgPatchInstall, claimed); err != nil {
		if cleanupErr := s.requeue(ctx, agentID, claimed); cleanupErr != nil {
			return errors.Join(ErrOffline, cleanupErr)
		}
		return ErrOffline
	}
	return nil
}

// requeue returns the patches of an undelivered install request to approved.
func (s *Service) requeue(ctx context.Context, agentID string, claimed protocol.PatchInstallMsg) error {
	if len(claimed.Identifiers) == 0 {
		return nil // nothing was claimed for it
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return s.store.RequeueClaimedPatches(cleanupCtx, agentID, claimed.RequestID)
}

// DispatchReboot records a request, not a successful restart. Subsequent
// OS observations independently clear the pending flag or report a changed boot.
func (s *Service) DispatchReboot(ctx context.Context, agentID string, delaySeconds int) error {
	return s.dispatchReboot(ctx, agentID, delaySeconds, false)
}

// DispatchAutomaticReboot additionally limits delivery to one per pending episode.
func (s *Service) DispatchAutomaticReboot(ctx context.Context, agentID string, delaySeconds int) error {
	return s.dispatchReboot(ctx, agentID, delaySeconds, true)
}

func (s *Service) dispatchReboot(ctx context.Context, agentID string, delaySeconds int, automatic bool) error {
	if !s.hub.IsOnline(agentID) {
		return ErrOffline
	}
	var token string
	var err error
	if automatic {
		token, err = s.store.ClaimAutomaticRebootRequest(ctx, agentID)
	} else {
		token, err = s.store.ClaimRebootRequest(ctx, agentID)
	}
	if errors.Is(err, store.ErrConflict) {
		return ErrRebootRequested
	}
	if err != nil {
		return err
	}
	if sendErr := s.send(agentID, protocol.MsgReboot, protocol.RebootMsg{DelaySeconds: delaySeconds}); sendErr != nil {
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := s.store.ReleaseRebootRequest(releaseCtx, agentID, token); err != nil {
			log.Printf("patches: release reboot request %s failed: %v", agentID, err)
			return errors.Join(sendErr, err)
		}
		return sendErr
	}
	return nil
}

// OnReport persists an agent's missing-patch report.
func (s *Service) OnReport(ctx context.Context, agentID string, rep *protocol.PatchReportMsg) error {
	return s.store.UpsertPatchReport(ctx, agentID, rep)
}

// OnResult records an install run's outcome.
func (s *Service) OnResult(ctx context.Context, agentID string, res *protocol.PatchResultMsg) error {
	return s.store.ApplyPatchResult(ctx, agentID, res)
}
