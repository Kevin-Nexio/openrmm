package api

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/httprate"
	"github.com/p1ngu/rmm/internal/exports"
	"github.com/p1ngu/rmm/internal/models"
)

// patchStatusDownloadRateLimit bounds how often one principal may download the
// patch status report. The report aggregates every in-scope device's patches
// in one query, which is far heavier than the console's JSON polling, so the
// general per-address limit alone would let one account run it hundreds of
// times a minute.
const patchStatusDownloadRateLimit = 10 // per principal, per minute

// patchStatusDownloadLimiter keys the budget on the authenticated principal
// rather than the address: technicians behind one office NAT do not share a
// budget, and one account cannot reset its budget by changing address. It runs
// after authentication; the address is only a fallback that never applies to
// an authenticated request.
func (s *Server) patchStatusDownloadLimiter() func(http.Handler) http.Handler {
	return httprate.Limit(
		patchStatusDownloadRateLimit, time.Minute,
		httprate.WithKeyFuncs(func(r *http.Request) (string, error) {
			if principal := relayPrincipalOf(r); principal != "" {
				return "principal:" + principal, nil
			}
			return "address:" + clientIP(r, s.cfg.TrustProxyHeaders), nil
		}),
		httprate.WithLimitHandler(func(w http.ResponseWriter, _ *http.Request) {
			writeErr(w, http.StatusTooManyRequests, "too many report downloads; wait a minute and try again")
		}),
	)
}

// patchStatusHeader names the report's columns. New columns go last, so a
// script that reads them by position keeps working.
var patchStatusHeader = []string{
	"hostname", "description", "os", "client", "site", "department", "agent_status",
	"compliance", "missing_total", "missing_security", "approved", "failed",
	"reboot_status", "reboot_reason", "reboot_observation_fresh", "reboot_checked_at", "reboot_pending_since",
	"last_scan", "scan_status", "scan_freshness", "scan_mode", "scan_error",
	"scan_last_attempt", "scan_last_success", "scan_last_metadata_refresh", "scan_consecutive_failures",
	"agent_id",
}

// patchStatusRecord renders one device for the report. A device that has never
// been asked to scan reads as unknown/legacy, the same as GET
// /api/devices/{id}/patches, rather than as an empty and healthy-looking row.
// Freshness is the server's (models.PatchFreshness), computed against the
// database clock when the rows were read.
func patchStatusRecord(r models.ComplianceRow) []string {
	scanStatus, freshness, mode, scanError := "unknown", "unknown", "legacy", ""
	var attempt, success, metadata *time.Time
	failures := 0
	if st := r.ScanState; st != nil {
		scanStatus, mode, scanError = st.Status, st.ScanMode, st.ErrorCode
		if st.Freshness != "" {
			freshness = st.Freshness
		}
		attempt, success, metadata, failures = st.LastAttempt, st.LastSuccess, st.LastMetadataRefresh, st.ConsecutiveFailures
	}
	rebootStatus := r.RebootStatus
	if rebootStatus == "" {
		rebootStatus = "unknown"
	}
	rebootFresh := "false"
	if r.RebootObservationFresh != nil && *r.RebootObservationFresh {
		rebootFresh = "true"
	}
	return []string{
		r.Hostname, r.Description, r.OS, r.Client, r.Site, r.Department, r.AgentStatus,
		r.Status, strconv.Itoa(r.MissingTotal), strconv.Itoa(r.MissingSec), strconv.Itoa(r.Approved), strconv.Itoa(r.Failed),
		rebootStatus, r.RebootReason, rebootFresh, timeCell(r.RebootCheckedAt), timeCell(r.RebootPendingSince),
		timeCell(r.LastScan), scanStatus, freshness, mode, scanError,
		timeCell(attempt), timeCell(success), timeCell(metadata), strconv.Itoa(failures),
		r.AgentID,
	}
}

// downloadPatchStatusReport streams the patch status of every device the
// caller may see as CSV: compliance counts, reboot status and scan freshness,
// one row per device. It is the compliance report's rows, filtered by the same
// access scope and optional ?scope=&id= narrowing, so a download never holds a
// device the console would not show. Device-reported text (hostnames, reboot
// reasons) goes through the spreadsheet-formula guard like every other export.
func (s *Server) downloadPatchStatusReport(w http.ResponseWriter, r *http.Request) {
	f, ok := s.checkedReportFilter(w, r)
	if !ok {
		return
	}
	// Read everything before the first byte goes out, so a failed query is an
	// HTTP error rather than a half-written file.
	rows, err := s.store.ComplianceReport(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "patch status report: "+err.Error())
		return
	}
	out := csvStream(w, fmt.Sprintf("patch-status-%s.csv", time.Now().UTC().Format("2006-01-02")))
	defer out.Flush()
	_ = out.Write(patchStatusHeader)
	for i, row := range rows {
		if i == exports.MaxRows {
			_ = out.Write([]string{"TRUNCATED", fmt.Sprintf("stopped at %d rows; narrow the scope to export the rest", exports.MaxRows)})
			return
		}
		_ = out.Write(patchStatusRecord(row))
	}
}
