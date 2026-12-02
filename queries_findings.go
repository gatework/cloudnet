package cloudnet

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

func healthObservation(r Resource) (string, string) {
	if r.Ref.Kind == "clb-member-health" {
		switch strings.ToLower(r.State) {
		case "normal", "healthy":
			return "healthy", "CLB reports a healthy member"
		case "abnormal", "unhealthy":
			return "unhealthy", "CLB reports an unhealthy member"
		}
		return "unknown", "CLB member health was not confirmed"
	}
	groups := hopObjects(r.Fields["ServerGroupInfos"])
	unknown := len(groups) == 0
	bad := 0
	for _, g := range groups {
		setting, ok := g["HealthCheckEnabled"]
		if !ok {
			setting = g["HeathCheckEnabled"]
		}
		enabled := false
		switch v := setting.(type) {
		case bool:
			enabled = v
		case string:
			enabled = strings.EqualFold(v, "on") || strings.EqualFold(v, "true")
		}
		if !enabled {
			unknown = true
			continue
		}
		items, ok := g["NonNormalServers"].([]any)
		if !ok || items == nil {
			unknown = true
			continue
		}
		bad += len(items)
	}
	if bad > 0 {
		return "unhealthy", fmt.Sprintf("listener reports %d non-normal backend entries", bad)
	}
	if unknown {
		return "unknown", "listener health groups, enabled checks or backend results are missing"
	}
	return "healthy", "all observed groups enabled health checks and report no non-normal backends"
}

// FindingChange tracks one inspection finding between two inventory snapshots.
type FindingChange struct {
	ID     string   `json:"id"`
	Status string   `json:"status"`
	Before *Finding `json:"before,omitempty"`
	After  *Finding `json:"after,omitempty"`
	Detail string   `json:"detail,omitempty"`
}

// CompareChecks tracks individual findings across fixed observation batches.
// Closure requires affirmative recovery evidence or verified removal of the
// subject in its exact coverage scope.
func CompareChecks(before, after Snapshot) ([]FindingChange, error) {
	if after.At.Before(before.At) {
		return nil, errors.New("comparison snapshot predates baseline")
	}
	g := indexSnapshot(after)
	prior := map[string]Finding{}
	for _, f := range Check(before) {
		prior[f.ID] = f
	}
	var out []FindingChange
	for _, f := range Check(after) {
		entry := FindingChange{ID: f.ID, Status: "new", After: &f}
		if old, ok := prior[f.ID]; ok {
			entry.Before = &old
			entry.Status = "still_open"
			delete(prior, f.ID)
		}
		if f.Severity == "unknown" {
			entry.Status = "unverified"
		}
		out = append(out, entry)
	}
	for _, old := range prior {
		closed, why := recovery(g, old, after.At)
		status := "unverified"
		if closed {
			status = "resolved"
		}
		out = append(out, FindingChange{ID: old.ID, Status: status, Before: &old, Detail: why})
	}
	slices.SortFunc(out, func(a, b FindingChange) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func recovery(g analysisRows, f Finding, at time.Time) (bool, string) {
	if g.status(f.Ref) != "complete" {
		return false, "subject coverage is incomplete or outside this snapshot"
	}
	if f.Code == "collection_incomplete" {
		return true, "collection completed for the same scope"
	}
	if f.Related != nil && g.status(*f.Related) != "complete" {
		return false, "referenced resource coverage is incomplete"
	}
	r, present := g.resources[f.Ref]
	if !present {
		if f.Code == "load_balancer_backend_health" {
			return false, "health observation disappeared; no affirmative recovery evidence"
		}
		return true, "subject is absent from its complete inventory"
	}
	return observedRecovery(g, f, r, at)
}

func observedRecovery(g analysisRows, f Finding, r Resource, at time.Time) (bool, string) {
	switch f.Code {
	case "reference_target_missing":
		if f.Related != nil {
			if _, ok := g.resources[*f.Related]; ok {
				return true, "referenced resource was observed"
			}
		}
	case "subnet_addresses_exhausted":
		if n, e := strconv.ParseInt(fq(r, "available_ip_address_count"), 10, 64); e == nil && n > 0 {
			return true, "available address count is positive"
		}
	case "active_blackhole_route":
		if strings.EqualFold(r.State, "Active") && strings.EqualFold(fq(r, "next_hop_type"), "Attachment") && fq(r, "next_hop_id") != "" {
			return true, "active transit route now selects an attachment"
		}
	case "unbound_public_address":
		if strings.EqualFold(r.State, "InUse") && fq(r, "instance_id") != "" {
			return true, "public address now has an active binding"
		}
	case "load_balancer_backend_health":
		if state, detail := healthObservation(r); state == "healthy" {
			return true, detail
		}
	case "subscription_expiry":
		t, ok := certTime(fq(r, "InstanceEndTime"))
		if ok && !at.IsZero() && t.After(at.Add(30*24*time.Hour)) {
			return true, "subscription renewed beyond the inspection window"
		}
	case "certificate_expiry":
		// Check already omitted healthy certificates; require the actual new end date.
		for _, field := range []string{"NotAfter", "ExpireTime", "ExpireTimeStamp", "CertExpireTime", "CertificateNotAfter"} {
			if t, ok := certTime(fq(r, field)); ok && !at.IsZero() && t.After(at.Add(30*24*time.Hour)) {
				return true, "new certificate expiry exceeds the 30-day inspection window"
			}
		}
	}
	return false, "current fields do not establish recovery"
}
