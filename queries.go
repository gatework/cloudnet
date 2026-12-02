package cloudnet

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ImpactItem identifies a resource reached by following reverse dependencies.
type ImpactItem struct {
	Ref   ResourceRef `json:"ref"`
	Depth int         `json:"depth"`
	Via   Relation    `json:"via"`
}

// Impact traverses reverse references. Every item includes a shortest dependency
// chain witness edge; chaining Via.To leads back to the requested resource.
func Impact(s Snapshot, ref ResourceRef) []ImpactItem {
	incoming := map[ResourceRef][]Relation{}
	for _, r := range s.Relations {
		incoming[r.To] = append(incoming[r.To], r)
	}
	for key := range incoming {
		slices.SortFunc(incoming[key], func(a, b Relation) int {
			return cmp.Or(strings.Compare(a.From.Key(), b.From.Key()), strings.Compare(a.Kind, b.Kind))
		})
	}
	seen := map[ResourceRef]bool{ref: true}
	queue := []ResourceRef{ref}
	result := []ImpactItem{}
	for depth := 1; len(queue) > 0; depth++ {
		var next []ResourceRef
		for _, id := range queue {
			for _, r := range incoming[id] {
				if !seen[r.From] {
					seen[r.From] = true
					next = append(next, r.From)
					result = append(result, ImpactItem{r.From, depth, r})
				}
			}
		}
		queue = next
	}
	return result
}

// Finding describes an inspection result and the scope of its supporting evidence.
type Finding struct {
	ID       string       `json:"id"`
	Code     string       `json:"code"`
	Severity string       `json:"severity"`
	Detail   string       `json:"detail"`
	Ref      ResourceRef  `json:"ref"`
	Coverage string       `json:"coverage"`
	Related  *ResourceRef `json:"related,omitempty"`
}

func fieldString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return x.String()
	default:
		return ""
	}
}

type analysisRows struct {
	resources map[ResourceRef]Resource
	coverage  map[coverageScope]string
	outgoing  map[ResourceRef][]Relation
}

func indexSnapshot(s Snapshot) analysisRows {
	g := analysisRows{resources: map[ResourceRef]Resource{}, coverage: map[coverageScope]string{}, outgoing: map[ResourceRef][]Relation{}}
	for _, r := range s.Resources {
		g.resources[r.Ref] = r
	}
	for _, c := range s.Coverage {
		g.coverage[c.resourceScope().scope()] = c.Status
	}
	for _, e := range s.Relations {
		g.outgoing[e.From] = append(g.outgoing[e.From], e)
	}
	return g
}

func (g analysisRows) status(ref ResourceRef) string {
	if s := g.coverage[ref.scope()]; s != "" {
		return s
	}
	return "not_observed"
}

// Check derives operator-review findings and reports collection gaps separately.
// Finding IDs depend on the rule and scoped evidence identities, not on batch time.
func Check(s Snapshot) []Finding {
	g := indexSnapshot(s)
	findings := findingSet{}

	for _, c := range s.Coverage {
		if c.Status != "complete" {
			findings.add("collection_incomplete", "unknown", c.Detail, c.resourceScope(), c.Status, "")
		}
	}
	for _, r := range s.Resources {
		findings.checkResource(r, g.status(r.Ref))
	}
	// Use the batch's own clock so a historical inspection is reproducible.
	for _, f := range CertificateExpiry(s, s.At, 30*24*time.Hour) {
		severity := "warning"
		detail := f.Subject + " expiry time is unavailable"
		if f.NotAfter == nil || s.At.IsZero() {
			severity = "unknown"
		} else {
			detail = fmt.Sprintf("%s %s at %s", f.Subject, f.State, f.NotAfter.UTC().Format(time.RFC3339))
			if f.State == "expired" {
				severity = "high"
			}
		}
		findings.add(f.Subject+"_expiry", severity, detail, f.Ref, f.Coverage, "")
	}
	for _, r := range s.Relations {
		if _, ok := g.resources[r.To]; !ok && g.status(r.To) == "complete" {
			id := findings.add("reference_target_missing", "warning", fmt.Sprintf("%s refers to absent %s %s", r.Kind, r.To.Kind, r.To.ID), r.From, "complete", r.Kind+"\x00"+r.To.Key())
			f := findings[id]
			to := r.To
			f.Related = &to
			findings[id] = f
		}
	}
	out := make([]Finding, 0, len(findings))
	for _, f := range findings {
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b Finding) int { return strings.Compare(a.ID, b.ID) })
	return out
}

type findingSet map[string]Finding

func (findings findingSet) add(code, severity, detail string, ref ResourceRef, coverage, evidence string) string {
	id := digestBytes([]byte(code + "\x00" + ref.Key() + "\x00" + evidence))
	findings[id] = Finding{ID: id, Code: code, Severity: severity, Detail: detail, Ref: ref, Coverage: coverage}
	return id
}

func (findings findingSet) checkResource(r Resource, c string) {

	switch r.Ref.Kind {
	case "clb-member-health", "alb-listener-health", "nlb-listener-health":
		status, detail := healthObservation(r)
		if status != "healthy" {
			severity := "high"
			if status != "unhealthy" {
				severity = "unknown"
			}
			findings.add("load_balancer_backend_health", severity, detail, r.Ref, c, "")
		}
	case "vswitch":
		if n, err := strconv.ParseInt(fieldString(r.Fields["available_ip_address_count"]), 10, 64); err == nil && n == 0 {
			findings.add("subnet_addresses_exhausted", "high", "vSwitch reports zero available IPv4 addresses", r.Ref, c, "")
		}
	case "tr-route-entry":
		if strings.EqualFold(fieldString(r.Fields["next_hop_type"]), "BlackHole") && strings.EqualFold(r.State, "Active") {
			findings.add("active_blackhole_route", "review", "an active transit route drops matching traffic", r.Ref, c, "")
		}
	case "eip":
		if strings.EqualFold(r.State, "available") && fieldString(r.Fields["instance_id"]) == "" {
			findings.add("unbound_public_address", "review", "public address is available and has no observed binding", r.Ref, c, "")
		}
	}
}
