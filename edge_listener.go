package cloudnet

import (
	"slices"
	"strconv"
	"strings"
)

// OriginListener describes configuration candidates. HTTP request conditions and
// actual TLS selection can narrow these bindings on the live data path.
type OriginListener struct {
	LoadBalancer ResourceRef   `json:"load_balancer"`
	Ref          ResourceRef   `json:"ref"`
	Port         string        `json:"port,omitempty"`
	Protocol     string        `json:"protocol,omitempty"`
	Certificates []ResourceRef `json:"configured_certificates,omitempty"`
	Groups       []ResourceRef `json:"candidate_backend_groups,omitempty"`
	Rules        []ResourceRef `json:"configured_rules,omitempty"`
}

func originListeners(g analysisRows, incoming map[ResourceRef][]Relation, lb ResourceRef, port string) []OriginListener {
	var listeners []OriginListener
	for _, link := range incoming[lb] {
		if link.Kind != "listens-on" {
			continue
		}
		r, ok := g.resources[link.From]
		if !ok {
			continue
		}
		actual := fieldString(r.Fields["ListenerPort"])
		if port != "" && port != actual {
			start, end := fieldString(r.Fields["StartPort"]), fieldString(r.Fields["EndPort"])
			if !containsPort(start, end, port) {
				continue
			}
		}
		x := OriginListener{LoadBalancer: lb, Ref: r.Ref, Port: actual, Protocol: fieldString(r.Fields["ListenerProtocol"])}
		addTargets := func(ref ResourceRef) {
			for _, out := range g.outgoing[ref] {
				switch out.Kind {
				case "forwards-to":
					x.Groups = append(x.Groups, out.To)
				case "uses-certificate":
					x.Certificates = append(x.Certificates, out.To)
				}
			}
		}
		addTargets(r.Ref)
		for _, c := range incoming[r.Ref] {
			switch c.From.Kind {
			case "alb-certificate-binding", "nlb-certificate-binding", "clb-sni-binding":
				x.Certificates = append(x.Certificates, c.From)
				addTargets(c.From)
			case "alb-rule", "clb-rule":
				x.Rules = append(x.Rules, c.From)
				addTargets(c.From)
			}
		}
		sortRefs(x.Groups)
		x.Groups = slices.Compact(x.Groups)
		sortRefs(x.Certificates)
		x.Certificates = slices.Compact(x.Certificates)
		sortRefs(x.Rules)
		x.Rules = slices.Compact(x.Rules)
		listeners = append(listeners, x)
	}
	slices.SortFunc(listeners, func(a, b OriginListener) int { return strings.Compare(a.Ref.Key(), b.Ref.Key()) })
	return listeners
}

func containsPort(start, end, port string) bool {
	s, e1 := strconv.Atoi(start)
	e, e2 := strconv.Atoi(end)
	p, e3 := strconv.Atoi(port)
	return e1 == nil && e2 == nil && e3 == nil && s >= 1 && e <= 65535 && s <= p && p <= e
}
