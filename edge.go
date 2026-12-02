package cloudnet

import (
	"errors"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// EdgeTrace collects matching edge entries and inventory coverage for a hostname.
type EdgeTrace struct {
	Path     string      `json:"path,omitempty"`
	Hostname string      `json:"hostname"`
	Account  string      `json:"account"`
	Entries  []EdgeEntry `json:"entries"`
	Coverage []Coverage  `json:"coverage"`
}

// OriginOverride describes the origin settings declared by an ESA rule.
type OriginOverride struct {
	HTTPHost  string `json:"http_host,omitempty"`
	TLSSNI    string `json:"tls_sni,omitempty"`
	Scheme    string `json:"scheme,omitempty"`
	HTTPPort  string `json:"http_port,omitempty"`
	HTTPSPort string `json:"https_port,omitempty"`
	DNSRecord string `json:"dns_record,omitempty"`
}

// EdgeRuleEvidence describes a rule and its applicability to the requested hostname and path.
type EdgeRuleEvidence struct {
	ConditionID      string          `json:"condition_id,omitempty"`
	DeploymentStatus string          `json:"deployment_status,omitempty"`
	Origin           *OriginOverride `json:"origin_override,omitempty"`
	SiteVersion      string          `json:"site_version,omitempty"`

	Ref           ResourceRef `json:"ref"`
	Applicability string      `json:"applicability"`
	Sequence      string      `json:"sequence,omitempty"`
}

// EdgeEntry connects a domain or proxied record to its configuration, certificates, and origins.
type EdgeEntry struct {
	Rules        []EdgeRuleEvidence `json:"rules,omitempty"`
	Ref          ResourceRef        `json:"ref"`
	Status       string             `json:"status,omitempty"`
	CNAME        string             `json:"assigned_cname,omitempty"`
	Certificates []ResourceRef      `json:"certificate_evidence,omitempty"`
	Settings     []ResourceRef      `json:"configuration_evidence,omitempty"`
	Origins      []EdgeOrigin       `json:"origins,omitempty"`
	Limitations  []string           `json:"limitations"`
}

// EdgeOrigin describes one candidate origin and the matching load-balancer evidence.
type EdgeOrigin struct {
	Address       string           `json:"address,omitempty"`
	Port          string           `json:"port,omitempty"`
	Protocol      string           `json:"protocol,omitempty"`
	Host          string           `json:"http_host,omitempty"`
	SNI           string           `json:"tls_sni,omitempty"`
	Priority      string           `json:"priority,omitempty"`
	Weight        string           `json:"weight,omitempty"`
	Listeners     []OriginListener `json:"candidate_listeners,omitempty"`
	LoadBalancers []ResourceRef    `json:"matching_load_balancers,omitempty"`
}

func canonHostname(v string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(v), "."))
}

// EndpointHostname validates a concrete DNS host and returns its canonical name.
func EndpointHostname(value string) (string, error) {
	host := canonHostname(value)
	if _, err := netip.ParseAddr(host); err == nil || len(host) > 253 {
		return "", errors.New("expected a DNS hostname")
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.IndexFunc(label, func(r rune) bool { return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') }) >= 0 {
			return "", errors.New("expected a DNS hostname")
		}
	}
	return host, nil
}

// EdgeRequestPath accepts an HTTP origin-form target and discards its query before reporting.
func EdgeRequestPath(raw string) (string, error) {
	if !strings.HasPrefix(raw, "/") || strings.Contains(raw, "#") {
		return "", errors.New("expected an HTTP request path starting with /")
	}
	if _, err := url.ParseRequestURI(raw); err != nil {
		return "", errors.New("invalid HTTP request path")
	}
	path, _, _ := strings.Cut(raw, "?")
	return path, nil
}

func matchEdgeHost(pattern, host string) bool {
	pattern = canonHostname(pattern)
	if pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := strings.TrimPrefix(pattern, "*")
		return strings.HasSuffix(host, suffix) && len(host) > len(suffix)
	}
	return false
}
func edgeList(v any) []map[string]any {
	var rows []map[string]any
	switch l := v.(type) {
	case []any:
		for _, v := range l {
			if m, ok := v.(map[string]any); ok {
				rows = append(rows, m)
			}
		}
	case []map[string]any:
		rows = l
	}
	return rows
}

// TraceEdge follows offline configuration evidence. DNS propagation, TLS handshakes,
// and cache misses require observations from the corresponding data paths.
func TraceEdge(s Snapshot, account, hostname string, path ...string) EdgeTrace {
	host := canonHostname(hostname)
	out := EdgeTrace{Account: account, Hostname: host, Entries: []EdgeEntry{}}
	if len(path) > 0 {
		out.Path = strings.SplitN(path[0], "?", 2)[0]
	}
	if host == "" {
		return out
	}
	if account == "" {
		for _, a := range edgeAccounts(s) {
			scoped := TraceEdge(s, a, hostname, path...)
			out.Entries = append(out.Entries, scoped.Entries...)
			out.Coverage = append(out.Coverage, scoped.Coverage...)
		}
		return out
	}
	index := indexEdges(s)
	for _, cov := range s.Coverage {
		if cov.Account == account && (strings.HasPrefix(cov.Kind, "cdn-") || strings.HasPrefix(cov.Kind, "dcdn-") || strings.HasPrefix(cov.Kind, "esa-")) {
			out.Coverage = append(out.Coverage, cov)
		}
	}
	for _, r := range s.Resources {
		if r.Ref.Account == account && matchesEdgeResource(r, host) {
			out.Entries = append(out.Entries, index.entry(r, host, out.Path))
		}
	}
	slices.SortFunc(out.Entries, func(a, b EdgeEntry) int { return strings.Compare(a.Ref.Key(), b.Ref.Key()) })
	return out
}

type edgeIndex struct {
	graph         analysisRows
	children      map[ResourceRef][]Resource
	incoming      map[ResourceRef][]Relation
	loadBalancers []Resource
}

func edgeAccounts(s Snapshot) []string {
	set := map[string]bool{}
	for _, r := range s.Resources {
		if r.Ref.Account != "" {
			set[r.Ref.Account] = true
		}
	}
	for _, c := range s.Coverage {
		if c.Account != "" {
			set[c.Account] = true
		}
	}
	accounts := make([]string, 0, len(set))
	for a := range set {
		accounts = append(accounts, a)
	}
	slices.Sort(accounts)
	return accounts
}

func indexEdges(s Snapshot) edgeIndex {
	g := indexSnapshot(s)
	children := map[ResourceRef][]Resource{}
	incoming := map[ResourceRef][]Relation{}
	for _, link := range s.Relations {
		incoming[link.To] = append(incoming[link.To], link)
	}
	var lbs []Resource
	for _, r := range s.Resources {
		switch r.Ref.Kind {
		case "alb", "nlb", "clb":
			lbs = append(lbs, r)
		}
		for _, rel := range g.outgoing[r.Ref] {
			if rel.Kind == "belongs-to" {
				children[rel.To] = append(children[rel.To], r)
			}
		}
	}
	return edgeIndex{g, children, incoming, lbs}
}

func matchesEdgeResource(r Resource, host string) bool {
	switch r.Ref.Kind {
	case "cdn-domain", "dcdn-domain", "esa-record":
	default:
		return false
	}
	name := r.Ref.ID
	if r.Ref.Kind == "esa-record" {
		if r.Fields["Proxied"] == false {
			return false
		}
		name = fieldString(r.Fields["RecordName"])
	}
	return matchEdgeHost(name, host)
}

func (i edgeIndex) entry(r Resource, host, path string) EdgeEntry {
	result := EdgeEntry{Ref: r.Ref, Status: r.State, CNAME: fieldString(r.Fields["Cname"]), Limitations: []string{"DNS propagation, actual edge TLS and origin traffic require separate observations."}}
	if r.Ref.Kind == "esa-record" {
		i.esaEntry(&result, r, host, path)
	} else {
		i.cdnEntry(&result, r, path)
	}
	for n, o := range result.Origins {
		for _, lb := range i.loadBalancers {
			if o.Address == "" {
				continue
			}
			if strings.EqualFold(canonHostname(o.Address), canonHostname(fieldString(lb.Fields["DNSName"]))) || o.Address == fieldString(lb.Fields["Address"]) {
				result.Origins[n].LoadBalancers = append(result.Origins[n].LoadBalancers, lb.Ref)
			}
		}
		sortRefs(result.Origins[n].LoadBalancers)
		for _, lb := range result.Origins[n].LoadBalancers {
			result.Origins[n].Listeners = append(result.Origins[n].Listeners, originListeners(i.graph, i.incoming, lb, o.Port)...)
		}
	}
	sortRefs(result.Certificates)
	sortRefs(result.Settings)
	slices.SortFunc(result.Rules, func(a, b EdgeRuleEvidence) int { return strings.Compare(a.Ref.Key(), b.Ref.Key()) })
	return result
}

func (i edgeIndex) esaEntry(result *EdgeEntry, r Resource, host, path string) {
	result.CNAME = fieldString(r.Fields["RecordCname"])
	for _, rel := range i.graph.outgoing[r.Ref] {
		if rel.Kind != "belongs-to" || rel.To.Kind != "esa-site" {
			continue
		}
		for _, entry := range i.children[rel.To] {
			addESASiteEvidence(result, entry, host, path)
		}
	}
	if addr := fieldString(r.Fields["Origin"]); addr != "" {
		result.Origins = append(result.Origins, EdgeOrigin{Address: addr})
	}
	result.Limitations = append(result.Limitations, "Site rules and origin pools may select a different origin for this request.")
}

func addESASiteEvidence(result *EdgeEntry, entry Resource, host, path string) {
	switch entry.Ref.Kind {
	case "esa-origin-rule", "esa-cache-rule":
		result.Settings = append(result.Settings, entry.Ref)
		rule := EdgeRuleEvidence{Ref: entry.Ref, Applicability: esaRuleMatch(entry, host, path), Sequence: fieldString(entry.Fields["Sequence"]), SiteVersion: fieldString(entry.Fields["SiteVersion"])}
		if entry.Ref.Kind == "esa-origin-rule" {
			rule.Origin = &OriginOverride{HTTPHost: fq(entry, "OriginHost"), TLSSNI: fq(entry, "OriginSni"), Scheme: fq(entry, "OriginScheme"), HTTPPort: fq(entry, "OriginHttpPort"), HTTPSPort: fq(entry, "OriginHttpsPort"), DNSRecord: fq(entry, "DnsRecord")}
		}
		result.Rules = append(result.Rules, rule)
	case "esa-certificate":
		for _, n := range append(edgeNames(entry.Fields["SAN"]), fieldString(entry.Fields["CommonName"])) {
			if matchCertHostname(n, host) {
				result.Certificates = append(result.Certificates, entry.Ref)
				break
			}
		}
	}
}

func (i edgeIndex) cdnEntry(result *EdgeEntry, r Resource, path string) {
	settings := map[string]string{}
	uncertain := map[string]bool{}
	for _, entry := range i.children[r.Ref] {
		switch entry.Ref.Kind {
		case "cdn-certificate-binding", "dcdn-certificate-binding":
			result.Certificates = append(result.Certificates, entry.Ref)
		case "cdn-config", "dcdn-config":
			result.Settings = append(result.Settings, entry.Ref)
			addCDNRule(result, entry, path, settings, uncertain)
		}
	}
	for _, name := range []string{"forward_scheme", "set_req_host_header", "https_origin_sni"} {
		if uncertain[name] {
			delete(settings, name)
			result.Limitations = append(result.Limitations, name+" depends on a request condition, deployment state or conflicting configuration.")
		}
	}
	for _, item := range edgeList(r.Fields["Sources"]) {
		result.Origins = append(result.Origins, EdgeOrigin{Address: fieldString(item["Content"]), Port: fieldString(item["Port"]), Priority: fieldString(item["Priority"]), Weight: fieldString(item["Weight"]), Protocol: settings["forward_scheme"], Host: settings["set_req_host_header"], SNI: settings["https_origin_sni"]})
	}
}

func addCDNRule(result *EdgeEntry, entry Resource, path string, settings map[string]string, uncertain map[string]bool) {
	a, _ := entry.Fields["FunctionArgs"].(map[string]any)
	state := entry.State
	if state == "" {
		state = fq(entry, "Status")
	}
	rule := EdgeRuleEvidence{Ref: entry.Ref, Applicability: "matches", DeploymentStatus: state, ConditionID: fq(entry, "ParentId")}
	conditional := rule.ConditionID != "" && rule.ConditionID != "0"
	switch entry.Name {
	case "path_based_ttl_set", "filetype_based_ttl_set":
		rule.Applicability = cdnCacheMatch(entry.Name, a, path)
		rule.Sequence = fieldString(a["weight"])
	case "forward_scheme", "set_req_host_header", "https_origin_sni":
		key := map[string]string{"forward_scheme": "scheme_origin", "set_req_host_header": "domain_name", "https_origin_sni": "https_origin_sni"}[entry.Name]
		value := fieldString(a[key])
		if entry.Name == "forward_scheme" && !strings.EqualFold(fieldString(a["enable"]), "on") {
			value = ""
		}
		if previous, ok := settings[entry.Name]; ok && previous != value {
			uncertain[entry.Name] = true
		}
		if !strings.EqualFold(state, "success") || conditional {
			uncertain[entry.Name] = true
		}
		settings[entry.Name] = value
	default:
		return
	}
	if !strings.EqualFold(state, "success") || conditional && rule.Applicability != "no_match" {
		rule.Applicability = "unknown"
	}
	result.Rules = append(result.Rules, rule)
}
func sortRefs(refs []ResourceRef) {
	slices.SortFunc(refs, func(a, b ResourceRef) int { return strings.Compare(a.Key(), b.Key()) })
}
func edgeNames(v any) []string {
	var ns []string
	switch a := v.(type) {
	case string:
		ns = strings.FieldsFunc(a, func(r rune) bool { return r == ',' || r == ' ' })
	case []string:
		ns = a
	case []any:
		for _, i := range a {
			if n, ok := i.(string); ok {
				ns = append(ns, n)
			}
		}
	}
	return ns
}
func matchCertHostname(pattern, host string) bool {
	p := canonHostname(pattern)
	if !strings.HasPrefix(p, "*.") {
		return p == host
	}
	return strings.Count(p, ".") == strings.Count(host, ".") && matchEdgeHost(p, host)
}

var esaAtom = regexp.MustCompile(`^\(?\s*(http\.host|http\.request\.uri\.path)\s+eq\s+("(?:[^"\\]|\\.)*")\s*\)?$`)

func esaRuleMatch(r Resource, host, path string) string {
	if s := strings.ToLower(fieldString(r.Fields["RuleEnable"])); s == "off" || s == "false" {
		return "disabled"
	}
	expr := strings.TrimSpace(fieldString(r.Fields["Rule"]))
	if strings.EqualFold(fieldString(r.Fields["ConfigType"]), "global") || strings.EqualFold(expr, "true") {
		return "matches"
	}
	m := esaAtom.FindStringSubmatch(expr)
	if len(m) != 3 {
		return "unknown"
	}
	literal, e := strconv.Unquote(m[2])
	if e != nil {
		return "unknown"
	}
	if m[1] == "http.host" {
		if canonHostname(literal) == host {
			return "matches"
		}
		return "no_match"
	}
	if path == "" {
		return "unknown"
	}
	if path == literal {
		return "matches"
	}
	return "no_match"
}
func cdnCacheMatch(feature string, a map[string]any, path string) string {
	if path == "" {
		return "unknown"
	}
	if feature == "path_based_ttl_set" {
		prefix := fieldString(a["path"])
		if prefix == "" || strings.ContainsAny(prefix, "*?") {
			return "unknown"
		}
		if prefix == "/" || path == prefix || strings.HasPrefix(path, strings.TrimSuffix(prefix, "/")+"/") {
			return "matches"
		}
		return "no_match"
	}
	value := fieldString(a["file_type"])
	if value == "" {
		return "unknown"
	}
	for _, ext := range strings.FieldsFunc(value, func(r rune) bool { return r == ';' || r == ',' || r == ' ' }) {
		if ext == "*" {
			return "unknown"
		}
		if strings.HasSuffix(path, "."+strings.TrimPrefix(ext, ".")) {
			return "matches"
		}
	}
	return "no_match"
}
