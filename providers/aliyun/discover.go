package aliyun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	cn "github.com/gatework/cloudnet"
)

// Provider discovers and operates on Aliyun resources through the product catalog.
type Provider struct {
	// ShareAccount resolves the credential owner for recipient-side certificate verification.
	ShareAccount func(string) (*Provider, error)
	caller       Caller
	specs        []Spec
	byKind       map[string]Spec
}

// New builds a provider for the network and delivery catalogs.
func New(c Caller) *Provider { return newProvider(c, append(networkSpecs(), deliverySpecs()...)) }
func newProvider(c Caller, specs []Spec) *Provider {
	p := &Provider{caller: c, specs: specs, byKind: make(map[string]Spec, len(specs))}
	for _, s := range specs {
		p.byKind[s.Kind] = s
	}
	return p
}

// Capability describes the discovery and change operations exposed for a resource kind.
type Capability = cn.Capability

// ActionInfo describes a supported operation and its readback contract.
type ActionInfo = cn.ActionInfo

var _ cn.Discovery = (*Provider)(nil)
var _ cn.CapabilityCatalog = (*Provider)(nil)
var _ cn.ChangeDriver = (*Provider)(nil)

// Capabilities returns resource kinds and operations supported by the catalog.
func (p *Provider) Capabilities() []Capability {
	out := make([]Capability, 0, len(p.specs))
	for _, s := range p.specs {
		v := Capability{Kind: s.Kind, Product: s.Product, List: s.List, Global: s.Global, Parent: s.ParentKind, ReadAccess: accessFor(s.Product, s.List)}
		for _, a := range s.Actions {
			v.Actions = append(v.Actions, ActionInfo{Evidence: actionEvidence(s.Kind, a.Name), AdditionalReadback: additionalReadbackAPIs(s.Kind, a.Name), Name: a.Name, Method: a.Method, Mode: a.Mode, Inputs: slices.Clone(a.Inputs), Secrets: slices.Clone(a.Secrets), VerifyFields: maps.Clone(a.Match), Access: accessFor(withDefault(a.Product, s.Product), a.Method), TokenParameter: a.TokenParam, ResultIdentifier: a.ResultID})
		}
		out = append(out, v)
	}
	return out
}

// Discover freezes observations and per-scope coverage, including failed reads.
// Requested child kinds automatically include their required parent inventories.
func (p *Provider) Discover(ctx context.Context, account string, regions, kinds []string) (cn.Snapshot, error) {
	return p.discover(ctx, account, regions, regions, kinds, true)
}

// Inventory collects regional infrastructure and CAS repositories independently.
// A region filter on the CLI may exclude all repositories or all workloads.
func (p *Provider) Inventory(ctx context.Context, account string, regions, repositories, kinds []string) (cn.Snapshot, error) {
	return p.discover(ctx, account, regions, repositories, kinds, false)
}

func at(m map[string]any, path string) any {
	if path == "." {
		return m
	}
	if path == "" {
		return nil
	}
	var v any = m
	for k := range strings.SplitSeq(path, ".") {
		x, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = x[k]
	}
	return v
}
func scalar(v any) string {
	switch n := v.(type) {
	case string:
		return n
	case json.Number:
		return n.String()
	case float64:
		return strconv.FormatFloat(n, 'f', -1, 64)
	case int:
		return strconv.Itoa(n)
	case int64:
		return strconv.FormatInt(n, 10)
	case bool:
		return strconv.FormatBool(n)
	}
	return ""
}
func clone(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	maps.Copy(out, m)
	return out
}
func ids(raw map[string]any, path string) string {
	paths := strings.Split(path, ",")
	parts := make([]string, len(paths))
	for i, key := range paths {
		v := scalar(at(raw, strings.TrimSpace(key)))
		if v == "" {
			return ""
		}
		if len(paths) > 1 {
			v = url.QueryEscape(v)
		}
		parts[i] = v
	}
	return strings.Join(parts, "|")
}
func (p *Provider) project(spec Spec, account, region string, parent *cn.Resource, item map[string]any) (cn.Resource, []cn.Relation, error) {
	r := cn.Resource{Ref: cn.ResourceRef{Provider: "aliyun", Account: account, Region: region, Kind: spec.Kind, ID: ids(item, spec.ID)}, Name: scalar(at(item, spec.Name)), State: scalar(at(item, spec.State)), Fields: map[string]any{}}
	for field, path := range spec.Fields {
		if v := at(item, path); v != nil {
			r.Fields[field] = v
		}
	}
	if tags := resourceTags(item); len(tags) > 0 {
		r.Fields["tags"] = tags
	}
	var relations []cn.Relation
	if spec.Project != nil {
		relations = spec.Project(&r, parent, item)
	}
	if r.Ref.ID == "" {
		return r, nil, fmt.Errorf("%s row missing its scoped identity", spec.Kind)
	}
	if parent != nil {
		relations = append(relations, cn.Relation{From: r.Ref, To: parent.Ref, Kind: "belongs-to"})
	}
	for _, l := range spec.Links {
		v := at(item, l.Path)
		vs, ok := v.([]any)
		if !ok {
			vs = []any{v}
		}
		for _, x := range vs {
			if id := scalar(x); id != "" {
				to := r.Ref
				to.Kind = l.Kind
				to.ID = id
				if l.Global {
					to.Region = ""
				}
				relations = append(relations, cn.Relation{From: r.Ref, To: to, Kind: l.Relation})
			}
		}
	}
	for i := range relations {
		relations[i].Source = spec.Product + "." + spec.List
	}
	return r, relations, nil
}

// The generated services use both Tags and Tags.Tag, and Key/Value or TagKey/TagValue.
func resourceTags(item map[string]any) map[string]string {
	for _, path := range []string{"Tags.Tag", "TagSet.Tag", "Tags", "Tag", "TagResources.TagResource"} {
		rows, ok := at(item, path).([]any)
		if !ok {
			continue
		}
		tags := map[string]string{}
		for _, row := range rows {
			tag, ok := row.(map[string]any)
			if !ok {
				continue
			}
			key := withDefault(scalar(tag["Key"]), scalar(tag["TagKey"]))
			if key != "" {
				tags[key] = withDefault(scalar(tag["Value"]), scalar(tag["TagValue"]))
			}
		}
		return tags
	}
	return nil
}
func withDefault(s, d string) string {
	if s != "" {
		return s
	}
	return d
}

type emitObservation func(cn.Resource, []cn.Relation) error

func discoveryParams(s Spec, region string, parent *cn.Resource, v map[string]any) map[string]any {
	params := clone(s.Defaults)
	maps.Copy(params, v)
	if s.RegionParam != "" {
		params[s.RegionParam] = region
	}
	if parent != nil {
		if s.ParentQuery != nil {
			maps.Copy(params, s.ParentQuery(*parent))
		} else if s.ParentParam != "" {
			params[s.ParentParam] = parent.Ref.ID
		}
	}
	return params
}

func pageItems(s Spec, body map[string]any) ([]any, error) {
	var items []any
	val := at(body, s.Items)
	switch x := val.(type) {
	case []any:
		items = x
	case map[string]any:
		items = []any{x}
	case nil:
		total := scalar(at(body, withDefault(s.Total, "TotalCount")))
		if total != "0" {
			return nil, fmt.Errorf("%s response lacks %s collection", s.List, s.Items)
		}
	default:
		return nil, fmt.Errorf("%s returned unexpected collection", s.List)
	}
	return items, nil
}

func (p *Provider) emitPage(s Spec, account, region string, parent *cn.Resource, items []any, seenRows map[cn.ResourceRef]bool, emit emitObservation) error {
	for _, row := range items {
		raw, ok := row.(map[string]any)
		if !ok {
			return fmt.Errorf("%s returned invalid row", s.List)
		}
		r, rels, e := p.project(s, account, region, parent, raw)
		if e != nil {
			return e
		}
		if seenRows[r.Ref] {
			return fmt.Errorf("%s repeated row identity %s within a paginated enumeration", s.List, r.Ref.ID)
		}
		seenRows[r.Ref] = true
		if e = emit(r, rels); e != nil {
			return e
		}
	}
	return nil
}

type inventoryPage struct {
	number int
	count  int
	tokens map[string]bool
}

func (page *inventoryPage) advance(s Spec, body, params map[string]any, rows int) (bool, error) {
	page.count += rows
	switch s.Page {
	case "token":
		next := scalar(at(body, withDefault(s.Next, "NextToken")))
		if next == "" {
			return false, nil
		}
		if page.tokens[next] {
			return false, errors.New("repeated pagination token")
		}
		page.tokens[next] = true
		params[withDefault(s.PageParam, "NextToken")] = next
	case "number":
		total, err := strconv.Atoi(scalar(at(body, withDefault(s.Total, "TotalCount"))))
		if err != nil {
			return false, fmt.Errorf("%s response lacks pagination total", s.List)
		}
		if total < 0 || page.count > total {
			return false, fmt.Errorf("%s inconsistent pagination total", s.List)
		}
		if page.count == total {
			return false, nil
		}
		if rows == 0 {
			return false, errors.New("incomplete numbered pages")
		}
		page.number++
	default:
		return false, nil
	}
	return true, nil
}

func (p *Provider) readVariant(ctx context.Context, s Spec, account, region string, parent *cn.Resource, params map[string]any, emit emitObservation) error {
	page := inventoryPage{number: 1, tokens: map[string]bool{}}
	seenRows := map[cn.ResourceRef]bool{}
	if s.SizeParam != "" {
		if _, ok := params[s.SizeParam]; !ok {
			params[s.SizeParam] = 50
		}
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.Page == "number" {
			params[withDefault(s.PageParam, "PageNumber")] = page.number
		}
		body, err := p.readPage(ctx, s, account, region, params)
		if err != nil {
			return err
		}
		items, err := pageItems(s, body)
		if err != nil {
			return err
		}
		if err := p.emitPage(s, account, region, parent, items, seenRows, emit); err != nil {
			return err
		}
		more, err := page.advance(s, body, params, len(items))
		if err != nil || !more {
			return err
		}
	}
}

func (p *Provider) read(ctx context.Context, s Spec, account, region string, parent *cn.Resource, emit emitObservation) error {
	variants := s.Variants
	if len(variants) == 0 {
		variants = []map[string]any{nil}
	}
	for _, v := range variants {
		if err := p.readVariant(ctx, s, account, region, parent, discoveryParams(s, region, parent, v), emit); err != nil {
			return err
		}
	}
	return nil
}

func (p *Provider) orderedSpecs(kinds []string) ([]Spec, error) {
	if len(kinds) == 0 {
		for _, s := range p.specs {
			kinds = append(kinds, s.Kind)
		}
	}
	done := map[string]bool{}
	visiting := map[string]bool{}
	var ordered []Spec
	var visit func(string) error
	visit = func(k string) error {
		if done[k] {
			return nil
		}
		s, ok := p.byKind[k]
		if !ok {
			return fmt.Errorf("unknown kind %q", k)
		}
		if visiting[k] {
			return fmt.Errorf("catalog cycle at %s", k)
		}
		visiting[k] = true
		if s.ParentKind != "" {
			if err := visit(s.ParentKind); err != nil {
				return err
			}
		}
		done[k] = true
		ordered = append(ordered, s)
		return nil
	}
	for _, k := range kinds {
		if err := visit(k); err != nil {
			return nil, err
		}
	}
	return ordered, nil
}

type inventoryBuilder struct {
	snapshot   cn.Snapshot
	byResource map[cn.ResourceRef]int
	relSeen    map[cn.Relation]bool
}

func (b *inventoryBuilder) emit(r cn.Resource, rels []cn.Relation) error {
	if i, ok := b.byResource[r.Ref]; ok {
		if !reflect.DeepEqual(b.snapshot.Resources[i], r) {
			return fmt.Errorf("conflicting projections for %s %s", r.Ref.Kind, r.Ref.ID)
		}
	} else {
		b.byResource[r.Ref] = len(b.snapshot.Resources)
		b.snapshot.Resources = append(b.snapshot.Resources, r)
	}
	for _, rel := range rels {
		if !b.relSeen[rel] {
			b.snapshot.Relations = append(b.snapshot.Relations, rel)
			b.relSeen[rel] = true
		}
	}
	return nil
}

func (p *Provider) scopedParents(s Spec, region string, snapshot *cn.Snapshot) ([]cn.Resource, []error) {
	var errs []error
	parentRegion := region
	if p.byKind[s.ParentKind].Global {
		parentRegion = ""
	}
	for _, pc := range snapshot.Coverage {
		if pc.Kind == s.ParentKind && pc.Region == parentRegion && pc.Status != "complete" {
			errs = append(errs, errors.New("incomplete parent inventory"))
		}
	}
	var parents []cn.Resource
	for _, par := range snapshot.Resources {
		if par.Ref.Kind == s.ParentKind && par.Ref.Region == parentRegion && (s.ParentApplies == nil || s.ParentApplies(par)) {
			parents = append(parents, par)
		}
	}
	return parents, errs
}

func (p *Provider) readChildren(ctx context.Context, s Spec, account, region string, parents []cn.Resource, emit emitObservation) []error {
	var errs []error
	chunks := make([][]observed, len(parents))
	failures := make([]error, len(parents))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(4, len(parents)) {
		wg.Go(func() {
			for i := range jobs {
				par := parents[i]
				e := p.read(ctx, s, account, region, &par, func(r cn.Resource, rels []cn.Relation) error {
					chunks[i] = append(chunks[i], observed{r, rels})
					return nil
				})
				if e != nil {
					failures[i] = fmt.Errorf("parent %s: %w", par.Ref.ID, e)
				}
			}
		})
	}
	for i := range parents {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	for i, chunk := range chunks {
		if failures[i] != nil {
			errs = append(errs, failures[i])
		}
		for _, row := range chunk {
			if err := emit(row.r, row.rels); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errs
}

func (b *inventoryBuilder) collect(ctx context.Context, p *Provider, s Spec, account, region string) {
	c := cn.Coverage{Provider: "aliyun", Account: account, Region: region, Kind: s.Kind, Status: "complete"}
	var errs []error
	if s.ParentKind == "" {
		if err := p.read(ctx, s, account, region, nil, b.emit); err != nil {
			errs = append(errs, err)
		}
	} else {
		var parents []cn.Resource
		parents, errs = p.scopedParents(s, region, &b.snapshot)
		errs = append(errs, p.readChildren(ctx, s, account, region, parents, b.emit)...)
	}
	if len(errs) > 0 {
		c.Status = coverageStatus(errs[0])
		if slices.ContainsFunc(b.snapshot.Resources, func(r cn.Resource) bool { return r.Ref.Kind == s.Kind && r.Ref.Region == region }) {
			c.Status = "partial"
		}
		c.Detail = errors.Join(errs...).Error()
	}
	b.snapshot.Coverage = append(b.snapshot.Coverage, c)
}

func inventoryScopes(s Spec, regions, repositories []string, requireRegions bool) ([]string, error) {
	scopes := regions
	if s.Product == "cas" {
		scopes = repositories
	}
	if s.Global {
		scopes = []string{""}
	} else if len(scopes) == 0 && requireRegions {
		return nil, errors.New("regional discovery requires regions")
	}
	return scopes, nil
}

func (p *Provider) discover(ctx context.Context, account string, regions, repositories, kinds []string, requireRegions bool) (cn.Snapshot, error) {
	b := inventoryBuilder{snapshot: cn.Snapshot{At: time.Now().UTC()}, byResource: map[cn.ResourceRef]int{}, relSeen: map[cn.Relation]bool{}}
	if p.caller == nil || account == "" {
		return b.snapshot, errors.New("discovery requires a caller and account")
	}
	ordered, err := p.orderedSpecs(kinds)
	if err != nil {
		return b.snapshot, err
	}
	for _, s := range ordered {
		scopes, err := inventoryScopes(s, regions, repositories, requireRegions)
		if err != nil {
			return b.snapshot, err
		}
		for _, region := range scopes {
			b.collect(ctx, p, s, account, region)
			if err := ctx.Err(); err != nil {
				return b.snapshot, err
			}
		}
	}
	return b.snapshot, nil
}

type observed struct {
	r    cn.Resource
	rels []cn.Relation
}

func (p *Provider) readPage(ctx context.Context, s Spec, account, region string, params map[string]any) (map[string]any, error) {
	for attempt := 0; ; attempt++ {
		b, e := p.caller.Call(ctx, s.Product, account, region, s.List, params)
		var cloud CloudError
		if attempt >= 2 || !errors.As(e, &cloud) || !(strings.Contains(strings.ToLower(cloud.Code), "throttl") || cloud.Code == "ServiceUnavailable") {
			return b, e
		}
		timer := time.NewTimer(time.Duration(1<<attempt) * 250 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
