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

type Provider struct {
	// ShareAccount resolves the credential owner for recipient-side certificate verification.
	ShareAccount func(string) (*Provider, error)
	caller       Caller
	specs        []Spec
	byKind       map[string]Spec
}

func New(c Caller) *Provider { return newProvider(c, append(networkSpecs(), deliverySpecs()...)) }
func newProvider(c Caller, specs []Spec) *Provider {
	p := &Provider{caller: c, specs: specs, byKind: make(map[string]Spec, len(specs))}
	for _, s := range specs {
		p.byKind[s.Kind] = s
	}
	return p
}

type Capability = cn.Capability
type ActionInfo = cn.ActionInfo

var _ cn.Discovery = (*Provider)(nil)
var _ cn.CapabilityCatalog = (*Provider)(nil)
var _ cn.ChangeDriver = (*Provider)(nil)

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
func at(m map[string]any, path string) any {
	if path == "." {
		return m
	}
	if path == "" {
		return nil
	}
	var v any = m
	for _, k := range strings.Split(path, ".") {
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
	for k, v := range m {
		out[k] = v
	}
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
func (p *Provider) read(ctx context.Context, s Spec, account, region string, parent *cn.Resource, emit func(cn.Resource, []cn.Relation) error) error {
	variants := s.Variants
	if len(variants) == 0 {
		variants = []map[string]any{nil}
	}
	for _, v := range variants {
		params := clone(s.Defaults)
		for k, x := range v {
			params[k] = x
		}
		if s.RegionParam != "" {
			params[s.RegionParam] = region
		}
		if parent != nil {
			if s.ParentQuery != nil {
				for k, x := range s.ParentQuery(*parent) {
					params[k] = x
				}
			} else if s.ParentParam != "" {
				params[s.ParentParam] = parent.Ref.ID
			}
		}
		seen := map[string]bool{}
		seenRows := map[cn.ResourceRef]bool{}
		page := 1
		count := 0
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			if s.Page == "number" {
				params[withDefault(s.PageParam, "PageNumber")] = page
			}
			if s.SizeParam != "" {
				if _, ok := params[s.SizeParam]; !ok {
					params[s.SizeParam] = 50
				}
			}
			body, err := p.readPage(ctx, s, account, region, params)
			if err != nil {
				return err
			}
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
					return fmt.Errorf("%s response lacks %s collection", s.List, s.Items)
				}
			default:
				return fmt.Errorf("%s returned unexpected collection", s.List)
			}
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
			count += len(items)
			switch s.Page {
			case "token":
				next := scalar(at(body, withDefault(s.Next, "NextToken")))
				if next == "" {
					break
				}
				if seen[next] {
					return errors.New("repeated pagination token")
				}
				seen[next] = true
				params[withDefault(s.PageParam, "NextToken")] = next
				continue
			case "number":
				total, err := strconv.Atoi(scalar(at(body, withDefault(s.Total, "TotalCount"))))
				if err != nil {
					return fmt.Errorf("%s response lacks pagination total", s.List)
				}
				if total < 0 || count > total {
					return fmt.Errorf("%s inconsistent pagination total", s.List)
				}
				if count == total {
					break
				}
				if len(items) == 0 {
					return errors.New("incomplete numbered pages")
				}
				page++
				continue
			}
			break
		}
	}
	return nil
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

func (p *Provider) discover(ctx context.Context, account string, regions, repositories, kinds []string, requireRegions bool) (cn.Snapshot, error) {
	snap := cn.Snapshot{At: time.Now().UTC()}
	if p.caller == nil || account == "" {
		return snap, errors.New("discovery requires a caller and account")
	}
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
			return snap, err
		}
	}
	byResource := map[cn.ResourceRef]int{}
	relSeen := map[cn.Relation]bool{}
	emit := func(r cn.Resource, rels []cn.Relation) error {
		if i, ok := byResource[r.Ref]; ok {
			if !reflect.DeepEqual(snap.Resources[i], r) {
				return fmt.Errorf("conflicting projections for %s %s", r.Ref.Kind, r.Ref.ID)
			}
		} else {
			byResource[r.Ref] = len(snap.Resources)
			snap.Resources = append(snap.Resources, r)
		}
		for _, rel := range rels {
			if !relSeen[rel] {
				snap.Relations = append(snap.Relations, rel)
				relSeen[rel] = true
			}
		}
		return nil
	}
	for _, s := range ordered {
		scopes := regions
		if s.Product == "cas" {
			scopes = repositories
		}
		if s.Global {
			scopes = []string{""}
		} else if len(scopes) == 0 && requireRegions {
			return snap, errors.New("regional discovery requires regions")
		}
		for _, region := range scopes {
			c := cn.Coverage{Provider: "aliyun", Account: account, Region: region, Kind: s.Kind, Status: "complete"}
			var errs []error
			if s.ParentKind == "" {
				if e := p.read(ctx, s, account, region, nil, emit); e != nil {
					errs = append(errs, e)
				}
			} else {
				parentRegion := region
				if p.byKind[s.ParentKind].Global {
					parentRegion = ""
				}
				for _, pc := range snap.Coverage {
					if pc.Kind == s.ParentKind && pc.Region == parentRegion && pc.Status != "complete" {
						errs = append(errs, errors.New("incomplete parent inventory"))
					}
				}
				var parents []cn.Resource
				for _, par := range snap.Resources {
					if par.Ref.Kind == s.ParentKind && par.Ref.Region == parentRegion && (s.ParentApplies == nil || s.ParentApplies(par)) {
						parents = append(parents, par)
					}
				}
				chunks := make([][]observed, len(parents))
				failures := make([]error, len(parents))
				jobs := make(chan int)
				var wg sync.WaitGroup
				for range min(4, len(parents)) {
					wg.Add(1)
					go func() {
						defer wg.Done()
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
					}()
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
			}
			if len(errs) > 0 {
				c.Status = coverageStatus(errs[0])
				if slices.ContainsFunc(snap.Resources, func(r cn.Resource) bool { return r.Ref.Kind == s.Kind && r.Ref.Region == region }) {
					c.Status = "partial"
				}
				c.Detail = errors.Join(errs...).Error()
			}
			snap.Coverage = append(snap.Coverage, c)
			if e := ctx.Err(); e != nil {
				return snap, e
			}
		}
	}
	return snap, nil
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
