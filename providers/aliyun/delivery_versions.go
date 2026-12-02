package aliyun

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	cn "github.com/gatework/cloudnet"
)

func versionScope(ref cn.ResourceRef) (int64, int64, error) {
	a, b, ok := strings.Cut(ref.ID, "/")
	site, e1 := strconv.ParseInt(a, 10, 64)
	version, e2 := strconv.ParseInt(b, 10, 32)
	if !ok || e1 != nil || site < 1 || e2 != nil || version < 0 {
		return 0, 0, errors.New("ESA version identity must contain the site and a nonnegative native version")
	}
	return site, version, nil
}
func versionParams(ref cn.ResourceRef) (map[string]any, error) {
	site, version, e := versionScope(ref)
	return map[string]any{"SiteId": site, "SiteVersion": version}, e
}
func configurationFilter(_ cn.ResourceRef, p map[string]any) error {
	if v := p["Rule"]; v != nil && !safeESAExpression(scalar(v)) {
		return errors.New("environment selectors support match-all, host equality, or path equality")
	}
	return nil
}
func esaVersionSpecs(siteSpecs []Spec) []Spec {
	summary := Spec{Kind: "esa-version-management", Product: "esa", Global: true, ParentKind: "esa-site", ParentQuery: numericParent("SiteId"), List: "GetSite", Page: "single", Items: "SiteModel", ID: "SiteId", Name: "SiteName", Fields: deliveryFields("SiteId SiteName VersionManagement")}
	enable := numberTarget(deliveryAction("enable", "ActivateVersionManagement", "task", "SiteId", "", ""))
	createEnv := numberTarget(deliveryAction("create-environment", "CreateEnvironment", "task", "SiteId", "", "EnvironmentName NextEnvironmentName Rule"))
	createEnv.Validate = configurationFilter
	summary.Actions = []Action{enable, createEnv}
	child := func(kind, method, items, id, fields string) Spec {
		return Spec{Kind: kind, Product: "esa", Global: true, ParentKind: summary.Kind, ParentQuery: numericParent("SiteId"), ParentApplies: func(r cn.Resource) bool { return r.Fields["VersionManagement"] == true }, List: method, Items: items, ID: id, Page: "single", Fields: deliveryFields(fields), Project: dependentID}
	}
	v := child("esa-version", "ListVersions", "SiteVersionList", "SiteVersion", "SiteVersion ParentSiteVersion EnvironmentNameList Description ReadOnly Status")
	v.State = "Status"
	act := func(name, method, mode, inputs string) Action {
		a := deliveryAction(name, method, mode, "", "", inputs)
		a.TargetQuery = versionParams
		return a
	}
	clone := act("clone", "CloneVersion", "task", "")
	clone.ResultID = "CloneVersion"
	update := act("update-description", "UpdateVersionDesc", "update", "Description")
	update.Match = deliveryFields("Description")
	v.Actions = []Action{clone, update, act("delete", "DeleteVersion", "delete", "")}
	env := child("esa-environment", "ListEnvironments", "EnvironmentList", "EnvironmentName", "EnvironmentName SiteVersion PreSiteVersion ReadOnly Priority IsDefault")
	env.Name = "EnvironmentName"
	env.Project = func(r *cn.Resource, parent *cn.Resource, raw map[string]any) []cn.Relation {
		dependentID(r, parent, raw)
		if rule := scalar(raw["Rule"]); rule != "" {
			r.Fields["RuleSHA256"] = urlEvidenceKey(rule)
			if safeESAExpression(rule) {
				r.Fields["Rule"] = rule
			}
		}
		if id := scalar(raw["SiteVersion"]); id != "" && parent != nil {
			target := parent.Ref
			target.Kind = "esa-version"
			target.ID += "/" + id
			return []cn.Relation{{From: r.Ref, To: target, Kind: "deploys"}}
		}
		return nil
	}
	envAct := func(name, method, mode, inputs string) Action {
		a := deliveryAction(name, method, mode, "", "", inputs)
		a.TargetQuery = esaTarget("EnvironmentName", false)
		return a
	}
	envFilter := envAct("set-filter", "UpdateEnvironment", "update", "Rule ReadOnly")
	envFilter.Validate = configurationFilter
	envFilter.Match = deliveryFields("Rule ReadOnly")
	stage := envAct("set-version", "UpdateEnvironmentVersion", "task", "SiteVersion")
	env.Actions = []Action{envFilter, stage, envAct("promote", "UpgradeEnvironmentVersion", "task", ""), envAct("rollback", "RollbackEnvironmentVersion", "task", ""), envAct("delete", "DeleteEnvironment", "delete", "")}
	rules := versionConfigurationRules(siteSpecs, &v)
	return append([]Spec{summary, v, env}, rules...)
}

func versionConfigurationRules(siteSpecs []Spec, v *Spec) []Spec {
	var rules []Spec
	for _, base := range siteSpecs {
		if base.Kind != "esa-origin-rule" && base.Kind != "esa-cache-rule" {
			continue
		}
		scoped := base
		scoped.Kind = "esa-version-" + strings.TrimPrefix(base.Kind, "esa-")
		scoped.ParentKind = v.Kind
		scoped.ParentQuery = func(r cn.Resource) map[string]any { q, _ := versionParams(r.Ref); return q }
		scoped.Actions = slices.Clone(base.Actions)
		for i := range scoped.Actions {
			scoped.Actions[i].TargetQuery = versionedConfigTarget
		}
		rules = append(rules, scoped)
		for _, site := range siteSpecs {
			if site.Kind != "esa-site" {
				continue
			}
			for _, a := range site.Actions {
				if a.Name != "create-"+strings.TrimPrefix(base.Kind, "esa-") {
					continue
				}
				a.Inputs = slices.DeleteFunc(slices.Clone(a.Inputs), func(x string) bool { return x == "SiteVersion" })
				a.TargetParam = ""
				a.TargetQuery = versionParams
				v.Actions = append(v.Actions, a)
			}
		}
	}
	return rules
}

func siteState(ctx context.Context, p *Provider, scope cn.ResourceRef) ([]cn.Resource, []cn.Resource, error) {
	parent := cn.Resource{Ref: scope}
	parent.Ref.ID, _, _ = strings.Cut(scope.ID, "/")
	parent.Ref.Kind = "esa-version-management"
	envs, e := childRows(ctx, p, "esa-environment", &parent)
	if e != nil {
		return nil, nil, e
	}
	versions, e := childRows(ctx, p, "esa-version", &parent)
	return envs, versions, e
}
func resourceByID(rows []cn.Resource, id string) *cn.Resource {
	for i := range rows {
		if rows[i].Ref.ID == id {
			return &rows[i]
		}
	}
	return nil
}

// The default environment is production and has the highest rank. Use its actual
// position to establish priority direction, rather than assuming numeric order.
func environmentOrder(rows []cn.Resource) ([]cn.Resource, error) {
	order := slices.Clone(rows)
	priorities := map[int64]bool{}
	prod := ""
	for _, row := range order {
		priority, e := strconv.ParseInt(scalar(row.Fields["Priority"]), 10, 32)
		if e != nil || priorities[priority] {
			return nil, errors.New("ambiguous environment priorities")
		}
		priorities[priority] = true
		if row.Fields["IsDefault"] == true {
			if prod != "" {
				return nil, errors.New("multiple default environments")
			}
			prod = row.Ref.ID
		}
	}
	if prod == "" {
		return nil, errors.New("default production environment unavailable")
	}
	slices.SortFunc(order, func(a, b cn.Resource) int {
		av, _ := strconv.Atoi(scalar(a.Fields["Priority"]))
		bv, _ := strconv.Atoi(scalar(b.Fields["Priority"]))
		return cmp.Compare(av, bv)
	})
	if order[0].Ref.ID == prod {
		slices.Reverse(order)
	}
	if order[len(order)-1].Ref.ID != prod {
		return nil, errors.New("production environment is not at a unique end of the priority order")
	}
	return order, nil
}
func versionExpectation(c cn.Change, ref cn.ResourceRef, id string) bool {
	for _, x := range c.Expect {
		if x.Target == ref && !x.Absent && x.Field == "SiteVersion" && scalar(x.Equals) == id {
			return true
		}
	}
	return false
}
func versionGuard(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource) (guardEvidence, error) {
	if r == nil {
		return guardEvidence{}, nil
	}
	switch r.Ref.Kind {
	case "esa-site", "esa-version-cache-rule", "esa-version-origin-rule":
		return guardVersionedConfiguration(ctx, p, c, r)
	case "esa-version-management":
		if c.Action == "enable" {
			if r.Fields["VersionManagement"] != false {
				return guardEvidence{}, errors.New("ESA version management is enabled or its status is unknown")
			}
			return guardEvidence{}, nil
		}
		if c.Action != "create-environment" {
			return guardEvidence{}, nil
		}
		if r.Fields["VersionManagement"] != true {
			return guardEvidence{}, errors.New("enable version management for this site first")
		}
	case "esa-version":
		return guardSiteVersion(c, r)
	case "esa-environment":
	default:
		return guardEvidence{}, nil
	}
	envs, vs, e := siteState(ctx, p, r.Ref)
	if e != nil {
		return guardEvidence{}, e
	}
	site, _, _ := strings.Cut(r.Ref.ID, "/")
	if c.Action == "create-environment" {
		if resourceByID(envs, site+"/"+scalar(c.Parameters["EnvironmentName"])) != nil || resourceByID(envs, site+"/"+scalar(c.Parameters["NextEnvironmentName"])) == nil {
			return guardEvidence{}, errors.New("environment exists or the chosen insertion point is absent")
		}
		return guardEvidence{envs}, nil
	}
	if c.Action == "delete" || c.Action == "set-filter" {
		if c.Action == "set-filter" {
			current, ok := r.Fields["ReadOnly"].(bool)
			desired, specified := c.Parameters["ReadOnly"].(bool)
			if !ok || !specified || current != desired {
				return guardEvidence{}, errors.New("set-filter requires ReadOnly to match the observed environment")
			}
		}
		if r.Fields["IsDefault"] != false {
			return guardEvidence{}, errors.New("editing or deleting the default environment is unsupported")
		}
		return guardEvidence{}, nil
	}
	return guardEnvironmentDeployment(c, r, envs, vs, site)
}

func guardSiteVersion(c cn.Change, r *cn.Resource) (guardEvidence, error) {
	if strings.HasPrefix(c.Action, "create-") && r.Fields["ReadOnly"] != false {
		return guardEvidence{}, errors.New("version is read-only or its editability is unknown")
	}
	if c.Action == "delete" && (scalar(r.Fields["SiteVersion"]) == "0" || r.Fields["ReadOnly"] == true || len(arrayValues(r.Fields["EnvironmentNameList"])) > 0) {
		return guardEvidence{}, errors.New("base, read-only or deployed versions cannot be retired")
	}
	if r.State != "online" {
		return guardEvidence{}, errors.New("site version is not ready")
	}
	return guardEvidence{}, nil
}

func guardEnvironmentDeployment(c cn.Change, r *cn.Resource, envs []cn.Resource, vs []cn.Resource, site string) (guardEvidence, error) {
	order, e := environmentOrder(envs)
	if e != nil {
		return guardEvidence{}, e
	}
	i := slices.IndexFunc(order, func(row cn.Resource) bool { return row.Ref == r.Ref })
	if i < 0 {
		return guardEvidence{}, errors.New("target environment disappeared")
	}
	var desired string
	switch c.Action {
	case "set-version":
		if i != 0 || r.Fields["IsDefault"] != false {
			return guardEvidence{}, errors.New("select the first test environment to stage a version")
		}
		desired = scalar(c.Parameters["SiteVersion"])
	case "promote":
		if i+1 >= len(order) {
			return guardEvidence{}, errors.New("target is already the production environment")
		}
		desired = scalar(r.Fields["SiteVersion"])
		next := order[i+1]
		if scalar(next.Fields["SiteVersion"]) == desired || !versionExpectation(c, next.Ref, desired) {
			return guardEvidence{}, errors.New("promotion requires the next environment's SiteVersion expectation to equal the source version")
		}
	case "rollback":
		desired = scalar(r.Fields["PreSiteVersion"])
		if desired == "" || desired == "-1" || desired == scalar(r.Fields["SiteVersion"]) || !versionExpectation(c, r.Ref, desired) {
			return guardEvidence{}, errors.New("rollback requires a SiteVersion expectation for this environment's previous deployed version")
		}
	default:
		return guardEvidence{}, nil
	}
	version := resourceByID(vs, site+"/"+desired)
	if version == nil || version.State != "online" {
		return guardEvidence{}, fmt.Errorf("requested ESA version %s is not ready", desired)
	}
	return guardEvidence{[]any{order, version}}, nil
}

func guardVersionedConfiguration(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource) (guardEvidence, error) {
	site := r.Ref.ID
	version := scalar(c.Parameters["SiteVersion"])
	if r.Ref.Kind == "esa-site" {
		if version == "" || (c.Action != "create-origin-rule" && c.Action != "create-cache-rule") {
			return guardEvidence{}, nil
		}
	} else {
		parts := strings.Split(r.Ref.ID, "/")
		if len(parts) != 3 {
			return guardEvidence{}, errors.New("invalid versioned ESA configuration identity")
		}
		site, version = parts[0], parts[1]
	}
	_, versions, e := siteState(ctx, p, r.Ref)
	if e != nil {
		return guardEvidence{}, e
	}
	v := resourceByID(versions, site+"/"+version)
	if v == nil || v.State != "online" || v.Fields["ReadOnly"] != false {
		return guardEvidence{}, errors.New("versioned ESA configuration requires a writable online version")
	}
	return guardEvidence{v}, nil
}

func versionObserved(ctx context.Context, p *Provider, c cn.Change, result cn.CloudResult, r *cn.Resource) (bool, bool, error) {
	switch c.Target.Kind {
	case "esa-version-management":
		return observeVersionManagement(ctx, p, c, r, result)
	case "esa-version":
		return observeVersionChange(ctx, p, c, r, result)
	case "esa-environment":
		return observeEnvironmentChange(ctx, p, c, r, result)
	}
	return false, false, nil
}

func observeVersionManagement(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource, result cn.CloudResult) (bool, bool, error) {
	if c.Action == "enable" {
		return true, r != nil && r.Fields["VersionManagement"] == true, nil
	}
	if c.Action != "create-environment" {
		return false, false, nil
	}
	rows, _, e := siteState(ctx, p, c.Target)
	dest := resourceByID(rows, c.Target.ID+"/"+scalar(c.Parameters["EnvironmentName"]))
	if e != nil || dest == nil {
		return true, false, e
	}
	order, e := environmentOrder(rows)
	if e != nil {
		return true, false, e
	}
	i := slices.IndexFunc(order, func(row cn.Resource) bool { return row.Ref == dest.Ref })
	return true, result.RequestID != "" && dest.Fields["RuleSHA256"] == urlEvidenceKey(scalar(c.Parameters["Rule"])) && i >= 0 && i+1 < len(order) && order[i+1].Name == scalar(c.Parameters["NextEnvironmentName"]), nil
}

func observeVersionChange(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource, result cn.CloudResult) (bool, bool, error) {
	if c.Action == "create-cache-rule" || c.Action == "create-origin-rule" {
		if r == nil || result.ResourceID == "" {
			return true, false, nil
		}
		kind := "esa-version-" + strings.TrimPrefix(c.Action, "create-")
		rows, e := childRows(ctx, p, kind, r)
		if e != nil {
			return true, false, e
		}
		row := resourceByID(rows, r.Ref.ID+"/"+result.ResourceID)
		return true, row != nil && deliveryMatches(row.Fields, c.Parameters), nil
	}
	if c.Action != "clone" {
		return false, false, nil
	}
	site, version, e := versionScope(c.Target)
	if e != nil || result.ResourceID == "" {
		return true, false, e
	}
	_, vs, e := siteState(ctx, p, c.Target)
	row := resourceByID(vs, strconv.FormatInt(site, 10)+"/"+result.ResourceID)
	return true, e == nil && row != nil && row.State == "online" && equivalent(row.Fields["ParentSiteVersion"], version), e
}

func observeEnvironmentChange(ctx context.Context, p *Provider, c cn.Change, r *cn.Resource, result cn.CloudResult) (bool, bool, error) {
	if c.Action != "set-version" && c.Action != "promote" && c.Action != "rollback" {
		return false, false, nil
	}
	if r == nil || result.RequestID == "" {
		return true, false, nil
	}
	rows, vs, e := siteState(ctx, p, c.Target)
	if e != nil {
		return true, false, e
	}
	dest := r.Ref
	desired := scalar(c.Parameters["SiteVersion"])
	if c.Action != "set-version" {
		if c.Action == "promote" {
			order, e := environmentOrder(rows)
			if e != nil {
				return true, false, e
			}
			idx := slices.IndexFunc(order, func(row cn.Resource) bool { return row.Ref == c.Target })
			if idx < 0 || idx+1 >= len(order) {
				return true, false, nil
			}
			dest = order[idx+1].Ref
		}
		desired = ""
		for _, x := range c.Expect {
			if x.Target == dest && x.Field == "SiteVersion" && !x.Absent {
				desired = scalar(x.Equals)
				break
			}
		}
	}
	env := resourceByID(rows, dest.ID)
	site, _, _ := strings.Cut(dest.ID, "/")
	v := resourceByID(vs, site+"/"+desired)
	return true, desired != "" && env != nil && scalar(env.Fields["SiteVersion"]) == desired && v != nil && v.State == "online", nil
}

func versionLocks(c cn.Change) []cn.ResourceRef {
	ref := c.Target
	switch ref.Kind {
	case "esa-version-management", "esa-version", "esa-environment", "esa-version-origin-rule", "esa-version-cache-rule", "esa-origin-rule", "esa-cache-rule":
		ref.ID, _, _ = strings.Cut(ref.ID, "/")
	case "esa-site":
		if c.Action != "create-origin-rule" && c.Action != "create-cache-rule" {
			return nil
		}
	default:
		return nil
	}
	ref.Kind = "esa-site"
	return []cn.ResourceRef{ref}
}

func versionedConfigTarget(ref cn.ResourceRef) (map[string]any, error) {
	parts := strings.Split(ref.ID, "/")
	if len(parts) != 3 {
		return nil, errors.New("versioned rule requires site/version/configuration ID")
	}
	_, _, e := versionScope(cn.ResourceRef{ID: parts[0] + "/" + parts[1]})
	if e != nil {
		return nil, e
	}
	ref.ID = parts[0] + "/" + parts[2]
	return esaTarget("ConfigId", true)(ref)
}
