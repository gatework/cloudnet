package app

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	cn "github.com/gatework/cloudnet"
)

func window(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		i, e := strconv.Atoi(n)
		if e != nil || i < 0 || i > 36500 {
			return 0, fmt.Errorf("%w: invalid day range", errUsage)
		}
		return time.Duration(i) * 24 * time.Hour, nil
	}
	d, e := time.ParseDuration(s)
	if e != nil || d < 0 {
		return 0, fmt.Errorf("%w: invalid duration", errUsage)
	}
	return d, nil
}
func (app *application) queryAccount() string {
	if app.account != "" {
		if profile, err := app.profile(app.account); err == nil {
			return profile.Account
		}
	}
	return app.account
}

func (app *application) checkRefScope(ref cn.ResourceRef) error {
	if !app.ledgerScope()(ref) {
		return fmt.Errorf("%w: --resource conflicts with --account or --region", errUsage)
	}
	return nil
}

func diagnosticCoverage(s cn.Snapshot, within func(cn.ResourceRef) bool, forCertificates bool) []cn.Coverage {
	scopes := []cn.Coverage{}
	for _, c := range s.Coverage {
		if within(cn.ResourceRef{Account: c.Account, Region: c.Region}) && (!forCertificates || cn.HasCertificateExpiry(c.Kind)) {
			scopes = append(scopes, c)
		}
	}
	return scopes
}

func (app *application) diagnosticEvidence(at time.Time, scopes []cn.Coverage) {
	app.freshness.EvaluatedAt = at
	app.freshness.EvaluatedScopes = &scopes
}

func (app *application) addQueries(root *cobra.Command) {
	cert := group("cert", "证书到期与端点核验")
	cert.AddCommand(app.expiringCmd(), app.verifyTLSCmd())
	root.AddCommand(app.impactCmd(), app.pathCmd(), app.checkCmd(), cert, app.edgeCmd(), app.observationCommands())
}

func (app *application) impactCmd() *cobra.Command {
	var resource string
	imp := cmd("impact", "反查依赖及受影响业务", 0, func(c *cobra.Command, _ []string) error {
		ref, e := parseRef(resource)
		if e != nil {
			return e
		}
		if e = app.checkRefScope(ref); e != nil {
			return e
		}
		s, rows, e := app.snapLedger(c.Context())
		if e != nil {
			return e
		}
		impact := cn.Impact(s, ref)
		refs := map[cn.ResourceRef]bool{ref: true}
		for _, i := range impact {
			refs[i.Ref] = true
		}
		var users []cn.Assignment
		for _, r := range rows {
			if refs[r.Resource.Ref] && r.Assignment != nil {
				users = append(users, *r.Assignment)
			}
		}
		if e = app.output(c, map[string]any{"snapshot": s.ID, "dependencies": impact, "business": users, "coverage": s.Coverage}); e != nil {
			return e
		}
		if !slices.ContainsFunc(s.Resources, func(r cn.Resource) bool { return r.Ref == ref }) && len(impact) == 0 {
			return fmt.Errorf("%w: target has no inventory or dependency evidence in snapshot %s", cn.ErrUnverified, s.ID)
		}
		return nil
	})
	imp.Flags().StringVar(&resource, "resource", "", "ACCOUNT/REGION/KIND/ID")

	return imp
}

func (app *application) pathCmd() *cobra.Command {
	var flow cn.Flow
	path := cmd("path", "解释 VPC 去回程及证据缺口", 0, func(c *cobra.Command, _ []string) error {
		if app.region == "global" {
			return fmt.Errorf("%w: a VPC requires a regional scope", errUsage)
		}
		if e := flow.ValidateTuple(); e != nil {
			return fmt.Errorf("%w: %w", errUsage, e)
		}
		s, e := app.snap(c.Context())
		if e != nil {
			return e
		}
		if e := app.resolveSourceVPC(&flow, s); e != nil {
			return e
		}
		r, e := cn.Trace(s, flow)
		if e != nil {
			return e
		}
		if e = app.output(c, r); e != nil {
			return e
		}
		switch r.Verdict {
		case "blocked":
			return errFinding
		case "unknown":
			return cn.ErrUnverified
		}
		return nil
	})
	path.Flags().StringVar(&flow.VPC, "from-vpc", "", "源 VPC ID")
	path.Flags().StringVar(&flow.Source, "from", "", "源 IP")
	path.Flags().StringVar(&flow.Destination, "to", "", "目的 IP")
	path.Flags().StringVar(&flow.Protocol, "protocol", "tcp", "传输协议")
	path.Flags().IntVar(&flow.Port, "port", 0, "目的端口")

	return path
}

func (app *application) checkCmd() *cobra.Command {
	var since string
	check := cmd("check", "基于固定证据执行巡检及逐项销项", 0, func(c *cobra.Command, _ []string) error {
		var baseline cn.Snapshot
		var e error
		if since != "" {
			if e = app.dbOpen(c.Context()); e != nil {
				return e
			}
			baseline, e = app.store.Snapshot(c.Context(), since)
			if e != nil {
				return e
			}
		}
		s, e := app.snap(c.Context())
		if e != nil {
			return e
		}
		scope := app.ledgerScope()
		scopes := diagnosticCoverage(s, scope, false)
		app.diagnosticEvidence(s.At, scopes)
		if since != "" {
			return app.reportComparison(c, baseline, s, scopes, scope)
		}

		f := cn.Check(s)
		f = slices.DeleteFunc(f, func(x cn.Finding) bool { return !scope(x.Ref) })
		if e = app.output(c, f); e != nil {
			return e
		}
		if slices.ContainsFunc(f, func(x cn.Finding) bool { return x.Severity != "unknown" }) {
			return errFinding
		}
		if len(scopes) == 0 {
			return fmt.Errorf("%w: selected scope has no coverage in snapshot %s", cn.ErrUnverified, s.ID)
		}
		if len(f) > 0 {
			return errPartial
		}
		return nil
	})
	check.Flags().StringVar(&since, "since", "", "对照固定的历史快照 ID，区分新增、仍未解决、已解决、证据不足")

	return check
}

func (app *application) expiringCmd() *cobra.Command {
	var within string
	var include bool
	exp := cmd("expiring", "查询到期证书及其使用端点", 0, func(c *cobra.Command, _ []string) error {
		d, e := window(within)
		if e != nil {
			return e
		}
		s, rows, e := app.snapLedger(c.Context())
		if e != nil {
			return e
		}
		at := time.Now().UTC()
		if app.snapshot != "" {
			at = s.At
		}
		r := cn.CertificateExpiry(s, at, d)
		scope := app.ledgerScope()
		scopes := diagnosticCoverage(s, scope, true)
		app.diagnosticEvidence(at, scopes)

		r = slices.DeleteFunc(r, func(f cn.ExpiryFinding) bool {
			return !scope(f.Ref)
		})
		if !include {
			if e = app.output(c, r); e != nil {
				return e
			}
			return certificateCoverage(scopes, r)
		}
		if e = app.output(c, expiryBindings(s, rows, r)); e != nil {
			return e
		}
		return certificateCoverage(scopes, r)
	})
	exp.Flags().StringVar(&within, "within", "30d", "到期窗口，例 30d")
	exp.Flags().BoolVar(&include, "include-bindings", true, "包含已知端点")

	return exp
}

func (app *application) verifyTLSCmd() *cobra.Command {
	var expectedFingerprint, caFile string
	var probe cn.TLSProbe
	tls := cmd("verify", "使用给定 SNI 核验实际 TLS 端点", 0, func(c *cobra.Command, _ []string) error {
		if app.account != "" || app.region != "" {
			return fmt.Errorf("%w: endpoint probes use --address and --sni and have no cloud account or region attribution", errUsage)
		}
		expected, e := cn.NormalizeFingerprint(expectedFingerprint)
		if e != nil {
			return fmt.Errorf("%w: %w", errUsage, e)
		}
		if e = probe.Validate(); e != nil || probe.Port == 0 {
			return fmt.Errorf("%w: invalid --address, --sni or --port", errUsage)
		}
		var bundle []byte
		if caFile != "" {
			f, err := os.Open(caFile)
			if err != nil {
				return err
			}
			defer f.Close()
			bundle, err = io.ReadAll(io.LimitReader(f, (1<<20)+1))
			if err != nil {
				return err
			}
		}
		if e = app.dbOpen(c.Context()); e != nil {
			return e
		}
		var r cn.TLSResult
		if caFile != "" {
			r, e = cn.VerifyTLSWithCA(c.Context(), probe, bundle)
		} else {
			r, e = cn.VerifyTLS(c.Context(), probe)
		}
		if e != nil && r.Failure == "" {
			return fmt.Errorf("%w: %w", errUsage, e)
		}
		return app.reportTLS(c, probe, expected, r)
	})
	tls.Flags().StringVar(&caFile, "ca-file", "", "仅使用此公开 PEM CA 证书包核验证书链，默认使用系统信任库")
	tls.Flags().StringVar(&expectedFingerprint, "expected-sha256", "", "预期叶证书 SHA-256")
	tls.Flags().StringVar(&probe.Address, "address", "", "TLS 目标主机")
	tls.Flags().StringVar(&probe.ServerName, "sni", "", "证书域名")
	tls.Flags().IntVar(&probe.Port, "port", 443, "TLS 端口")

	return tls
}

func (app *application) edgeCmd() *cobra.Command {
	edge := group("edge", "边缘入口和回源分析")
	var domain, reqPath string
	trace := cmd("trace", "查看边缘、回源及证书关系", 0, func(c *cobra.Command, _ []string) error {
		if app.region != "" && app.region != "global" {
			return fmt.Errorf("%w: edge entries are global; use --account to select the domain owner", errUsage)
		}
		host, e := cn.EndpointHostname(domain)
		if e != nil {
			return fmt.Errorf("%w: --domain: %w", errUsage, e)
		}
		publicPath, e := cn.EdgeRequestPath(reqPath)
		if e != nil {
			return fmt.Errorf("%w: --path: %w", errUsage, e)
		}
		s, rows, e := app.snapLedger(c.Context())
		if e != nil {
			return e
		}
		account := app.queryAccount()
		r := cn.TraceEdge(s, account, host, publicPath)
		through := time.Now().UTC()
		if app.snapshot != "" {
			through = s.At
		}
		observations, e := app.store.EdgeObservations(c.Context(), r, through)
		if e != nil {
			return e
		}
		if e = app.output(c, map[string]any{"snapshot": s.ID, "requested_path": r.Path, "trace": r, "business": edgeOwners(r, rows), "observation_index": observations}); e != nil {
			return e
		}
		if len(r.Entries) == 0 {
			return fmt.Errorf("%w: no configured entry for this domain was established in the selected snapshot", cn.ErrUnverified)
		}
		return nil
	})
	trace.Flags().StringVar(&domain, "domain", "", "业务域名")
	trace.Flags().StringVar(&reqPath, "path", "/", "HTTP 请求路径")
	edge.AddCommand(trace)
	app.addEdgeRead(edge)

	return edge
}

type bindingReport struct {
	cn.ExpiryFinding
	Endpoints []cn.ImpactItem `json:"endpoints"`
	Owners    []cn.Assignment `json:"owners,omitempty"`
}

func expiryBindings(s cn.Snapshot, rows []cn.LedgerRow, r []cn.ExpiryFinding) []bindingReport {
	owners := map[cn.ResourceRef]cn.Assignment{}
	for _, row := range rows {
		if row.Assignment != nil {
			owners[row.Resource.Ref] = *row.Assignment
		}
	}
	out := make([]bindingReport, 0, len(r))
	for _, f := range r {
		x := bindingReport{ExpiryFinding: f, Endpoints: cn.Impact(s, f.Ref)}
		if a, ok := owners[f.Ref]; ok {
			x.Owners = append(x.Owners, a)
		}
		for _, ep := range x.Endpoints {
			if a, ok := owners[ep.Ref]; ok {
				x.Owners = append(x.Owners, a)
			}
		}
		out = append(out, x)
	}

	return out
}

func certificateCoverage(scopes []cn.Coverage, r []cn.ExpiryFinding) error {
	if len(scopes) == 0 {
		return fmt.Errorf("%w: no certificate inventory coverage in selected scope", cn.ErrUnverified)
	}
	for _, cov := range scopes {
		if cov.Status != "complete" {
			return fmt.Errorf("%w: %s/%s/%s coverage is %s", cn.ErrUnverified, cov.Account, cov.Region, cov.Kind, cov.Status)
		}
	}
	if slices.ContainsFunc(r, func(f cn.ExpiryFinding) bool { return f.State == "unknown" }) {
		return fmt.Errorf("%w: one or more expiry dates are unavailable", cn.ErrUnverified)
	}
	return nil
}
func (app *application) reportComparison(c *cobra.Command, baseline, s cn.Snapshot, scopes []cn.Coverage, scope func(cn.ResourceRef) bool) error {
	excluded := func(ref cn.ResourceRef) bool { return !scope(ref) }
	result, e := cn.CompareChecks(baseline, s)
	if e != nil {
		return fmt.Errorf("%w: %w", errUsage, e)
	}
	result = slices.DeleteFunc(result, func(x cn.FindingChange) bool {
		if x.After != nil {
			return excluded(x.After.Ref)
		}
		return excluded(x.Before.Ref)
	})
	if e = app.output(c, map[string]any{"since": baseline.ID, "snapshot": s.ID, "findings": result}); e != nil {
		return e
	}
	if slices.ContainsFunc(result, func(x cn.FindingChange) bool { return x.Status == "still_open" || x.Status == "new" }) {
		return errFinding
	}
	if len(scopes) == 0 || len(diagnosticCoverage(baseline, scope, false)) == 0 {
		return fmt.Errorf("%w: selected scope lacks coverage in one or both snapshots", cn.ErrUnverified)
	}
	if slices.ContainsFunc(result, func(x cn.FindingChange) bool { return x.Status == "unverified" }) {
		return errPartial
	}
	return nil

}

func (app *application) resolveSourceVPC(flow *cn.Flow, s cn.Snapshot) error {
	flow.Account = app.queryAccount()
	flow.Region = app.region
	if flow.Region == "" || flow.Account == "" {
		var refs []cn.ResourceRef
		for _, r := range s.Resources {
			ref := r.Ref
			if ref.Kind == "vpc" && ref.ID == flow.VPC && (flow.Account == "" || flow.Account == ref.Account) && (flow.Region == "" || flow.Region == ref.Region) {
				refs = append(refs, ref)
			}
		}
		if len(refs) == 0 {
			return fmt.Errorf("%w: no matching source VPC in this snapshot", cn.ErrUnverified)
		}
		if len(refs) != 1 {
			return fmt.Errorf("%w: select one VPC using --account and --region", errUsage)
		}
		flow.Account = refs[0].Account
		flow.Region = refs[0].Region
	}
	return nil
}
