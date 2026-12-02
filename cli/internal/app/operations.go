package app

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/spf13/cobra"

	cn "github.com/gatework/cloudnet"
)

func (app *application) stateCommands() *cobra.Command {
	g := group("state", "备份和恢复 SQLite 工作区")
	g.AddCommand(cmd("backup FILE", "生成一致性 SQLite 备份", 1, func(c *cobra.Command, a []string) error {
		if e := app.dbOpen(c.Context()); e != nil {
			return e
		}
		if e := app.store.Backup(c.Context(), a[0]); e != nil {
			return e
		}
		return app.output(c, map[string]string{"backup": a[0]})
	}),
		cmd("restore FILE", "恢复到新的 --db 工作区并作废旧计划授权", 1, func(c *cobra.Command, a []string) error {
			if e := cn.Restore(c.Context(), a[0], app.db); e != nil {
				return e
			}
			return app.output(c, map[string]string{"restored": app.db})
		}))
	return g
}
func (app *application) addEdgeRead(edge *cobra.Command) {
	edge.AddCommand(app.metricsCmd(), app.dnsCmd(), app.edgeOwnership())
}

func edgeOwners(trace cn.EdgeTrace, rows []cn.LedgerRow) []cn.Assignment {
	refs := map[cn.ResourceRef]bool{}
	add := func(list []cn.ResourceRef) {
		for _, ref := range list {
			refs[ref] = true
		}
	}
	for _, entry := range trace.Entries {
		refs[entry.Ref] = true
		add(entry.Certificates)
		add(entry.Settings)
		for _, origin := range entry.Origins {
			add(origin.LoadBalancers)
			for _, l := range origin.Listeners {
				refs[l.Ref] = true
				add(l.Certificates)
				add(l.Groups)
				add(l.Rules)
			}
		}
	}
	var out []cn.Assignment
	for _, r := range rows {
		if refs[r.Resource.Ref] && r.Assignment != nil {
			out = append(out, *r.Assignment)
		}
	}
	return out
}
func (app *application) metricsCmd() *cobra.Command {
	var ref, metric, from, to string
	m := cmd("metrics", "查询指定域名或站点的运行指标", 0, func(c *cobra.Command, _ []string) error {
		r, e := parseRef(ref)
		if e != nil {
			return e
		}
		if e = app.checkRefScope(r); e != nil {
			return e
		}
		end := time.Now().UTC().Truncate(time.Minute)
		if to != "" {
			end, e = time.Parse(time.RFC3339, to)
			if e != nil {
				return fmt.Errorf("%w: --end requires RFC3339", errUsage)
			}
		}
		start := end.Add(-time.Hour)
		if from != "" {
			start, e = time.Parse(time.RFC3339, from)
			if e != nil {
				return e
			}
		}
		if !start.Before(end) {
			return fmt.Errorf("%w: --start must precede --end", errUsage)
		}
		if e = app.dbOpen(c.Context()); e != nil {
			return e
		}
		p, e := app.provider(r.Account)
		if e != nil {
			return e
		}
		data, e := p.Metrics(c.Context(), r, metric, start, end)
		if e != nil {
			return e
		}
		return app.reportMetrics(c, data)
	})
	m.Flags().StringVar(&ref, "resource", "", "域名或站点资源引用")
	m.Flags().StringVar(&metric, "metric", "bandwidth", "CDN/DCDN 指标或 ESA 原生指标名")
	m.Flags().StringVar(&from, "start", "", "RFC3339 起始时间")
	m.Flags().StringVar(&to, "end", "", "RFC3339 结束时间")

	return m
}

func (app *application) dnsCmd() *cobra.Command {
	var domain, expected string
	dns := cmd("dns", "从当前解析器核对业务域名 CNAME", 0, func(c *cobra.Command, _ []string) error {
		if app.account != "" || app.region != "" {
			return fmt.Errorf("%w: resolver observations use --domain and have no cloud account or region attribution", errUsage)
		}
		var e error
		domain, e = cn.EndpointHostname(domain)
		if e != nil {
			return fmt.Errorf("%w: --domain: %w", errUsage, e)
		}
		expected, e = cn.EndpointHostname(expected)
		if e != nil {
			return fmt.Errorf("%w: --expected: %w", errUsage, e)
		}
		if e := app.dbOpen(c.Context()); e != nil {
			return e
		}
		ctx, cancel := context.WithTimeout(c.Context(), 10*time.Second)
		defer cancel()
		actual, e := net.DefaultResolver.LookupCNAME(ctx, domain)
		if e != nil {
			return e
		}
		// The canonical answer can lie beyond an intermediate expected CDN record.
		return app.reportDNS(c, domain, expected, actual)
	})
	dns.Flags().StringVar(&domain, "domain", "", "待核验域名")
	dns.Flags().StringVar(&expected, "expected", "", "产品分配的 CNAME")

	return dns
}
