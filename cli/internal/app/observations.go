package app

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	cn "github.com/gatework/cloudnet"
	"github.com/gatework/cloudnet/providers/aliyun"
)

func (app *application) observationCommands() *cobra.Command {
	groupCmd := group("observation", "离线复核已执行的 TLS、DNS 和指标观测")
	open := func(ctx context.Context) error {
		if app.snapshot != "" {
			return fmt.Errorf("%w: runtime observations are independent of configuration snapshots", errUsage)
		}
		return app.dbOpen(ctx)
	}
	var filter cn.ObservationFilter
	var resource string
	list := cmd("list", "按观测时间查看实测记录", 0, func(c *cobra.Command, _ []string) error {
		if filter.Limit < 1 || filter.Limit > 1000 || filter.Offset < 0 || (filter.Kind != "" && filter.Kind != "metrics" && filter.Kind != "dns" && filter.Kind != "tls") {
			return fmt.Errorf("%w: use kind tls, dns or metrics, limit 1..1000 and nonnegative offset", errUsage)
		}
		filter.Account, filter.Region = app.queryAccount(), app.region
		if err := open(c.Context()); err != nil {
			return err
		}
		if resource != "" {
			ref, err := parseRef(resource)
			if err != nil {
				return err
			}
			if err = app.checkRefScope(ref); err != nil {
				return err
			}
			filter.Resource = &ref
		}
		rows, err := app.store.ListObservations(c.Context(), filter)
		if err != nil {
			return err
		}
		return app.output(c, rows)
	})
	list.Flags().StringVar(&filter.Kind, "kind", "", "tls、dns 或 metrics")
	list.Flags().StringVar(&filter.Target, "target", "", "精确匹配 SNI、DNS 域名或云资源 ID")
	list.Flags().StringVar(&resource, "resource", "", "按完整的指标资源引用筛选")
	list.Flags().IntVar(&filter.Limit, "limit", 50, "最多返回的记录数，1–1000")
	list.Flags().IntVar(&filter.Offset, "offset", 0, "跳过最新的记录数")
	show := cmd("show ID", "查看一次实测的目标、时间和公开证据", 1, func(c *cobra.Command, args []string) error {
		if err := open(c.Context()); err != nil {
			return err
		}
		o, err := app.store.GetObservation(c.Context(), args[0])
		if err != nil {
			return err
		}
		if account := app.queryAccount(); account != "" || app.region != "" {
			if o.Resource == nil || !app.ledgerScope()(*o.Resource) {
				return fmt.Errorf("observation has no matching account or region attribution")
			}
		}
		return app.output(c, o)
	})
	groupCmd.AddCommand(list, show)
	return groupCmd
}

func (app *application) reportTLS(c *cobra.Command, probe cn.TLSProbe, expected string, result cn.TLSResult) error {
	ctx := c.Context()
	if ctx.Err() != nil && result.Failure != "" {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		defer cancel()
	}
	o, err := app.store.RecordObservation(ctx, cn.RuntimeObservation{TLS: &cn.TLSObservation{Probe: probe, Result: result, ExpectedSHA256: expected}})
	if err != nil {
		return err
	}
	if err = app.output(c, struct {
		cn.TLSResult
		ID     string `json:"observation_id"`
		Status string `json:"status"`
	}{result, o.ID, o.Status}); err != nil {
		return err
	}
	if result.Failure == cn.TLSCancelled {
		return context.Canceled
	}
	if result.Failure != "" {
		return fmt.Errorf("TLS verification failed (%s)", result.Failure)
	}
	if o.Status == "fingerprint_mismatch" {
		return errors.Join(errFinding, errors.New("leaf certificate fingerprint differs"))
	}
	return nil
}

func (app *application) reportDNS(c *cobra.Command, domain, expected, actual string) error {
	o, err := app.store.RecordObservation(c.Context(), cn.RuntimeObservation{ObservationSummary: cn.ObservationSummary{ObservedAt: time.Now().UTC()}, DNS: &cn.DNSObservation{Name: domain, Expected: expected, CanonicalName: actual}})
	if err != nil {
		return err
	}
	if err = app.output(c, struct {
		cn.DNSObservation
		ID         string    `json:"observation_id"`
		Status     string    `json:"status"`
		ObservedAt time.Time `json:"observed_at"`
	}{*o.DNS, o.ID, o.Status, o.ObservedAt}); err != nil {
		return err
	}
	if o.Status == "unconfirmed" {
		return errors.Join(cn.ErrUnverified, errors.New("canonical name did not establish the expected CNAME"))
	}
	return nil
}

func (app *application) reportMetrics(c *cobra.Command, data aliyun.MetricReport) error {
	evidence := data.PublicEvidence()
	o, err := app.store.RecordObservation(c.Context(), cn.RuntimeObservation{ObservationSummary: cn.ObservationSummary{ObservedAt: time.Now().UTC()}, Metrics: &evidence})
	if err != nil {
		return err
	}
	return app.output(c, struct {
		cn.MetricEvidence
		ID         string    `json:"observation_id"`
		Status     string    `json:"status"`
		ObservedAt time.Time `json:"observed_at"`
	}{evidence, o.ID, o.Status, o.ObservedAt})
}
