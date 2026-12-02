package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	cn "github.com/gatework/cloudnet"
	"github.com/gatework/cloudnet/providers/aliyun"
)

func selectCapabilities(product string, requested []string) ([]cn.Capability, error) {
	var selected []cn.Capability
	found := map[string]bool{}
	productExists := product == ""
	for _, c := range aliyun.New(nil).Capabilities() {
		if product != "" && c.Product != product {
			continue
		}
		productExists = true
		if len(requested) == 0 || slices.Contains(requested, c.Kind) {
			selected = append(selected, c)
			found[c.Kind] = true
		}
	}
	if !productExists {
		return nil, fmt.Errorf("%w: unknown product %q", errUsage, product)
	}
	for _, kind := range requested {
		if !found[kind] {
			return nil, fmt.Errorf("%w: unknown kind %q for the selected products", errUsage, kind)
		}
	}
	return selected, nil
}

func (app *application) capabilities() *cobra.Command {
	var product string
	c := &cobra.Command{Use: "capabilities [KIND [ACTION]]", Short: "按产品查看资源类型、操作、输入字段与回读接口", Args: func(c *cobra.Command, a []string) error {
		if len(a) > 2 {
			return fmt.Errorf("%w: %s", errUsage, c.UseLine())
		}
		return nil
	}, RunE: func(c *cobra.Command, a []string) error {
		var requested []string
		if len(a) > 0 {
			requested = a[:1]
		}
		list, err := selectCapabilities(product, requested)
		if err != nil {
			return err
		}
		if len(a) == 1 {
			return app.output(c, list[0])
		}
		if len(a) == 2 {
			for _, act := range list[0].Actions {
				if act.Name == a[1] {
					return app.output(c, act)
				}
			}
			return fmt.Errorf("%w: unknown action %q for %s", errUsage, a[1], a[0])
		}
		if app.jsonOutput || app.format == "json" {
			return app.output(c, list)
		}
		return writeCapabilityTable(c.OutOrStdout(), list)
	}}
	c.Flags().StringVar(&product, "product", "", "阿里云产品代码，如 vpc、cbn、cloudfw、slb、cdn")
	return c
}

func (app *application) collect(ctx context.Context, product string, kinds []string) (cn.Snapshot, error) {
	var snap cn.Snapshot
	targets, e := app.inventoryTargets(product, kinds)
	if e != nil {
		return snap, e
	}
	if e = app.dbOpen(ctx); e != nil {
		return snap, e
	}
	snap.At = time.Now().UTC()
	for _, t := range targets {
		if err := ctx.Err(); err != nil {
			return snap, err
		}
		provider, err := app.openProvider(t.profile)
		if err != nil {
			provider = aliyun.New(unavailableAccount{errors.New("account credential initialization failed")})
		}
		batch, err := provider.Inventory(ctx, t.profile.Account, t.regions, t.repositories, t.kinds)
		if err != nil {
			return snap, err
		}
		snap.Resources = append(snap.Resources, batch.Resources...)
		snap.Relations = append(snap.Relations, batch.Relations...)
		snap.Coverage = append(snap.Coverage, batch.Coverage...)
	}
	if err := ctx.Err(); err != nil {
		return snap, err
	}
	if len(snap.Coverage) == 0 {
		return snap, errors.New("collection produced no coverage")
	}
	id, err := app.store.SaveSnapshot(ctx, snap)
	snap.ID = id
	return snap, err
}

// Account-local initialization errors are recorded as coverage gaps. The
// remaining accounts in the same snapshot still run to completion.
type unavailableAccount struct{ cause error }

func (u unavailableAccount) Call(context.Context, string, string, string, string, map[string]any) (map[string]any, error) {
	return nil, u.cause
}

func partial(s cn.Snapshot) bool {
	return slices.ContainsFunc(s.Coverage, func(c cn.Coverage) bool { return c.Status != "complete" })
}
func (app *application) syncCmd() *cobra.Command {
	var kinds []string
	var product string
	c := cmd("sync", "采集一个或所有账号并记录逐项覆盖", 0, func(c *cobra.Command, _ []string) error {
		s, e := app.collect(c.Context(), product, kinds)
		if e != nil {
			return e
		}
		if e = app.output(c, map[string]any{"id": s.ID, "resources": len(s.Resources), "coverage": s.Coverage}); e != nil {
			return e
		}
		if partial(s) {
			return errPartial
		}
		return nil
	})
	c.Flags().StringVar(&product, "product", "", "只采集指定产品，如 vpc、slb、cdn")
	c.Flags().StringSliceVar(&kinds, "kind", nil, "采集的资源类型，默认全部")
	return c
}

func writeCapabilityTable(out io.Writer, list []cn.Capability) error {
	w := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "PRODUCT\tKIND\tSCOPE / PARENT\tACTIONS")
	for _, v := range list {
		scope := v.Parent
		if scope == "" {
			scope = "regional"
			if v.Global {
				scope = "global"
			}
		}
		actions := make([]string, 0, len(v.Actions))
		for _, act := range v.Actions {
			actions = append(actions, act.Name)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", v.Product, v.Kind, scope, strings.Join(actions, ", "))
	}
	return w.Flush()
}

type inventoryTarget struct {
	profile                      aliyun.Profile
	regions, repositories, kinds []string
}

func (app *application) inventoryTargets(product string, kinds []string) ([]inventoryTarget, error) {
	catalog, e := selectCapabilities(product, kinds)
	if e != nil {
		return nil, e
	}
	profiles, e := app.profiles()
	if e != nil {
		return nil, e
	}
	var targets []inventoryTarget
	names, e := profileNames(profiles, app.account)
	if e != nil {
		return nil, e
	}
	for _, name := range names {
		p := profiles[name]
		regions, repos := p.Regions, p.CertificateScopes()
		if app.region != "" {
			if app.region != "global" && !slices.Contains(regions, app.region) && !slices.Contains(repos, app.region) {
				continue
			}
			regions = slices.DeleteFunc(slices.Clone(regions), func(r string) bool { return r != app.region })
			repos = slices.DeleteFunc(slices.Clone(repos), func(r string) bool { return r != app.region })
		}
		var applicable []string
		for _, c := range catalog {
			scopes := regions
			if c.Product == "cas" {
				scopes = repos
			}
			if c.Global || (app.region != "global" && len(scopes) > 0) {
				applicable = append(applicable, c.Kind)
			}
		}
		if len(applicable) > 0 {
			targets = append(targets, inventoryTarget{p, regions, repos, applicable})
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("%w: no configured scope matches the selected kinds, account %q and region %q", errUsage, app.account, app.region)
	}

	return targets, nil
}
