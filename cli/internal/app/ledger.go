package app

import (
	"fmt"
	"slices"

	"github.com/spf13/cobra"

	cn "github.com/gatework/cloudnet"
)

func (app *application) ledgerScope() func(cn.ResourceRef) bool {
	account := app.account
	if account != "" {
		if profile, err := app.profile(account); err == nil {
			account = profile.Account
		}
	}
	region := app.region
	if region == "global" {
		region = ""
	}
	return func(ref cn.ResourceRef) bool {
		return (account == "" || ref.Account == account) && (app.region == "" || ref.Region == region)
	}
}

func (app *application) ledger() *cobra.Command {
	group := group("ledger", "业务台账、责任归属与对账")
	for _, name := range []string{"list", "reconcile", "export"} {
		group.AddCommand(app.listLedgerCmd(name))
	}
	group.AddCommand(app.showLedgerCmd(), app.ledgerHistoryCmd(), app.ledgerDiffCmd(), app.ledgerImportCmd(), app.assignCmd())
	return group
}

func (app *application) listLedgerCmd(name string) *cobra.Command {
	var service, env, team, kind string
	c := cmd(name, "按业务、团队和产品筛选台账", 0, func(c *cobra.Command, _ []string) error {
		var kinds []string
		if kind != "" {
			kinds = []string{kind}
		}
		if e := app.refresh(c.Context(), kinds); e != nil {
			return e
		}
		if e := app.dbOpen(c.Context()); e != nil {
			return e
		}
		var rows []cn.LedgerRow
		var selectedSnapshot string
		var e error
		if name == "reconcile" {
			rows, e = app.store.Reconcile(c.Context(), app.snapshot)
		} else {
			var view cn.LedgerView
			view, e = app.store.LedgerView(c.Context(), app.snapshot)
			rows, selectedSnapshot = view.Rows, view.SnapshotID
		}
		if e != nil {
			return e
		}
		matchesScope := app.ledgerScope()
		selected := []cn.LedgerRow{}
		for _, r := range rows {
			if !matchesScope(r.Resource.Ref) || !ledgerMatches(r, kind, service, env, team) {
				continue
			}
			selected = append(selected, r)
		}
		if name == "export" {
			if app.format != "json" && !app.jsonOutput {
				return writeLedgerCSV(c.OutOrStdout(), selectedSnapshot, selected)
			}
			return app.output(c, cn.LedgerView{SnapshotID: selectedSnapshot, Rows: selected})
		}
		return app.output(c, selected)
	})
	c.Flags().StringVar(&service, "service", "", "业务系统")
	c.Flags().StringVar(&env, "environment", "", "环境")
	c.Flags().StringVar(&team, "team", "", "责任团队")
	c.Flags().StringVar(&kind, "kind", "", "资源类型")
	return c
}

func (app *application) showLedgerCmd() *cobra.Command {
	return cmd("show REF", "查看实物和登记", 1, func(c *cobra.Command, a []string) error {
		ref, e := parseRef(a[0])
		if e != nil {
			return e
		}
		if !app.ledgerScope()(ref) {
			return fmt.Errorf("%w: resource differs from selected account or region", errUsage)
		}
		if e = app.refresh(c.Context(), nil); e != nil {
			return e
		}
		if e = app.dbOpen(c.Context()); e != nil {
			return e
		}
		detail, e := app.store.LedgerDetail(c.Context(), app.snapshot, ref)
		if e != nil {
			return e
		}
		return app.output(c, detail)
	})
}

func (app *application) ledgerHistoryCmd() *cobra.Command {
	return cmd("history REF", "查看责任登记历史", 1, func(c *cobra.Command, a []string) error {
		ref, e := parseRef(a[0])
		if e != nil {
			return e
		}
		if !app.ledgerScope()(ref) {
			return fmt.Errorf("%w: resource differs from selected account or region", errUsage)
		}
		if e = app.dbOpen(c.Context()); e != nil {
			return e
		}
		r, e := app.store.AssignmentHistoryAt(c.Context(), ref, app.snapshot)
		if e != nil {
			return e
		}
		return app.output(c, r)
	})
}

func (app *application) ledgerDiffCmd() *cobra.Command {
	diff := cmd("diff FROM TO", "比较两个固定快照的云资源、业务登记和覆盖", 2, func(c *cobra.Command, args []string) error {
		if app.snapshot != "" && app.snapshot != args[1] {
			return fmt.Errorf("%w: --snapshot differs from comparison target", errUsage)
		}
		if err := app.dbOpen(c.Context()); err != nil {
			return err
		}
		result, err := app.store.LedgerDiff(c.Context(), args[0], args[1])
		if err != nil {
			return err
		}
		matchesScope := app.ledgerScope()
		result.Changes = slices.DeleteFunc(result.Changes, func(x cn.LedgerChange) bool { return !matchesScope(x.Ref) })
		if err := app.output(c, result); err != nil {
			return err
		}
		if slices.ContainsFunc(result.Changes, func(x cn.LedgerChange) bool { return x.ResourceChange == "unconfirmed" }) {
			return errPartial
		}
		return nil
	})
	return diff
}

func (app *application) ledgerImportCmd() *cobra.Command {
	var file string
	var apply bool
	imp := cmd("import", "预览并按需写入业务归属", 0, func(c *cobra.Command, _ []string) error {
		if file == "" {
			return fmt.Errorf("%w: --file required", errUsage)
		}
		if app.snapshot != "" {
			return fmt.Errorf("%w: imports edit the current registration; omit --snapshot", errUsage)
		}
		patches, e := readAssignments(file)
		if e != nil {
			return e
		}
		matchesScope := app.ledgerScope()
		for _, p := range patches {
			if !matchesScope(p.Ref) {
				return fmt.Errorf("%w: registration %s differs from selected account or region", errUsage, p.Ref.ID)
			}
		}
		if e = app.dbOpen(c.Context()); e != nil {
			return e
		}
		rows, e := app.store.PatchAssignments(c.Context(), patches, apply)
		if e != nil {
			return e
		}
		return app.output(c, map[string]any{"applied": apply, "assignments": rows})
	})
	imp.Flags().StringVar(&file, "file", "", "业务登记 CSV、JSON 或 YAML")
	imp.Flags().BoolVar(&apply, "apply", false, "确认写入本地登记")
	return imp
}

func ledgerMatches(r cn.LedgerRow, kind, service, environment, team string) bool {
	if kind != "" && kind != r.Resource.Ref.Kind {
		return false
	}
	a := r.Assignment
	if a == nil {
		return service == "" && environment == "" && team == ""
	}
	return (service == "" || a.Service == service || slices.Contains(a.Services, service)) && (environment == "" || a.Environment == environment) && (team == "" || a.Team == team)
}
