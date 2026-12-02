package app

import (
	"errors"
	"fmt"
	"os"

	"github.com/spf13/cobra"

	cn "github.com/gatework/cloudnet"
	"github.com/gatework/cloudnet/providers/aliyun"
)

func readIntentFile(file string, target any) error {
	err := readFile(file, target)
	var pathErr *os.PathError
	if err != nil && !errors.As(err, &pathErr) {
		return fmt.Errorf("%w: %w", errUsage, err)
	}
	return err
}

func (app *application) changes() *cobra.Command {
	g := group("change", "生成、审阅、执行、核验与恢复变更")
	var file string
	readIntent := func() (cn.Change, error) {
		var ch cn.Change
		if file == "" {
			return ch, fmt.Errorf("%w: --file required", errUsage)
		}
		err := readIntentFile(file, &ch)
		return ch, err
	}
	validate := cmd("validate", "离线校验目标、参数和验收条件", 0, func(c *cobra.Command, _ []string) error {
		ch, err := readIntent()
		if err != nil {
			return err
		}
		if err := cn.ValidateChange(ch, aliyun.New(&aliyun.SDK{})); err != nil {
			return fmt.Errorf("%w: %w", errUsage, err)
		}
		return app.output(c, map[string]any{"valid": true, "target": ch.Target, "action": ch.Action})
	})
	validate.Flags().StringVar(&file, "file", "", "变更意图 JSON 或 YAML")
	plan := cmd("plan", "按新鲜云端证据生成固定计划", 0, func(c *cobra.Command, _ []string) error {
		ch, e := readIntent()
		if e != nil {
			return e
		}
		p, e := app.provider(ch.Target.Account)
		if e != nil {
			return e
		}
		if e = app.dbOpen(c.Context()); e != nil {
			return e
		}
		result, e := app.store.Plan(c.Context(), ch, p)
		if e != nil {
			return e
		}
		return app.output(c, result)
	})
	plan.Flags().StringVar(&file, "file", "", "变更意图 JSON 或 YAML")
	g.AddCommand(validate, plan, app.showPlanCmd(), app.applyCmd(), app.historyCmd())

	for _, name := range []string{"verify", "resume", "receipt"} {
		g.AddCommand(app.receiptCmd(name))
	}
	return g
}
func (app *application) showPlanCmd() *cobra.Command {
	show := cmd("show ID", "审阅固定计划和摘要", 1, func(c *cobra.Command, a []string) error {
		if e := app.dbOpen(c.Context()); e != nil {
			return e
		}
		p, e := app.store.GetPlan(c.Context(), a[0])
		if e != nil {
			return e
		}
		return app.output(c, p)
	})

	return show
}

func (app *application) historyCmd() *cobra.Command {
	return cmd("history ID", "查看回执状态迁移记录", 1, func(c *cobra.Command, a []string) error {
		if e := app.dbOpen(c.Context()); e != nil {
			return e
		}
		if _, e := app.store.GetReceipt(c.Context(), a[0]); e != nil {
			return e
		}
		r, e := app.store.ReceiptHistory(c.Context(), a[0])
		if e != nil {
			return e
		}
		return app.output(c, r)
	})
}

func (app *application) receiptCmd(name string) *cobra.Command {
	return cmd(name+" ID", "查询执行或回读其云端结果", 1, func(c *cobra.Command, a []string) error {
		if e := app.dbOpen(c.Context()); e != nil {
			return e
		}
		r, e := app.store.GetReceipt(c.Context(), a[0])
		if e != nil {
			return e
		}
		if name == "receipt" {
			return app.output(c, r)
		}
		pl, e := app.store.GetPlan(c.Context(), r.PlanID)
		if e != nil {
			return e
		}
		p, e := app.provider(pl.Change.Target.Account)
		if e != nil {
			return e
		}
		if name == "verify" {
			r, e = app.store.Verify(c.Context(), r.ID, p)
		} else {
			r, e = app.store.Resume(c.Context(), r.ID, p)
		}
		if r.ID != "" {
			if err := app.output(c, r); err != nil {
				return err
			}
		}
		return e
	})
}

func (app *application) applyCmd() *cobra.Command {
	var confirm string
	apply := cmd("apply ID", "执行与确认摘要匹配的计划", 1, func(c *cobra.Command, a []string) error {
		if confirm == "" {
			return fmt.Errorf("%w: --confirm DIGEST required", errUsage)
		}
		if e := app.dbOpen(c.Context()); e != nil {
			return e
		}
		pl, e := app.store.GetPlan(c.Context(), a[0])
		if e != nil {
			return e
		}
		p, e := app.provider(pl.Change.Target.Account)
		if e != nil {
			return e
		}
		r, e := app.store.Apply(c.Context(), a[0], confirm, p)
		if r.ID != "" {
			if err := app.output(c, r); err != nil {
				return err
			}
		}
		return e
	})
	apply.Flags().StringVar(&confirm, "confirm", "", "已审阅计划的摘要")

	return apply
}
