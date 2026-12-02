package app

import (
	"context"
	"fmt"
	"sync"

	"github.com/spf13/cobra"

	cn "github.com/gatework/cloudnet"
	"github.com/gatework/cloudnet/providers/aliyun"
)

// Each step uses the profile of its own resource owner; a cross-account
// workflow never executes the second account's step using the first role.
type drivers struct {
	app   *application
	mu    sync.Mutex
	cache map[string]*aliyun.Provider
}

func (d *drivers) ValidateChange(c cn.Change) error {
	p, e := d.get(c.Target.Account)
	if e != nil {
		return e
	}
	return p.ValidateChange(c)
}
func (d *drivers) WorkflowOutput(c cn.Change) (string, bool) {
	p, e := d.get(c.Target.Account)
	if e != nil {
		return "", false
	}
	return p.WorkflowOutput(c)
}
func (d *drivers) Preflight(ctx context.Context, c cn.Change) (string, error) {
	p, e := d.get(c.Target.Account)
	if e != nil {
		return "", e
	}
	return p.Preflight(ctx, c)
}
func (d *drivers) LockTargets(c cn.Change) ([]cn.ResourceRef, error) {
	p, e := d.get(c.Target.Account)
	if e != nil {
		return nil, e
	}
	return p.LockTargets(c)
}
func (d *drivers) Execute(ctx context.Context, c cn.Change, token string) (cn.CloudResult, error) {
	p, e := d.get(c.Target.Account)
	if e != nil {
		return cn.CloudResult{}, e
	}
	return p.Execute(ctx, c, token)
}
func (d *drivers) Observe(ctx context.Context, c cn.Change, r cn.CloudResult) (bool, error) {
	p, e := d.get(c.Target.Account)
	if e != nil {
		return false, e
	}
	return p.Observe(ctx, c, r)
}
func (d *drivers) ValidateExpectation(x cn.Expectation) error {
	p, e := d.get(x.Target.Account)
	if e != nil {
		return e
	}
	return p.ValidateExpectation(x)
}
func (d *drivers) CheckExpectation(ctx context.Context, x cn.Expectation) (bool, error) {
	p, e := d.get(x.Target.Account)
	if e != nil {
		return false, e
	}
	return p.CheckExpectation(ctx, x)
}
func (app *application) workflows() *cobra.Command {
	g := group("workflow", "跨资源、跨账号的有序业务变更")
	ds := &drivers{app: app, cache: map[string]*aliyun.Provider{}}
	var file string
	readSteps := func() ([]cn.WorkflowStep, error) {
		if file == "" {
			return nil, fmt.Errorf("%w: --file required", errUsage)
		}
		var w struct {
			Steps []cn.WorkflowStep `json:"steps"`
		}
		err := readIntentFile(file, &w)
		return w.Steps, err
	}
	validate := cmd("validate", "离线校验工作流依赖、请求模型和验收条件", 0, func(c *cobra.Command, _ []string) error {
		steps, e := readSteps()
		if e != nil {
			return e
		}
		if e := cn.ValidateWorkflow(steps, aliyun.New(&aliyun.SDK{})); e != nil {
			return fmt.Errorf("%w: %w", errUsage, e)
		}
		return app.output(c, map[string]any{"valid": true, "step_count": len(steps)})
	})
	validate.Flags().StringVar(&file, "file", "", "工作流 JSON 或 YAML")
	plan := cmd("plan", "预检变更步骤和跨步骤引用", 0, func(c *cobra.Command, _ []string) error {
		steps, e := readSteps()
		if e != nil {
			return e
		}
		if e := app.dbOpen(c.Context()); e != nil {
			return e
		}
		res, e := app.store.PlanWorkflow(c.Context(), steps, ds)
		if e != nil {
			return e
		}
		return app.output(c, res)
	})
	plan.Flags().StringVar(&file, "file", "", "工作流 YAML 文件")
	g.AddCommand(validate, plan)
	app.addWorkflowExecution(g, ds)
	return g
}
func (d *drivers) Review(ctx context.Context, c cn.Change) (string, cn.ChangeReview, error) {
	p, e := d.get(c.Target.Account)
	if e != nil {
		return "", cn.ChangeReview{}, e
	}
	return p.Review(ctx, c)
}

func (d *drivers) get(account string) (*aliyun.Provider, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if p := d.cache[account]; p != nil {
		return p, nil
	}
	p, e := d.app.provider(account)
	if e == nil {
		d.cache[account] = p
	}
	return p, e
}
func (app *application) addWorkflowExecution(g *cobra.Command, ds *drivers) {
	var digest string
	show := cmd("show ID", "查看不可变的工作流及其摘要", 1, func(c *cobra.Command, a []string) error {
		if e := app.dbOpen(c.Context()); e != nil {
			return e
		}
		w, e := app.store.GetWorkflow(c.Context(), a[0])
		if e != nil {
			return e
		}
		return app.output(c, w)
	})
	apply := cmd("apply ID", "执行经审阅的变更流程", 1, func(c *cobra.Command, a []string) error {
		if digest == "" {
			return fmt.Errorf("%w: --confirm DIGEST required", errUsage)
		}
		if e := app.dbOpen(c.Context()); e != nil {
			return e
		}
		r, e := app.store.ApplyWorkflow(c.Context(), a[0], digest, ds)
		if r.WorkflowID != "" {
			if out := app.output(c, r); out != nil {
				return out
			}
		}
		return e
	})
	apply.Flags().StringVar(&digest, "confirm", "", "工作流摘要")
	resume := cmd("resume ID", "核验未决步骤并继续已确认的工作流", 1, func(c *cobra.Command, a []string) error {
		if e := app.dbOpen(c.Context()); e != nil {
			return e
		}
		r, e := app.store.ResumeWorkflow(c.Context(), a[0], ds)
		if r.WorkflowID != "" {
			if out := app.output(c, r); out != nil {
				return out
			}
		}
		return e
	})
	status := cmd("status ID", "查询各步骤的回执和资源标识", 1, func(c *cobra.Command, a []string) error {
		if e := app.dbOpen(c.Context()); e != nil {
			return e
		}
		r, e := app.store.GetWorkflowRun(c.Context(), a[0])
		if e != nil {
			return e
		}
		return app.output(c, r)
	})

	g.AddCommand(show, apply, resume, status)
}
