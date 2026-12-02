package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	cn "github.com/gatework/cloudnet"
	"github.com/gatework/cloudnet/providers/aliyun"
	netcli "github.com/gatework/netops/cli"
)

type application struct {
	newProvider                                   func(aliyun.Profile) (*aliyun.Provider, error)
	offline, live, partialRead                    bool
	db, config, account, region, snapshot, format string
	jsonOutput                                    bool
	store                                         *cn.Store
	freshness                                     *inventoryFreshness
}
type inventoryFreshness struct {
	EvaluatedAt      time.Time      `json:"evaluated_at,omitzero"`
	EvaluatedScopes  *[]cn.Coverage `json:"evaluated_scopes,omitempty"`
	Source           string         `json:"source"`
	SnapshotID       string         `json:"snapshot_id"`
	ObservedAt       time.Time      `json:"observed_at"`
	IncompleteScopes []cn.Coverage  `json:"incomplete_scopes,omitempty"`
}

var errUsage = errors.New("invalid usage")
var errPartial = errors.New("some inventory scopes are incomplete")
var errFinding = errors.New("inspection found issues")

func readFile(path string, out any) error {
	data, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	d := yaml.NewDecoder(bytes.NewReader(data))
	var input any
	if e = d.Decode(&input); e != nil {
		return e
	}
	var extra any
	if e = d.Decode(&extra); !errors.Is(e, io.EOF) {
		if e == nil {
			return errors.New("expected a single input document")
		}
		return e
	}
	// Keep the exact numeric spelling of JSON values after the YAML reader
	// has checked for duplicate keys and trailing documents.
	b := data
	if !json.Valid(data) {
		b, e = json.Marshal(input)
		if e != nil {
			return e
		}
	}
	return strictDocument(b, out)
}

func strictDocument(b []byte, out any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	dec.DisallowUnknownFields()
	return dec.Decode(out)
}
func (app *application) provider(account string) (*aliyun.Provider, error) {
	if account == "" {
		return nil, fmt.Errorf("%w: cloud operation requires a target account", errUsage)
	}
	p, e := app.profile(account)
	if e != nil {
		return nil, e
	}
	provider, e := app.openProvider(p)
	if e != nil {
		return nil, e
	}
	provider.ShareAccount = app.provider
	return provider, nil
}
func (app *application) openProvider(p aliyun.Profile) (*aliyun.Provider, error) {
	if app.newProvider != nil {
		return app.newProvider(p)
	}
	s, e := aliyun.NewSDK(p)
	if e != nil {
		return nil, e
	}
	return aliyun.New(s), nil
}
func (app *application) dbOpen(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if app.store != nil {
		return nil
	}
	s, err := cn.Open(app.db) //nolint:contextcheck // The released Store.Open API has no context; check cancellation around the bounded SQLite initialization.
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return errors.Join(err, s.Close())
	}
	app.store = s
	return nil
}
func (app *application) output(c *cobra.Command, v any) error {
	if app.jsonOutput || app.format == "json" {
		if app.freshness != nil {
			return netcli.WriteCommandResult(c, v, app.freshness)
		}
		return netcli.WriteCommandResult(c, v, nil)
	}
	if app.format != "" && app.format != "text" {
		return fmt.Errorf("%w: unknown output format %q", errUsage, app.format)
	}
	// Use the same JSON names for readable YAML and machine-readable JSON.
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	var view yaml.Node
	if e = yaml.Unmarshal(b, &view); e != nil {
		return e
	}
	var block func(*yaml.Node)
	block = func(n *yaml.Node) {
		if n.Kind == yaml.MappingNode || n.Kind == yaml.SequenceNode {
			n.Style = 0
		}
		if n.Tag == "!!str" {
			n.Style = 0
		}
		for _, child := range n.Content {
			block(child)
		}
	}
	block(&view)
	enc := yaml.NewEncoder(c.OutOrStdout())
	enc.SetIndent(2)
	if e = enc.Encode(view.Content[0]); e != nil {
		return e
	}
	return enc.Close()
}
func cmd(use, help string, n int, run func(*cobra.Command, []string) error) *cobra.Command {
	return &cobra.Command{Use: use, Short: help, Args: func(c *cobra.Command, args []string) error {
		if e := cobra.ExactArgs(n)(c, args); e != nil {
			return fmt.Errorf("%w: %w", errUsage, e)
		}
		return nil
	}, RunE: run}
}
func group(name, desc string) *cobra.Command {
	return &cobra.Command{Use: name, Short: desc, Args: func(c *cobra.Command, args []string) error {
		if len(args) > 0 {
			return fmt.Errorf("%w: unknown subcommand %q for %s", errUsage, args[0], c.CommandPath())
		}
		return nil
	}, RunE: func(c *cobra.Command, _ []string) error { return c.Help() }}
}

func (app *application) refresh(ctx context.Context, kinds []string) error {
	if !app.live || app.snapshot != "" {
		return nil
	}
	s, err := app.collect(ctx, "", kinds)
	if err != nil {
		return err
	}
	app.snapshot = s.ID
	gaps := []cn.Coverage{}
	for _, scope := range s.Coverage {
		if scope.Status != "complete" {
			gaps = append(gaps, scope)
		}
	}
	app.partialRead = len(gaps) > 0
	app.freshness = &inventoryFreshness{Source: "live", SnapshotID: s.ID, ObservedAt: s.At, IncompleteScopes: gaps}
	return nil
}
func (app *application) snap(ctx context.Context) (cn.Snapshot, error) {
	if e := app.refresh(ctx, nil); e != nil {
		return cn.Snapshot{}, e
	}
	if e := app.dbOpen(ctx); e != nil {
		return cn.Snapshot{}, e
	}
	return app.readSnapshot(ctx, app.snapshot)
}
func (app *application) snapLedger(ctx context.Context) (cn.Snapshot, []cn.LedgerRow, error) {
	if e := app.refresh(ctx, nil); e != nil {
		return cn.Snapshot{}, nil, e
	}
	if e := app.dbOpen(ctx); e != nil {
		return cn.Snapshot{}, nil, e
	}
	view, e := app.store.LedgerView(ctx, app.snapshot)
	if e != nil {
		return cn.Snapshot{}, nil, e
	}
	if view.SnapshotID == "" {
		return cn.Snapshot{}, nil, cn.ErrNotFound
	}
	s, e := app.readSnapshot(ctx, view.SnapshotID)
	return s, view.Rows, e
}

// readSnapshot attaches the observation time from the selected batch, which
// can be older than the date on which this report was generated.
func (app *application) readSnapshot(ctx context.Context, id string) (cn.Snapshot, error) {
	s, err := app.store.Snapshot(ctx, id)
	if err == nil && app.freshness == nil {
		app.freshness = &inventoryFreshness{Source: "snapshot", SnapshotID: s.ID, ObservedAt: s.At}
	}
	return s, err
}

func parseRef(s string) (cn.ResourceRef, error) {
	parts := strings.SplitN(s, "/", 4)
	if len(parts) != 4 || slices.ContainsFunc(parts, func(v string) bool { return strings.TrimSpace(v) == "" }) {
		return cn.ResourceRef{}, fmt.Errorf("%w: reference requires ACCOUNT/REGION/KIND/ID (use global for global scope)", errUsage)
	}
	reg := parts[1]
	if reg == "global" {
		reg = ""
	}
	return cn.ResourceRef{Provider: "aliyun", Account: parts[0], Region: reg, Kind: parts[2], ID: parts[3]}, nil
}

// Run executes a cloudnet command and returns its process exit status.
func Run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	return new(application).run(ctx, args, stdout, stderr)
}
func (app *application) run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	root := app.rootCommand(args, stdout, stderr) //nolint:contextcheck // Construction registers handlers; Cobra supplies their context when ExecuteContext runs.
	defer func() {
		if app.store != nil {
			app.store.Close()
		}
	}()
	err := root.ExecuteContext(ctx)
	if app.partialRead {
		if !app.jsonOutput && app.format != "json" {
			fmt.Fprintf(stderr, "snapshot %s has %d incomplete scope(s); inspect with cloudnet snapshot show %s\n", app.snapshot, len(app.freshness.IncompleteScopes), app.snapshot)
		}
		if err == nil {
			err = errPartial
		}
	}
	if err == nil {
		return 0
	}
	fmt.Fprintln(stderr, err)
	switch {
	case errors.Is(err, context.Canceled):
		return 130
	case errors.Is(err, errUsage):
		return 2
	case errors.Is(err, errFinding):
		return 3
	case errors.Is(err, cn.ErrUnverified):
		return 4
	default:
		return 1
	}
}
func (app *application) rootCommand(args []string, stdout, stderr io.Writer) *cobra.Command {
	home, _ := os.UserHomeDir()
	state := os.Getenv("XDG_STATE_HOME")
	if state == "" {
		state = filepath.Join(home, ".local", "state")
	}
	cfg := os.Getenv("XDG_CONFIG_HOME")
	if cfg == "" {
		cfg = filepath.Join(home, ".config")
	}
	root := group("cloudnet", "云网络业务台账、路径分析与受控变更")
	root.SilenceUsage = true
	root.SilenceErrors = true
	root.Version = netcli.Version()
	root.Example = `  cloudnet capabilities vswitch create
  cloudnet sync --account prod --product vpc
  cloudnet --offline snapshot import examples/offline/snapshot.json
  cloudnet ledger list --service 商城入口 --json`
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	f := root.PersistentFlags()
	f.StringVar(&app.db, "db", filepath.Join(state, "cloudnet", "cloudnet.db"), "SQLite 工作区")
	f.StringVar(&app.config, "config", filepath.Join(cfg, "cloudnet", "accounts.yaml"), "云账号配置")
	f.StringVar(&app.account, "account", "", "账号别名或云账号 ID")
	f.StringVar(&app.region, "region", "", "地域")
	f.StringVar(&app.snapshot, "snapshot", "", "固定快照 ID")
	f.StringVarP(&app.format, "format", "o", "text", "text、json，台账导出支持 csv")
	f.BoolVar(&app.jsonOutput, "json", false, "输出版本化 JSON")
	root.SetFlagErrorFunc(func(_ *cobra.Command, e error) error { return fmt.Errorf("%w: %w", errUsage, e) })
	f.BoolVar(&app.offline, "offline", false, "只读本地证据")
	f.BoolVar(&app.live, "live", false, "查询前刷新所选账号的证据")
	root.PersistentPreRunE = app.validateOptions

	root.AddCommand(app.accounts(), app.capabilities(), app.stateCommands(), app.syncCmd(), app.snapshots(), app.ledger(), app.changes(), app.workflows())
	app.addQueries(root)

	return root
}

func (app *application) validateOptions(c *cobra.Command, _ []string) error {
	name := c.CommandPath()
	for _, flag := range []struct{ name, value string }{{"account", app.account}, {"region", app.region}, {"snapshot", app.snapshot}} {
		if c.Flags().Changed(flag.name) && strings.TrimSpace(flag.value) == "" {
			return fmt.Errorf("%w: --%s requires a value", errUsage, flag.name)
		}
	}
	cachedQuery := slices.Contains([]string{"cloudnet ledger list", "cloudnet ledger reconcile", "cloudnet ledger export", "cloudnet ledger show", "cloudnet path", "cloudnet impact", "cloudnet check", "cloudnet edge trace", "cloudnet cert expiring"}, name)
	if app.live && (app.offline || app.snapshot != "" || !cachedQuery) {
		return fmt.Errorf("%w: --live requires a current inventory query without --offline or --snapshot", errUsage)
	}
	liveAction := slices.Contains([]string{"cloudnet sync", "cloudnet account check", "cloudnet cert verify", "cloudnet edge metrics", "cloudnet edge dns", "cloudnet change plan", "cloudnet change apply", "cloudnet change verify", "cloudnet change resume", "cloudnet workflow plan", "cloudnet workflow apply", "cloudnet workflow resume"}, name)
	if liveAction && (app.offline || app.snapshot != "") {
		return fmt.Errorf("%w: this action requires live evidence", errUsage)
	}

	if app.jsonOutput && c.Flags().Changed("format") && app.format != "json" {
		return fmt.Errorf("%w: incompatible --json and --format", errUsage)
	}
	if app.format != "json" && app.format != "text" && !(app.format == "csv" && c.CommandPath() == "cloudnet ledger export") {
		return fmt.Errorf("%w: unsupported format", errUsage)
	}
	return app.validateScopeOptions(c)
}

func (app *application) validateScopeOptions(c *cobra.Command) error {
	name := c.CommandPath()
	embeddedScope := c.Parent() != nil && (c.Parent().Name() == "change" || c.Parent().Name() == "workflow") ||
		slices.Contains([]string{"cloudnet snapshot import", "cloudnet state restore", "cloudnet state backup"}, name)
	// Snapshot files are complete account-spanning evidence. Accepting a
	// scope selector on these commands would return other accounts' data.
	if name == "cloudnet snapshot list" || name == "cloudnet snapshot show" {
		for _, flag := range []string{"account", "region"} {
			if c.Flags().Changed(flag) {
				return fmt.Errorf("%w: %s reads complete snapshots and does not accept --%s", errUsage, name, flag)
			}
		}
	}
	if app.snapshot != "" && name == "cloudnet snapshot list" {
		return fmt.Errorf("%w: use snapshot show ID to inspect one batch", errUsage)
	}
	if embeddedScope {
		for _, flag := range []string{"account", "region", "snapshot"} {
			if c.Flags().Changed(flag) {
				return fmt.Errorf("%w: %s uses its input or saved target to determine scope and does not accept --%s", errUsage, name, flag)
			}
		}
	}
	return nil

}
