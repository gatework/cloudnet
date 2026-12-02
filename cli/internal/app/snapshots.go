package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	cn "github.com/gatework/cloudnet"
)

func readSnapshotFile(path string, out *cn.Snapshot) error {
	var doc json.RawMessage
	if err := readFile(path, &doc); err != nil {
		return err
	}
	var h struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(doc, &h); err != nil {
		return err
	}
	if h.Schema != "" {
		if h.Schema != "cloudnet.snapshot.show.v1" {
			return fmt.Errorf("expected cloudnet.snapshot.show.v1, got %q", h.Schema)
		}
		var envelope struct {
			Schema    string          `json:"schema"`
			Generated time.Time       `json:"generated"`
			Result    json.RawMessage `json:"result"`
			Freshness json.RawMessage `json:"freshness"`
		}
		if err := strictDocument(doc, &envelope); err != nil {
			return err
		}
		doc = envelope.Result
	}
	if len(doc) == 0 || string(doc) == "null" {
		return errors.New("expected a snapshot object")
	}
	return strictDocument(doc, out)
}

func (app *application) snapshots() *cobra.Command {
	s := group("snapshot", "固定的采集证据")
	s.AddCommand(cmd("list", "列出历史批次", 0, func(c *cobra.Command, _ []string) error {
		if e := app.dbOpen(c.Context()); e != nil {
			return e
		}
		x, e := app.store.ListSnapshots(c.Context())
		if e != nil {
			return e
		}
		return app.output(c, x)
	}),
		cmd("show ID", "读取固定快照", 1, func(c *cobra.Command, a []string) error {
			if app.snapshot != "" && app.snapshot != a[0] {
				return fmt.Errorf("%w: --snapshot differs from requested ID", errUsage)
			}
			if e := app.dbOpen(c.Context()); e != nil {
				return e
			}
			x, e := app.store.Snapshot(c.Context(), a[0])
			if e != nil {
				return e
			}
			return app.output(c, x)
		}),
		cmd("import FILE", "从脱敏 JSON 或 YAML 导入离线快照", 1, func(c *cobra.Command, a []string) error {
			var snap cn.Snapshot
			if e := readSnapshotFile(a[0], &snap); e != nil {
				return fmt.Errorf("%w: %w", errUsage, e)
			}
			if e := app.dbOpen(c.Context()); e != nil {
				return e
			}
			id, e := app.store.SaveSnapshot(c.Context(), snap)
			if e != nil {
				return e
			}
			return app.output(c, map[string]string{"id": id})
		}))
	return s
}
