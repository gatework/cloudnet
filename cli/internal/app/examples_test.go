package app

import (
	"context"
	"path/filepath"
	"testing"

	cn "github.com/gatework/cloudnet"
	"github.com/gatework/cloudnet/providers/aliyun"
)

// Check dependency ordering, dynamic references, external gates and real generated
// request models in every executable example. Planning here has no cloud transport.
type exampleDriver struct{ *aliyun.Provider }

func (exampleDriver) Preflight(context.Context, cn.Change) (string, error) {
	return "offline-schema-check", nil
}

func TestOperatorWorkflowExamples(t *testing.T) {
	db, e := cn.Open(filepath.Join(t.TempDir(), "state.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	driver := exampleDriver{aliyun.New(&aliyun.SDK{})}
	for _, pattern := range []string{"../../../examples/network/*.json", "../../../examples/delivery/*.yaml"} {
		files, e := filepath.Glob(pattern)
		if e != nil || len(files) == 0 {
			t.Fatalf("example files: %s %v", pattern, e)
		}
		for _, file := range files {
			t.Run(filepath.Base(file), func(t *testing.T) {
				var doc struct {
					Steps []cn.WorkflowStep `json:"steps"`
				}
				if e := readFile(file, &doc); e != nil {
					t.Fatal(e)
				}
				if _, e := db.PlanWorkflow(t.Context(), doc.Steps, driver); e != nil {
					t.Fatal(e)
				}
			})
		}
	}
}
