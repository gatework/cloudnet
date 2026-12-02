package aliyun

import (
	"context"
	"fmt"
	"strings"

	cn "github.com/gatework/cloudnet"
)

// Some CDN submissions return several IDs, and multiple URL results may share
// one ID. Verify each returned batch and every requested object independently.
func verifyCache(ctx context.Context, p *Provider, c cn.Change, result cn.CloudResult, r *cn.Resource) (bool, bool, error) {
	if r == nil || result.ResourceID == "" {
		return true, false, nil
	}
	product, _, _ := strings.Cut(r.Ref.Kind, "-")
	kind, contents := cacheTaskContents(c, product)
	expected := map[string]bool{}
	for _, v := range contents {
		expected[urlEvidenceKey(v)] = false
	}
	ids := strings.FieldsFunc(result.ResourceID, func(c rune) bool { return c == ',' || c == ' ' || c == '\n' })
	if len(ids) == 0 {
		return true, false, nil
	}
	verifiedIDs := map[string]bool{}
	for _, id := range ids {
		verifiedIDs[id] = false
	}
	sp := p.byKind[kind]
	visit := func(row cn.Resource, _ []cn.Relation) error { return visitCacheTask(row, r, expected, verifiedIDs) }
	if product == "esa" {
		if e := p.read(ctx, sp, r.Ref.Account, r.Ref.Region, r, visit); e != nil {
			return true, false, e
		}
	} else {
		for _, id := range ids {
			sp.Defaults = map[string]any{"TaskId": id}
			if e := p.read(ctx, sp, r.Ref.Account, r.Ref.Region, r, visit); e != nil {
				return true, false, e
			}
		}
	}
	for _, ok := range verifiedIDs {
		if !ok {
			return true, false, nil
		}
	}
	for _, ok := range expected {
		if !ok {
			return true, false, nil
		}
	}
	return true, true, nil
}

func cacheTaskContents(c cn.Change, product string) (string, []string) {
	kind := product + "-cache-task"
	var contents []string
	if product != "esa" {
		contents = strings.Fields(scalar(c.Parameters["ObjectPath"]))
	} else {
		kind = "esa-" + c.Action + "-task"
		content := c.Parameters["Content"]
		if c.Action == "purge" {
			keys, _ := content.(map[string]any)
			for _, v := range keys {
				content = v
			}
		}
		for _, v := range arrayValues(content) {
			contents = append(contents, scalar(v))
		}
	}

	return kind, contents
}

func visitCacheTask(row cn.Resource, r *cn.Resource, expected, verifiedIDs map[string]bool) error {
	id := scalar(row.Fields["TaskId"])
	if _, ok := verifiedIDs[id]; !ok {
		return nil
	}
	_, suffix, ok := strings.Cut(row.Ref.ID, r.Ref.ID+"/"+id+"/")
	if len(expected) > 0 {
		if !ok {
			return nil
		}
		if _, requested := expected[suffix]; !requested {
			return nil
		}
	}
	switch strings.ToLower(row.State) {
	case "failed", "error":
		return fmt.Errorf("cache task %s failed", id)
	case "complete", "completed", "success":
		verifiedIDs[id] = true
		if len(expected) > 0 {
			expected[suffix] = true
		}
	}
	return nil
}
