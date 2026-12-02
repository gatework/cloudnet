package cloudnet

import (
	"cmp"
	"slices"
	"strings"
)

// Attribution keeps native tag evidence next to local business ownership.
// A suggestion or conflict never edits the registration or authorizes a cloud operation.
type Attribution struct {
	Field      string `json:"field"`
	Tag        string `json:"tag"`
	Value      string `json:"value"`
	Registered string `json:"registered,omitempty"`
	Status     string `json:"status"`
}

func tagField(k string) string {
	switch strings.ToLower(strings.TrimSpace(k)) {
	case "team", "owner":
		return "team"
	case "service", "application":
		return "service"
	case "env", "environment":
		return "environment"
	case "cost_center", "cost-center", "costcenter":
		return "cost_center"
	}
	return ""
}

func attribute(r Resource, a *Assignment) []Attribution {
	observed := observedTags(r.Fields["tags"])
	var result []Attribution
	options := map[string]map[string]bool{}
	for ev := range observed {
		field := tagField(ev[0])
		if options[field] == nil {
			options[field] = map[string]bool{}
		}
		options[field][ev[1]] = true
	}
	for ev := range observed {
		x := Attribution{Field: tagField(ev[0]), Tag: ev[0], Value: ev[1], Status: "suggested"}
		var matchesService bool
		if a != nil {
			switch x.Field {
			case "team":
				x.Registered = a.Team
			case "service":
				x.Registered = strings.Join(append([]string{a.Service}, a.Services...), ",")
				x.Registered = strings.Trim(x.Registered, ",")
				matchesService = slices.Contains(a.Services, x.Value) || a.Service == x.Value
			case "environment":
				x.Registered = a.Environment
			case "cost_center":
				x.Registered = a.CostCenter
			}
		}
		switch {
		case matchesService || x.Field != "service" && x.Registered != "" && x.Registered == x.Value:
			x.Status = "consistent"
		case x.Registered != "":
			x.Status = "conflict"
		case len(options[x.Field]) > 1:
			x.Status = "ambiguous"
		}
		result = append(result, x)
	}
	slices.SortFunc(result, func(a, b Attribution) int {
		return cmp.Or(strings.Compare(a.Field, b.Field), strings.Compare(a.Tag, b.Tag), strings.Compare(a.Value, b.Value))
	})
	return result
}

func observedTags(tags any) map[[2]string]bool {
	observed := map[[2]string]bool{}
	add := func(k, v string) {
		if tagField(k) != "" && strings.TrimSpace(v) != "" {
			observed[[2]string{k, v}] = true
		}
	}
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]string:
			for k, v := range x {
				add(k, v)
			}
		case map[string]any:
			for _, pair := range [][2]string{{"Key", "Value"}, {"TagKey", "TagValue"}, {"key", "value"}} {
				if k, ok := x[pair[0]].(string); ok {
					add(k, fieldString(x[pair[1]]))
					return
				}
			}
			for k, v := range x {
				if k == "Tag" || k == "Tags" {
					walk(v)
				} else {
					add(k, fieldString(v))
				}
			}
		case []any:
			for _, v := range x {
				walk(v)
			}
		case []map[string]any:
			for _, v := range x {
				walk(v)
			}
		}
	}
	walk(tags)
	return observed
}
