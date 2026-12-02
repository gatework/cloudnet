package cloudnet

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// rewriteStep only allows substitutions in data values. Provider, account,
// region, product, and action always remain explicit in the reviewed workflow.
func rewriteStep(s WorkflowStep, lookup stepLookup) (WorkflowStep, error) {
	b, err := json.Marshal(s)
	if err != nil {
		return s, err
	}
	var out WorkflowStep
	if err := decodeDocument(b, &out); err != nil {
		return s, err
	}
	if out.Change != nil {
		if err := lookup.change(out.Change, out.Check != nil); err != nil {
			return s, err
		}
	}
	if out.Check != nil {
		if err := lookup.expectation(out.Check, true); err != nil {
			return s, err
		}
	}
	return out, nil
}

type stepLookup func(string) (string, error)

func (lookup stepLookup) stringValue(x string) (string, error) {
	if !strings.HasPrefix(x, "$step.") {
		return x, nil
	}
	parts := strings.Split(x, ".")
	if len(parts) != 3 || !stepIDPattern.MatchString(parts[1]) || parts[2] != "resource_id" {
		return "", fmt.Errorf("invalid output reference %q", x)
	}
	return lookup(parts[1])
}

func (lookup stepLookup) value(v any) (any, error) {
	switch x := v.(type) {
	case string:
		return lookup.stringValue(x)
	case map[string]any:
		for k, val := range x {
			var err error
			x[k], err = lookup.value(val)
			if err != nil {
				return nil, err
			}
		}
	case []any:
		for i, val := range x {
			var err error
			x[i], err = lookup.value(val)
			if err != nil {
				return nil, err
			}
		}
	}
	return v, nil
}

func (lookup stepLookup) ref(r *ResourceRef) error {
	for _, fixed := range []string{r.Provider, r.Partition, r.Account, r.Project, r.Region, r.Zone, r.Kind} {
		if strings.HasPrefix(fixed, "$step.") {
			return errors.New("workflow scope cannot refer to step output")
		}
	}
	v, err := lookup.stringValue(r.ID)
	if err != nil {
		return err
	}
	r.ID = v
	return requireRef(*r)
}

func (lookup stepLookup) expectation(x *Expectation, standalone bool) error {
	if err := lookup.ref(&x.Target); err != nil {
		return err
	}
	if x.Target.ID == "$result" && standalone {
		return errors.New("standalone check requires an explicit target or a prior step's output")
	}
	if x.Absent && x.Field != "" {
		return errors.New("absence check cannot specify a field")
	}
	replaced, err := lookup.value(x.Equals)
	if err != nil {
		return err
	}
	x.Equals = replaced
	value, err := json.Marshal(x.Equals)
	if err != nil {
		return err
	}
	if strings.Contains(strings.ToUpper(string(value)), "PRIVATE KEY-----") {
		return errors.New("workflow expectations cannot contain private keys")
	}
	return nil
}

func (lookup stepLookup) change(c *Change, standalone bool) error {
	if c.Action == "" || strings.HasPrefix(c.Action, "$step.") {
		return errors.New("workflow change requires fixed action")
	}
	if err := lookup.ref(&c.Target); err != nil {
		return err
	}
	if _, err := lookup.value(c.Parameters); err != nil {
		return err
	}
	for i := range c.Locks {
		if err := lookup.ref(&c.Locks[i]); err != nil {
			return err
		}
	}
	for i := range c.Expect {
		if err := lookup.expectation(&c.Expect[i], standalone); err != nil {
			return err
		}
	}
	return nil
}
