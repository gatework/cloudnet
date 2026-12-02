package aliyun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	cn "github.com/gatework/cloudnet"
)

var envRef = regexp.MustCompile(`^env:[A-Za-z_][A-Za-z0-9_]*$`)

func publicValue(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, v := range x {
			switch strings.ToLower(k) {
			case "privatekey", "sslpri", "signprivatekey", "encryptprivatekey", "accesskeysecret", "securitytoken", "password":
				if !envRef.MatchString(scalar(v)) {
					return false
				}
			}
			if !publicValue(v) {
				return false
			}
		}
	case []any:
		for _, v := range x {
			if !publicValue(v) {
				return false
			}
		}
	case string:
		return !(strings.Contains(x, "-----BEGIN ") && strings.Contains(x, "PRIVATE KEY-----"))
	}
	return true
}

// Aliyun resource identities in this adapter are scoped by account and region.
func validNamespace(r cn.ResourceRef) bool {
	return r.Partition == "" && r.Project == "" && r.Zone == ""
}

func (p *Provider) action(c cn.Change) (Spec, Action, error) {
	r := c.Target
	s, ok := p.byKind[r.Kind]
	if !ok || !validNamespace(r) || r.Provider != "aliyun" || r.Account == "" || r.ID == "" || s.Global != (r.Region == "") {
		return Spec{}, Action{}, errors.New("invalid target kind, provider, identity or scope")
	}
	for _, a := range s.Actions {
		if a.Name != c.Action {
			continue
		}
		if a.Product != "" {
			s.Product = a.Product
		}
		return s, a, p.validateAction(c, a)
	}
	return s, Action{}, fmt.Errorf("%s does not support %s", s.Kind, c.Action)
}

func (p *Provider) validateAction(c cn.Change, a Action) error {
	r := c.Target
	for k, v := range c.Parameters {
		switch {
		case slices.Contains(a.Secrets, k):
			if !envRef.MatchString(scalar(v)) {
				return fmt.Errorf("%s requires an env:NAME reference", k)
			}
		case !slices.Contains(a.Inputs, k):
			return fmt.Errorf("unsupported %s input %s", a.Method, k)
		case !publicValue(v):
			return errors.New("inline credentials and private key material are prohibited")
		}
	}
	if a.Validate != nil {
		if err := a.Validate(r, c.Parameters); err != nil {
			return err
		}
	}
	for _, x := range c.Expect {
		if x.Target.Account != r.Account {
			return errors.New("verification target must be scoped to this account")
		}
		if err := p.ValidateExpectation(x); err != nil {
			return err
		}
		if x.Target.ID == "$result" && a.ResultID == "" && a.Mode != "create" && a.Mode != "update" {
			return errors.New("action has no resource output for $result")
		}
	}
	return nil
}

// WorkflowOutput describes the verified resource identifier of a command. An
// empty identifier with ok=true denotes an ID supplied by the cloud response.
func (p *Provider) WorkflowOutput(c cn.Change) (id string, ok bool) {
	for _, action := range p.byKind[c.Target.Kind].Actions {
		if action.Name == c.Action {
			return actionOutput(c, action)
		}
	}
	return "", false
}

func actionOutput(c cn.Change, a Action) (string, bool) {
	if a.ResultID != "" {
		return "", true
	}
	if a.Mode == "update" || a.Mode == "create" {
		return c.Target.ID, true
	}
	return "", false
}

func (p *Provider) lookup(ctx context.Context, r cn.ResourceRef) (*cn.Resource, bool, error) {
	snap, e := p.Discover(ctx, r.Account, []string{r.Region}, []string{r.Kind})
	if e != nil {
		return nil, false, e
	}
	for _, cov := range snap.Coverage {
		if cov.Status != "complete" {
			return nil, false, fmt.Errorf("cannot establish %s state: %s %s", cov.Kind, cov.Status, cov.Detail)
		}
	}
	for i := range snap.Resources {
		if snap.Resources[i].Ref == r {
			return &snap.Resources[i], true, nil
		}
	}
	return nil, false, nil
}

// LockTargets returns additional collection and parent identities touched by a change.
func (p *Provider) LockTargets(c cn.Change) ([]cn.ResourceRef, error) {
	s, a, e := p.action(c)
	if e != nil {
		return nil, e
	}
	var locks []cn.ResourceRef
	// All creations in a collection compete for provider-chosen identities and quotas.
	if a.Mode == "create" {
		r := c.Target
		r.ID = "@collection"
		locks = append(locks, r)
	}
	if s.ParentKind != "" && s.ParentParam != "" {
		if id := scalar(c.Parameters[s.ParentParam]); id != "" {
			r := c.Target
			r.Kind = s.ParentKind
			r.ID = id
			if p.byKind[r.Kind].Global {
				r.Region = ""
			}
			locks = append(locks, r)
		}
	}
	locks = append(locks, networkLocks(c)...)
	locks = append(locks, versionLocks(c)...)
	return locks, nil
}
func requestParameters(c cn.Change, a Action, token string, resolve bool) (map[string]any, error) {
	m := clone(c.Parameters)
	if a.TargetQuery != nil {
		v, e := a.TargetQuery(c.Target)
		if e != nil {
			return nil, e
		}
		maps.Copy(m, v)
	} else if a.TargetParam != "" {
		m[a.TargetParam] = c.Target.ID
	}
	if a.RegionParam != "" {
		m[a.RegionParam] = c.Target.Region
	}
	if a.TokenParam != "" && token != "" {
		m[a.TokenParam] = token
	}
	for _, k := range a.Secrets {
		if raw, ok := m[k]; ok && resolve {
			v, ok := os.LookupEnv(strings.TrimPrefix(scalar(raw), "env:"))
			if !ok || v == "" {
				return nil, fmt.Errorf("missing secret reference for %s", k)
			}
			m[k] = v
		}
	}
	return m, nil
}

// Every caller enforces the product's mandatory parameters. A concrete SDK or
// transport can additionally validate its generated types and request shape.
func (p *Provider) validateRequest(product, method string, params map[string]any) error {
	if err := requiredParameters(product, method, params); err != nil {
		return err
	}
	if validator, ok := p.caller.(interface {
		Validate(product, method string, params map[string]any) error
	}); ok {
		return validator.Validate(product, method, params)
	}
	return nil
}

// Preflight computes the precondition digest used to guard submission.
func (p *Provider) Preflight(ctx context.Context, c cn.Change) (string, error) {
	digest, _, e := p.Review(ctx, c)
	return digest, e
}
func (p *Provider) review(ctx context.Context, c cn.Change) (string, cn.ChangeReview, error) {
	var review cn.ChangeReview
	s, a, e := p.action(c)
	if e != nil {
		return "", review, e
	}
	params, e := requestParameters(c, a, "", false)
	if e != nil {
		return "", review, e
	}
	if e := p.validateRequest(s.Product, a.Method, params); e != nil {
		return "", review, e
	}
	r, found, e := p.lookup(ctx, c.Target)
	if e != nil {
		return "", review, e
	}
	if a.Mode == "create" && found {
		return "", review, errors.New("create target already exists")
	}
	if a.Mode != "create" && !found {
		return "", review, errors.New("target is absent")
	}
	guard, e := networkGuard(ctx, p, c, s, a, r)
	if e != nil {
		return "", review, e
	}
	deliveryEvidence, e := deliveryGuard(ctx, p, c, s, a, r)
	if e != nil {
		return "", review, e
	}
	secrets, e := reviewSecrets(c, a)
	if e != nil {
		return "", review, e
	}
	var principal string
	if v, ok := p.caller.(interface{ VerifiedPrincipal() string }); ok {
		principal = v.VerifiedPrincipal()
	}
	b, e := json.Marshal([]any{r, guard.value, deliveryEvidence.value, secrets, principal})
	if e != nil {
		return "", review, e
	}
	h := sha256.Sum256(b)
	review = p.describeReview(principal, s, a)
	if guard.value != nil || deliveryEvidence.value != nil {
		review.GuardEvidence = []any{guard.value, deliveryEvidence.value}
	}
	var keys []string
	for k := range c.Parameters {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		x := cn.FieldChange{Parameter: k, Desired: c.Parameters[k]}
		if r != nil && a.Match[k] != "" {
			x.Current = field(r, a.Match[k])
			x.KnownCurrent = x.Current != nil
		}
		review.Differences = append(review.Differences, x)
	}
	return hex.EncodeToString(h[:]), review, nil
}
func (p *Provider) describeReview(principal string, s Spec, a Action) cn.ChangeReview {
	cacheTask := a.Name == "refresh" || a.Name == "purge" || a.Name == "preload"
	irreversible := a.Mode == "delete" || a.Name == "revoke" || cacheTask
	billable := a.Mode == "create" || cacheTask || a.Name == "request" || strings.Contains(a.Method, "Bandwidth") || a.Method == "ApplyCertificate" || a.Method == "RenewCertificateOrderForPackageRequest"
	recovery := "复核实际配置。需要回切时，按变更前的证据生成新的恢复计划。"
	switch {
	case a.Mode == "delete":
		recovery = "删除被确认后，恢复需要重新创建对象、重建绑定并核验业务。"
	case a.Name == "revoke":
		recovery = "吊销完成后需重新签发和部署证书，再核验每个使用端点。"
	case cacheTask:
		recovery = "缓存任务一经提交无法撤回；按任务标识逐项核验，并观察回源流量。"
	case a.Mode == "create":
		recovery = "取得实际标识并验证后，可另行审阅资源释放计划；释放前先核查引用及费用。"
	}
	return cn.ChangeReview{Principal: principal, Product: s.Product, Method: a.Method, Mode: a.Mode, PotentiallyBillable: billable, Irreversible: irreversible,
		Recovery: recovery, NativeReadback: p.byKind[s.Kind].List, TokenParameter: a.TokenParam, ResultIdentifier: a.ResultID}

}

func reviewSecrets(c cn.Change, a Action) (map[string]string, error) {
	secrets := map[string]string{}
	for _, key := range a.Secrets {
		if ref := scalar(c.Parameters[key]); ref != "" {
			v, ok := os.LookupEnv(strings.TrimPrefix(ref, "env:"))
			if !ok || v == "" {
				return nil, fmt.Errorf("missing secret reference for %s", key)
			}
			h := sha256.Sum256([]byte(v))
			secrets[key] = hex.EncodeToString(h[:])
		}
	}
	return secrets, nil
}

// Execute submits a previously reviewed change and returns its cloud receipt.
func (p *Provider) Execute(ctx context.Context, c cn.Change, token string) (cn.CloudResult, error) {
	s, a, e := p.action(c)
	if e != nil {
		return cn.CloudResult{}, errors.Join(cn.ErrNotSubmitted, e)
	}
	if e := validateImport(c); e != nil {
		return cn.CloudResult{}, errors.Join(cn.ErrNotSubmitted, e)
	}
	m, e := requestParameters(c, a, token, true)
	if e != nil {
		return cn.CloudResult{}, errors.Join(cn.ErrNotSubmitted, e)
	}
	if e := p.validateRequest(s.Product, a.Method, m); e != nil {
		return cn.CloudResult{}, errors.Join(cn.ErrNotSubmitted, e)
	}
	submitted := time.Now().UTC()
	body, e := p.caller.Call(ctx, s.Product, c.Target.Account, c.Target.Region, a.Method, m)
	if e != nil {
		// Authentication failures and explicit RAM access denials cannot have
		// accepted the mutation. Timeouts and other service errors stay ambiguous.
		if denial, ok := errors.AsType[CloudError](e); ok {
			switch denial.Code {
			case "Forbidden.RAM", "Forbidden.NoPermission", "NoPermission", "InvalidAccessKeyId.NotFound", "InvalidSecurityToken.Expired", "SignatureDoesNotMatch":
				return cn.CloudResult{}, errors.Join(cn.ErrNotSubmitted, e)
			}
		}
		return cn.CloudResult{}, e
	}
	result := cn.CloudResult{SubmittedAt: submitted, RequestID: scalar(body["RequestId"]), ResourceID: scalar(at(body, a.ResultID))}
	if result.ResourceID == "" {
		result.ResourceID, _ = actionOutput(c, a)
	}
	for _, key := range []string{"JobId", "TaskId", "RefreshTaskId", "PushTaskId"} {
		if v := scalar(body[key]); v != "" {
			result.OperationID = v
			break
		}
	}
	return result, nil
}
func field(r *cn.Resource, key string) any {
	switch key {
	case "name":
		return r.Name
	case "state":
		return r.State
	case "id":
		return r.Ref.ID
	}
	if tags, ok := r.Fields["tags"].(map[string]string); ok {
		if name, nested := strings.CutPrefix(key, "tags."); nested {
			if value, exists := tags[name]; exists {
				return value
			}
			return nil
		}
		if key == "tags" {
			fields := make(map[string]any, len(tags))
			for name, value := range tags {
				fields[name] = value
			}
			return fields
		}
	}
	return at(r.Fields, key)
}
func equivalent(a, b any) bool {
	if reflect.DeepEqual(a, b) {
		return true
	}
	sa, sb := scalar(a), scalar(b)
	return sa != "" && sa == sb
}

// Observe verifies a submitted mutation and its additional business expectations.
func (p *Provider) Observe(ctx context.Context, c cn.Change, result cn.CloudResult) (bool, error) {
	_, a, e := p.action(c)
	if e != nil {
		return false, e
	}
	ref := c.Target
	if result.ResourceID == "" {
		// Existing receipts for name-addressed creations and updates may only
		// carry a RequestId. The immutable plan fixes their resource identity.
		result.ResourceID, _ = actionOutput(c, a)
	}
	if a.Mode == "create" && a.ResultID != "" {
		if result.ResourceID == "" {
			return false, nil
		}
		ref.ID = result.ResourceID
	}
	r, _, e := p.lookup(ctx, ref)
	if e != nil {
		return false, e
	}
	native := false
	deliveryVerified := false
	if handled, verified, err := networkObserved(ctx, p, c, result, r); handled {
		if !verified || err != nil {
			return false, err
		}
		native = true
	}
	if handled, verified, er := deliveryObserved(ctx, p, c, result, r); handled {
		if er != nil || !verified {
			return false, er
		}
		native = true
		deliveryVerified = true
	}
	if a.Mode == "delete" {
		if r != nil {
			return false, nil
		}
		native = true
	} else if a.Mode != "task" && !deliveryVerified {
		matches, ready := observedFields(c, a, r)
		if !ready {
			return false, nil
		}
		native = native || matches
	}
	if ok, err := p.observeExpectations(ctx, c.Expect, result); err != nil || !ok {
		return false, err
	}
	// Additional business gates never replace verification of the native mutation.
	return native, nil
}

// observedFields separates a contradictory or pending observation from one with incomplete evidence.
func observedFields(c cn.Change, a Action, r *cn.Resource) (matches, ready bool) {
	if r == nil {
		return false, false
	}
	state := strings.ToLower(r.State)
	if slices.Contains([]string{"pending", "creating", "updating", "configuring", "deleting", "provisioning", "failed", "error"}, state) {
		return false, false
	}
	matched := 0
	unverified := 0
	for k, v := range c.Parameters {
		f, ok := a.Match[k]
		if !ok {
			unverified++
			continue
		}
		if !equivalent(field(r, f), v) {
			return false, false
		}
		matched++
	}
	return unverified == 0 && (a.Mode == "create" || matched > 0), true
}

func (p *Provider) observeExpectations(ctx context.Context, expectations []cn.Expectation, result cn.CloudResult) (bool, error) {
	for _, x := range expectations {
		ref := x.Target
		if ref.ID == "$result" {
			if result.ResourceID == "" {
				return false, nil
			}
			ref.ID = result.ResourceID
		}
		x.Target = ref
		ok, e := p.CheckExpectation(ctx, x)
		if e != nil || !ok {
			return false, e
		}
	}
	return true, nil
}

var stepRef = regexp.MustCompile(`^\$step\.[A-Za-z][A-Za-z0-9_-]{0,63}\.resource_id$`)

func validationValue(v any) any {
	switch x := v.(type) {
	case string:
		if stepRef.MatchString(x) {
			return "1"
		}
	case map[string]any:
		return validationParameters(x)
	case []any:
		y := make([]any, len(x))
		for i, v := range x {
			y[i] = validationValue(v)
		}
		return y
	}
	return v
}
func validationParameters(params map[string]any) map[string]any {
	copyParams := make(map[string]any, len(params))
	for k, v := range params {
		copyParams[k] = validationValue(v)
	}
	return copyParams
}

// ValidateChange checks the typed action contract without issuing cloud calls.
func (p *Provider) ValidateChange(c cn.Change) error {
	// A later workflow step binds the real identifier before its live preflight.
	if stepRef.MatchString(c.Target.ID) {
		c.Target.ID = "1"
	}
	if c.Parameters != nil {
		c.Parameters = validationParameters(c.Parameters)
	}

	s, a, e := p.action(c)
	if e != nil {
		return e
	}
	m, e := requestParameters(c, a, "", false)
	if e != nil {
		return e
	}
	return p.validateRequest(s.Product, a.Method, m)
}

// ValidateExpectation checks the frozen account and scope without observing the cloud.
func (p *Provider) ValidateExpectation(x cn.Expectation) error {
	if !validNamespace(x.Target) || x.Target.Provider != "aliyun" || x.Target.Account == "" || x.Target.ID == "" || x.Absent && x.Field != "" || !publicValue(x.Equals) {
		return errors.New("invalid readback expectation")
	}
	if x.Field == "" && x.Equals != nil || x.Field != "" && x.Equals == nil {
		return errors.New("field and equals must be specified together")
	}
	if externalExpectation(x) {
		return validateExternalExpectation(x)
	}
	s, ok := p.byKind[x.Target.Kind]
	if !ok || s.Global != (x.Target.Region == "") {
		return errors.New("invalid target scope or unsupported external gate")
	}
	return validateExpectationField(s, x.Field)
}

func validateExpectationField(s Spec, fieldName string) error {
	if fieldName != "" {
		root, path, nested := strings.Cut(fieldName, ".")
		if root == "" || nested && path == "" {
			return errors.New("invalid expectation field path")
		}
		if root != "tags" && nested && (strings.HasPrefix(path, ".") || strings.HasSuffix(path, ".") || strings.Contains(path, "..")) {
			return errors.New("invalid expectation field path")
		}
		switch root {
		case "id", "name", "state":
			if nested {
				return fmt.Errorf("%s has no nested fields", root)
			}
			if s.Project == nil && (root == "name" && s.Name == "" || root == "state" && s.State == "") {
				return fmt.Errorf("%s does not expose expectation field %q", s.Kind, root)
			}
		case "tags":
		default:
			// Custom projections can publish derived or conditional fields.
			// Declarative projections expose exactly the catalogued fields.
			if _, declared := s.Fields[root]; !declared && s.Project == nil {
				return fmt.Errorf("%s does not expose expectation field %q", s.Kind, fieldName)
			}
		}
	}
	return nil
}

func validateExternalExpectation(x cn.Expectation) error {
	if x.Target.Kind == "tls-endpoint" {
		if x.Target.ID != "$result" && !stepRef.MatchString(x.Target.ID) {
			host, portValue, err := net.SplitHostPort(x.Target.ID)
			port, portErr := strconv.Atoi(portValue)
			if err != nil || host == "" || portErr != nil || port < 1 || port > 65535 {
				return errors.New("TLS expectation requires a host and TCP port")
			}
		}
		if value := scalar(x.Equals); !stepRef.MatchString(value) {
			_, err := cn.NormalizeFingerprint(value)
			return err
		}
	}
	return nil
}

// CheckExpectation checks the requested evidence against the live target.
func (p *Provider) CheckExpectation(ctx context.Context, x cn.Expectation) (bool, error) {
	// Older plans can contain a null comparison. It provides no evidence
	// about a present readback field and must keep the operation unverified.
	if !x.Absent && x.Field != "" && x.Equals == nil {
		return false, nil
	}
	if err := p.ValidateExpectation(x); err != nil {
		return false, err
	}
	if externalExpectation(x) {
		if ownershipExpectation(x) {
			return p.checkDomainOwnership(ctx, x)
		}
		switch x.Target.Kind {
		case "dns-cname":
			name, e := net.DefaultResolver.LookupCNAME(ctx, x.Target.ID)
			if e != nil {
				return false, e
			}
			return strings.EqualFold(strings.TrimSuffix(name, "."), strings.TrimSuffix(scalar(x.Equals), ".")), nil
		case "tls-endpoint":
			host, portS, e := net.SplitHostPort(x.Target.ID)
			if e != nil {
				return false, e
			}
			port, e := strconv.Atoi(portS)
			if e != nil {
				return false, e
			}
			r, e := cn.VerifyTLS(ctx, cn.TLSProbe{Address: host, ServerName: host, Port: port})
			if e != nil {
				return false, e
			}
			return r.Fingerprint == normalizeFingerprint(x.Equals), nil
		}
	}
	r, found, e := p.lookup(ctx, x.Target)
	if e != nil {
		return false, e
	}
	if x.Absent {
		return !found, nil
	}
	return found && (x.Field == "" || field(r, x.Field) != nil && equivalent(field(r, x.Field), x.Equals)), nil
}

func externalExpectation(x cn.Expectation) bool {
	if ownershipExpectation(x) {
		return true
	}
	return !x.Absent && x.Target.Region == "" && scalar(x.Equals) != "" && (x.Target.Kind == "dns-cname" && x.Field == "canonical_name" || x.Target.Kind == "tls-endpoint" && x.Field == "sha256")
}
