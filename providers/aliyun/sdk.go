package aliyun

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	alb "github.com/alibabacloud-go/alb-20200616/v2/client"
	cas "github.com/alibabacloud-go/cas-20200407/v4/client"
	cbn "github.com/alibabacloud-go/cbn-20170912/v2/client"
	cdn "github.com/alibabacloud-go/cdn-20180510/v10/client"
	fw "github.com/alibabacloud-go/cloudfw-20171207/v12/client"
	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/utils"
	dcdn "github.com/alibabacloud-go/dcdn-20180115/v4/client"
	esa "github.com/alibabacloud-go/esa-20240910/v3/client"
	nlb "github.com/alibabacloud-go/nlb-20220430/v4/client"
	slb "github.com/alibabacloud-go/slb-20140515/v4/client"
	sts "github.com/alibabacloud-go/sts-20150401/v2/client"
	"github.com/alibabacloud-go/tea/dara"
	vpc "github.com/alibabacloud-go/vpc-20160428/v7/client"
	"github.com/aliyun/credentials-go/credentials"

	cn "github.com/gatework/cloudnet"
)

// Profile configures account-scoped credentials and permitted discovery regions.
type Profile struct {
	Account            string   `json:"account"`
	Regions            []string `json:"regions"`
	CertificateRegions []string `json:"certificate_regions,omitempty"`
	GlobalRegion       string   `json:"global_region,omitempty"`
	AccessKeyEnv       string   `json:"access_key_env,omitempty"`
	SecretKeyEnv       string   `json:"secret_key_env,omitempty"`
	TokenEnv           string   `json:"token_env,omitempty"`
	RoleARN            string   `json:"role_arn,omitempty"`
	ExternalIDEnv      string   `json:"external_id_env,omitempty"`
	OIDCProviderARN    string   `json:"oidc_provider_arn,omitempty"`
	OIDCTokenFile      string   `json:"oidc_token_file,omitempty"`
}

// CertificateScopes returns the service’s repository regions. Many workload regions
// resolve to the same CAS endpoint and must not generate duplicate identities.
func (p Profile) CertificateScopes() []string {
	if len(p.CertificateRegions) > 0 {
		return p.CertificateRegions
	}
	return []string{"cn-hangzhou"}
}

// SDK confines generated clients and credentials to a single verified account.
type SDK struct {
	profile    Profile
	credential credentials.Credential
	mu         sync.Mutex
	clients    map[[2]string]any
	verified   bool
	principal  string
}

func profileCred(p Profile) (credentials.Credential, error) {
	if p.AccessKeyEnv == "" && p.SecretKeyEnv == "" && p.TokenEnv == "" && p.RoleARN == "" && p.OIDCProviderARN == "" {
		return credentials.NewCredential(nil)
	}
	c := &credentials.Config{}
	if p.OIDCProviderARN != "" {
		if p.RoleARN == "" || p.OIDCTokenFile == "" {
			return nil, errors.New("OIDC requires role_arn and oidc_token_file")
		}
		c.SetType("oidc_role_arn").SetRoleArn(p.RoleARN).SetOIDCProviderArn(p.OIDCProviderARN).SetOIDCTokenFilePath(p.OIDCTokenFile)
	} else {
		ak, sk := os.Getenv(p.AccessKeyEnv), os.Getenv(p.SecretKeyEnv)
		if ak == "" || sk == "" {
			return nil, errors.New("missing profile credential environment variables")
		}
		c.SetType("access_key").SetAccessKeyId(ak).SetAccessKeySecret(sk)
		if p.TokenEnv != "" {
			token := os.Getenv(p.TokenEnv)
			if token == "" {
				return nil, errors.New("missing session token")
			}
			c.SetType("sts").SetSecurityToken(token)
		}
		if p.RoleARN != "" {
			if p.TokenEnv != "" {
				return nil, errors.New("use OIDC or configured RAM source identity for role assumption")
			}
			c.SetType("ram_role_arn").SetRoleArn(p.RoleARN).SetRoleSessionName("cloudnet")
		}
	}
	if p.ExternalIDEnv != "" {
		ext := os.Getenv(p.ExternalIDEnv)
		if ext == "" {
			return nil, errors.New("missing external ID")
		}
		c.SetExternalId(ext)
	}
	return credentials.NewCredential(c)
}

// NewSDK initializes a client factory that verifies the expected Aliyun account.
func NewSDK(p Profile) (*SDK, error) {
	if p.Account == "" {
		return nil, errors.New("expected cloud account ID is required")
	}
	cred, err := profileCred(p)
	if err != nil {
		return nil, err
	}
	return &SDK{profile: p, credential: cred, clients: map[[2]string]any{}}, nil
}
func runtimeOptions() *dara.RuntimeOptions { return (&dara.RuntimeOptions{}).SetAutoretry(false) }

// Identity performs a fresh STS check using this profile's credentials.
func (s *SDK) Identity(ctx context.Context) (string, error) {
	_, err := s.checkIdentity(ctx)
	if err != nil {
		return "", err
	}
	return s.profile.Account, nil
}

// VerifiedPrincipal returns the principal observed during account verification.
func (s *SDK) VerifiedPrincipal() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.principal
}
func newClient(p string, c *openapi.Config) (any, error) {
	switch p {
	case "vpc":
		return vpc.NewClient(c)
	case "cbn":
		return cbn.NewClient(c)
	case "cloudfw":
		return fw.NewClient(c)
	case "slb":
		return slb.NewClient(c)
	case "alb":
		return alb.NewClient(c)
	case "nlb":
		return nlb.NewClient(c)
	case "cas":
		return cas.NewClient(c)
	case "cdn":
		return cdn.NewClient(c)
	case "dcdn":
		return dcdn.NewClient(c)
	case "esa":
		return esa.NewClient(c)
	default:
		return nil, fmt.Errorf("unknown product %q", p)
	}
}

// CloudError exposes the Aliyun error code without retaining sensitive request data.
type CloudError struct{ Code string }

func (e CloudError) Error() string { return "Aliyun API: " + e.Code }

var codePattern = regexp.MustCompile("^[A-Za-z][A-Za-z0-9_.-]{0,127}$")

func safeCloudError(e error) error {
	if errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded) {
		return e
	}
	var ce interface{ GetCode() *string }
	if errors.As(e, &ce) && ce.GetCode() != nil && codePattern.MatchString(*ce.GetCode()) {
		return CloudError{*ce.GetCode()}
	}
	return CloudError{"RequestFailed"}
}

// Aliyun models accept some numeric and boolean request fields as strings.
func normalizeSDKField(key string, typ reflect.Type, value any) (any, error) {
	if typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	kind := typ.Kind()
	if text, ok := value.(string); ok {
		switch {
		case slices.Contains([]reflect.Kind{reflect.Int, reflect.Int32, reflect.Int64}, kind):
			n, err := strconv.ParseInt(text, 10, typ.Bits())
			if err != nil {
				return nil, fmt.Errorf("invalid numeric %s", key)
			}
			return n, nil
		case slices.Contains([]reflect.Kind{reflect.Uint, reflect.Uint32, reflect.Uint64}, kind):
			n, err := strconv.ParseUint(text, 10, typ.Bits())
			if err != nil {
				return nil, fmt.Errorf("invalid numeric %s", key)
			}
			return n, nil
		case kind == reflect.Bool:
			if text != "true" && text != "false" {
				return nil, fmt.Errorf("invalid boolean %s", key)
			}
			return text == "true", nil
		}
	}
	if kind == reflect.String {
		switch value.(type) {
		case int, int64, json.Number:
			return scalar(value), nil
		}
	}
	return value, nil
}

func decodeRequest(t reflect.Type, params map[string]any) (reflect.Value, error) {
	model := t.Elem()
	req := reflect.New(model)
	normalized := make(map[string]any, len(params))
	for key, value := range params {
		field, ok := model.FieldByName(key)
		if !ok {
			return req, fmt.Errorf("unknown %s parameter %q", model.Name(), key)
		}
		v, err := normalizeSDKField(key, field.Type, value)
		if err != nil {
			return req, err
		}
		normalized[key] = v
	}
	raw, err := json.Marshal(normalized)
	if err != nil {
		return req, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err = dec.Decode(req.Interface()); err != nil {
		return req, fmt.Errorf("invalid %s request fields or types", t.Elem().Name())
	}
	return req, nil
}

// The generated Go models type-check parameters but do not consistently
// encode API Explorer's required fields. The catalogue records those fields
// for supported mutations. Conditional product rules remain in the adapter.
func requiredParameters(product, method string, params map[string]any) error {
	for _, name := range productPermissions[product].Required[method] {
		v := params[name]
		if v == nil || v == "" {
			return fmt.Errorf("%s.%s requires %s", product, method, name)
		}
	}
	return nil
}

// Call invokes the selected generated product method with the supplied context.
func (s *SDK) Call(ctx context.Context, product, account, region, method string, params map[string]any) (map[string]any, error) {
	if err := ctx.Err(); err != nil {
		return nil, errors.Join(cn.ErrNotSubmitted, err)
	}
	if err := requiredParameters(product, method, params); err != nil {
		return nil, errors.Join(cn.ErrNotSubmitted, err)
	}
	c, err := s.client(ctx, product, account, region)
	if err != nil {
		return nil, errors.Join(cn.ErrNotSubmitted, err)
	}
	m := reflect.ValueOf(c).MethodByName(method + "WithContext")
	if !m.IsValid() {
		return nil, errors.Join(cn.ErrNotSubmitted, fmt.Errorf("unsupported SDK action %s.%s", product, method))
	}
	args := []reflect.Value{reflect.ValueOf(ctx)}
	if m.Type().NumIn() == 3 {
		req, e := decodeRequest(m.Type().In(1), params)
		if e != nil {
			return nil, errors.Join(cn.ErrNotSubmitted, e)
		}
		args = append(args, req)
	} else if m.Type().NumIn() != 2 || len(params) != 0 {
		return nil, errors.Join(cn.ErrNotSubmitted, errors.New("unexpected SDK signature"))
	}
	args = append(args, reflect.ValueOf(runtimeOptions()))
	ret := m.Call(args)
	if !ret[1].IsNil() {
		sdkErr, ok := reflect.TypeAssert[error](ret[1])
		if !ok {
			return nil, errors.New("unexpected SDK error response")
		}
		return nil, safeCloudError(sdkErr)
	}
	if ret[0].IsNil() {
		return nil, errors.New("empty SDK response")
	}
	body := ret[0].Elem().FieldByName("Body")
	if !body.IsValid() || body.IsNil() {
		return nil, errors.New("empty SDK response body")
	}
	raw, err := json.Marshal(body.Interface())
	if err != nil {
		return nil, errors.New("invalid SDK response")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var result map[string]any
	if err = dec.Decode(&result); err != nil {
		return nil, errors.New("invalid SDK response shape")
	}
	preserveEmptyLists(body, result)
	return result, nil
}
func coverageStatus(err error) string {
	if e, ok := errors.AsType[CloudError](err); ok {
		code := strings.ToLower(e.Code)
		switch {
		case strings.Contains(code, "forbidden") || strings.Contains(code, "unauthoriz") || strings.Contains(code, "nopermission"):
			return "denied"
		case strings.Contains(code, "notopen") || strings.Contains(code, "notactivated"):
			return "not_enabled"
		case strings.Contains(code, "unsupported") || strings.Contains(code, "invalidaction.notfound"):
			return "unsupported"
		}
	}
	return "failed"
}

// Validate checks the required parameters and generated request model before submission.
func (s *SDK) Validate(product, method string, params map[string]any) error {
	if e := requiredParameters(product, method, params); e != nil {
		return e
	}
	c, e := newClient(product, s.config(""))
	if e != nil {
		return e
	}
	m := reflect.ValueOf(c).MethodByName(method + "WithContext")
	if !m.IsValid() {
		return fmt.Errorf("unavailable SDK operation %s.%s", product, method)
	}
	if m.Type().NumIn() == 2 && len(params) == 0 {
		return nil
	}
	if m.Type().NumIn() != 3 {
		return errors.New("unexpected SDK request shape")
	}
	req, e := decodeRequest(m.Type().In(1), params)
	if e != nil {
		return e
	}
	if valid, ok := reflect.TypeAssert[interface{ Validate() error }](req); ok {
		if valid.Validate() != nil {
			return fmt.Errorf("invalid %s parameters", method)
		}
	}
	return nil
}

func (s *SDK) config(region string) *openapi.Config {
	if region == "" {
		region = s.profile.GlobalRegion
	}
	if region == "" {
		region = "cn-hangzhou"
	}
	return (&openapi.Config{}).SetCredential(s.credential).SetRegionId(region).SetConnectTimeout(5000).SetReadTimeout(20000)
}

func (s *SDK) checkIdentity(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	client, err := sts.NewClient(s.config(""))
	if err != nil {
		return "", err
	}
	resp, err := client.GetCallerIdentityWithOptions(runtimeOptions())
	if err != nil {
		return "", safeCloudError(err)
	}
	if resp == nil || resp.Body == nil || resp.Body.AccountId == nil || *resp.Body.AccountId != s.profile.Account {
		return "", errors.New("STS identity does not match configured account")
	}
	// Role IDs and user IDs are stable across refreshed STS sessions.
	for _, v := range []*string{resp.Body.RoleId, resp.Body.UserId, resp.Body.Arn} {
		if v != nil && *v != "" {
			return *v, ctx.Err()
		}
	}
	return "", errors.New("STS did not identify a principal")
}
func (s *SDK) client(ctx context.Context, product, account, region string) (any, error) {
	if account != s.profile.Account {
		return nil, errors.New("account is outside this profile")
	}
	if region != "" {
		regions := s.profile.Regions
		if product == "cas" {
			regions = s.profile.CertificateScopes()
		}
		if !slices.Contains(regions, region) {
			return nil, errors.New("region is outside this profile")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.verified {
		principal, e := s.checkIdentity(ctx)
		if e != nil {
			return nil, e
		}
		s.principal = principal
		s.verified = true
	}
	key := [2]string{product, region}
	if c := s.clients[key]; c != nil {
		return c, nil
	}
	c, err := newClient(product, s.config(region))
	if err == nil {
		s.clients[key] = c
	}
	return c, err
}

// encoding/json's omitempty erases a successfully read, explicitly empty SDK
// collection. Retain that distinction from an absent collection during discovery.
func preserveEmptyLists(value reflect.Value, m map[string]any) {
	for value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return
		}
		value = value.Elem()
	}
	if value.Kind() != reflect.Struct {
		return
	}
	t := value.Type()
	for i := range t.NumField() {
		meta := t.Field(i)
		key, _, _ := strings.Cut(meta.Tag.Get("json"), ",")
		if key == "" || key == "-" {
			continue
		}
		v := value.Field(i)
		if v.Kind() == reflect.Slice && !v.IsNil() && v.Len() == 0 {
			m[key] = []any{}
		} else if v.Kind() == reflect.Pointer {
			if child, ok := m[key].(map[string]any); ok {
				preserveEmptyLists(v, child)
			}
		}
	}
}
