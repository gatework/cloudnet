package aliyun

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	cn "github.com/gatework/cloudnet"
)

func edgeAddress(value string) bool {
	if net.ParseIP(value) != nil {
		return true
	}
	host := strings.TrimSuffix(value, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
func onlyKeys(m map[string]any, names ...string) bool {
	for k := range m {
		if !slices.Contains(names, k) {
			return false
		}
	}
	return true
}
func validateDeliveryInput(k, action string, r cn.ResourceRef, v map[string]any) error {
	if strings.HasPrefix(k, "esa-") {
		if v["Rule"] != nil && !safeESAExpression(scalar(v["Rule"])) {
			return errors.New("supported ESA write expressions match all, host equality or path equality")
		}
		if k == "esa-site" && (action == "purge" || action == "preload") {
			return validateESACacheShape(action, v)
		}
	}
	if k == "clb-listener" && strings.HasPrefix(action, "create-") && action != "create-rules" {
		return validateCLBListenerCreation(r, action, v)
	}
	if k == "clb-listener" && action == "create-rules" {
		return validateCLBRuleListener(r)
	}
	if k == "esa-record" && v["Data"] != nil {
		return validateESARecordOrigin(v)
	}
	if k == "esa-origin-pool" || k == "esa-site" {
		return validateESAOriginAddresses(v)
	}
	if (k == "cdn-domain" || k == "dcdn-domain") && v["Sources"] != nil {
		return validateAccelerationSources(v)
	}
	if k == "alb-rule" || k == "alb-listener" {
		return validateALBRouting(v)
	}
	return nil
}

func validateCLBListenerCreation(r cn.ResourceRef, action string, v map[string]any) error {
	if scalar(v["VServerGroupId"]) == "" {
		port, err := strconv.Atoi(scalar(v["BackendServerPort"]))
		if err != nil || port < 1 || port > 65535 {
			return errors.New("CLB listener requires BackendServerPort 1..65535 when VServerGroupId is not set")
		}
	}
	if action == "create-http" || action == "create-https" {
		value := scalar(v["HealthCheck"])
		if value != "on" && value != "off" {
			return errors.New("CLB HTTP and HTTPS listeners require HealthCheck on or off")
		}
	}
	m, e := clbListenerTarget(strings.ToUpper(strings.TrimPrefix(action, "create-")), false)(r)
	if e != nil {
		return e
	}
	if !equivalent(m["LoadBalancerId"], v["LoadBalancerId"]) || !equivalent(m["ListenerPort"], v["ListenerPort"]) {
		return errors.New("CLB creation parameters must match the target listener")
	}
	return nil
}

func validateCLBRuleListener(r cn.ResourceRef) error {
	parts := strings.Split(r.ID, "/")
	if len(parts) != 3 || !slices.Contains([]string{"HTTP", "HTTPS"}, strings.ToUpper(parts[1])) {
		return errors.New("CLB rules require an HTTP or HTTPS listener")
	}
	return nil
}

func validateESARecordOrigin(v map[string]any) error {
	m, ok := v["Data"].(map[string]any)
	if !ok || !onlyKeys(m, "Value", "Weight") || !edgeAddress(scalar(m["Value"])) {
		return errors.New("acceleration records require an IP or DNS origin and optional weight")
	}
	return nil
}

func validateESAOriginAddresses(v map[string]any) error {
	for _, o := range objectsOf(v["Origins"]) {
		if !edgeAddress(scalar(o["Address"])) {
			return errors.New("invalid origin pool address")
		}
	}
	return nil
}

func validateAccelerationSources(v map[string]any) error {
	rows, e := edgeSourceRows(v["Sources"])
	if e != nil {
		return e
	}
	for _, row := range rows {
		if !onlyKeys(row, "content", "type", "priority", "port", "weight") || !edgeAddress(scalar(row["content"])) {
			return errors.New("unsupported or invalid acceleration source")
		}
	}
	return nil
}

func validateALBRouting(v map[string]any) error {
	for _, key := range []string{"RuleActions", "DefaultActions"} {
		if v[key] == nil {
			continue
		}
		rows := objectsOf(v[key])
		if len(rows) == 0 {
			return errors.New("at least one ALB forwarding action is required")
		}
		for _, row := range rows {
			if row["Type"] != "ForwardGroup" || !onlyKeys(row, "Type", "Order", "ForwardGroupConfig") {
				return errors.New("only ALB server-group forwarding actions are supported")
			}
			cfg, _ := row["ForwardGroupConfig"].(map[string]any)
			if !onlyKeys(cfg, "ServerGroupTuples") || len(objectsOf(cfg["ServerGroupTuples"])) == 0 {
				return errors.New("server group tuples are required")
			}
			for _, tuple := range objectsOf(cfg["ServerGroupTuples"]) {
				if !onlyKeys(tuple, "ServerGroupId", "Weight") || scalar(tuple["ServerGroupId"]) == "" {
					return errors.New("unsupported ALB forwarding target")
				}
			}
		}
	}
	if v["RuleConditions"] != nil {
		return validateALBConditions(v)
	}
	return nil
}

func validateALBConditions(v map[string]any) error {
	rows := objectsOf(v["RuleConditions"])
	if len(rows) == 0 {
		return errors.New("at least one ALB match condition is required")
	}
	for _, cond := range rows {
		t := scalar(cond["Type"])
		cfg, _ := cond[t+"Config"].(map[string]any)
		if !slices.Contains([]string{"Host", "Path", "Method", "SourceIp"}, t) || !onlyKeys(cond, "Type", t+"Config") || !onlyKeys(cfg, "Values") || cfg["Values"] == nil {
			return errors.New("unsupported ALB rule condition")
		}
	}
	return nil
}

func edgeSourceRows(v any) ([]map[string]any, error) {
	var rows []map[string]any
	dec := json.NewDecoder(strings.NewReader(scalar(v)))
	dec.UseNumber()
	if !json.Valid([]byte(scalar(v))) || dec.Decode(&rows) != nil || len(rows) == 0 {
		return nil, errors.New("expected Sources to be a JSON array of origin objects")
	}
	return rows, nil
}
func sensitiveURL(u *url.URL) bool {
	for k := range u.Query() {
		key := strings.ToLower(k)
		if strings.Contains(key, "token") || strings.Contains(key, "signature") || strings.Contains(key, "password") || strings.Contains(key, "credential") || key == "auth_key" || key == "ossaccesskeyid" {
			return true
		}
	}
	return false
}

var supportedESAExpression = regexp.MustCompile(`^\(?\s*(?:http\.host\s+eq\s+"[a-zA-Z0-9.*-]+"|http\.request\.uri\.path\s+eq\s+"/[^"?#\\[:cntrl:]]*")\s*\)?$`)

func safeESAExpression(rule string) bool {
	return strings.EqualFold(rule, "true") || supportedESAExpression.MatchString(rule)
}
func safeEdgeArg(name, value string) bool {
	switch name {
	case "domain_name", "https_origin_sni":
		return edgeAddress(value)
	case "ttl", "weight", "scheme_origin_port":
		n, err := strconv.ParseUint(value, 10, 32)
		return err == nil && (name != "scheme_origin_port" || n > 0 && n <= 65535)
	case "path":
		return strings.HasPrefix(value, "/") && !strings.ContainsAny(value, "?#\r\n")
	case "file_type":
		return value != "" && !strings.ContainsAny(value, "/?#=\r\n")
	case "scheme_origin":
		return slices.Contains([]string{"http", "https", "follow"}, value)
	case "enable":
		return value == "on" || value == "off"
	}
	return false
}
func validateESACacheShape(action string, v map[string]any) error {
	targets := v["Content"]
	hostnames := false
	if action == "purge" {
		m, ok := targets.(map[string]any)
		k := map[string]string{"hostname": "Hostnames", "file": "Files", "directory": "Directories", "ignoreParams": "IgnoreParams", "purgeall": "PurgeAll"}[scalar(v["Type"])]
		if k == "" || !ok || !onlyKeys(m, k) || m[k] == nil {
			return errors.New("unsupported ESA cache purge contents")
		}
		if k == "PurgeAll" {
			if m[k] != true {
				return errors.New("PurgeAll must be true")
			}
			return nil
		}
		hostnames = k == "Hostnames"
		targets = m[k]
	}
	return validateESACacheTargets(targets, hostnames)
}

func validateESACacheTargets(targets any, hostnames bool) error {
	items := arrayValues(targets)
	if len(items) == 0 {
		return errors.New("ESA cache operation requires at least one target")
	}
	for _, row := range items {
		value, ok := row.(string)
		if !ok {
			return errors.New("ESA cache target must be a string")
		}
		if hostnames {
			if !edgeAddress(value) {
				return errors.New("invalid ESA purge hostname")
			}
			continue
		}
		u, err := url.ParseRequestURI(value)
		if err != nil || u.Opaque != "" || u.User != nil || !edgeAddress(u.Hostname()) || strings.ContainsAny(value, " #\\") || strings.HasSuffix(u.Host, ":") || sensitiveURL(u) || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("invalid ESA cache target URL")
		}
		if strings.HasPrefix(u.Host, "[") && (!strings.Contains(u.Hostname(), ":") || net.ParseIP(u.Hostname()) == nil) {
			return errors.New("invalid ESA cache target host")
		}
		if _, err = url.ParseQuery(u.RawQuery); err != nil {
			return errors.New("invalid ESA cache target query")
		}
		if port := u.Port(); port != "" {
			n, err := strconv.Atoi(port)
			if err != nil || n < 1 || n > 65535 {
				return errors.New("invalid ESA cache target port")
			}
		}
	}
	return nil
}

func arrayValues(v any) []any {
	switch rows := v.(type) {
	case []any:
		return rows
	case []string:
		values := make([]any, len(rows))
		for i, s := range rows {
			values[i] = s
		}
		return values
	}
	return nil
}
