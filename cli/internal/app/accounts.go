package app

import (
	"errors"
	"fmt"
	"slices"

	"github.com/spf13/cobra"

	"github.com/gatework/cloudnet/providers/aliyun"
)

type settings struct {
	Accounts map[string]aliyun.Profile `json:"accounts"`
}

func (app *application) profiles() (map[string]aliyun.Profile, error) {
	var conf settings
	if e := readFile(app.config, &conf); e != nil {
		return nil, e
	}
	if len(conf.Accounts) == 0 {
		return nil, errors.New("no accounts configured")
	}
	seen := map[string]bool{}
	for name, p := range conf.Accounts {
		if name == "" || p.Account == "" || seen[p.Account] {
			return nil, errors.New("each alias must identify a distinct cloud account")
		}
		seen[p.Account] = true
		if alias, ok := conf.Accounts[p.Account]; ok && alias.Account != p.Account {
			return nil, errors.New("account alias collides with another account UID")
		}
		for _, scopes := range [][]string{p.Regions, p.CertificateRegions} {
			unique := map[string]bool{}
			for _, region := range scopes {
				if region == "" || unique[region] {
					return nil, fmt.Errorf("empty or duplicate region for %s", name)
				}
				unique[region] = true
			}
		}
	}
	return conf.Accounts, nil
}
func (app *application) profile(account string) (aliyun.Profile, error) {
	profiles, e := app.profiles()
	if e != nil {
		return aliyun.Profile{}, e
	}
	if account == "" && len(profiles) > 1 {
		return aliyun.Profile{}, fmt.Errorf("%w: select a profile with --account (see account list)", errUsage)
	}
	for k, v := range profiles {
		if account == "" || k == account || v.Account == account {
			return v, nil
		}
	}
	return aliyun.Profile{}, fmt.Errorf("%w: unknown account %q", errUsage, account)
}

// Keep credential sources out of this public view of the account configuration.
type accountScope struct {
	Alias              string   `json:"alias"`
	Account            string   `json:"account"`
	Regions            []string `json:"regions"`
	CertificateRegions []string `json:"certificate_regions"`
	GlobalRegion       string   `json:"global_region,omitempty"`
}

func profileNames(profiles map[string]aliyun.Profile, account string) ([]string, error) {
	var names []string
	for name, p := range profiles {
		if account == "" || account == name || account == p.Account {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: unknown account %q", errUsage, account)
	}
	slices.Sort(names)
	return names, nil
}

func (app *application) accounts() *cobra.Command {
	acc := group("account", "账号与角色")
	acc.AddCommand(cmd("list", "列出本地账号别名、网络地域和证书库地域", 0, func(c *cobra.Command, _ []string) error {
		if app.snapshot != "" {
			return fmt.Errorf("%w: account list reads the local profile configuration", errUsage)
		}
		profiles, err := app.profiles()
		if err != nil {
			return err
		}
		names, err := profileNames(profiles, app.account)
		if err != nil {
			return err
		}
		rows := []accountScope{}
		for _, alias := range names {
			p := profiles[alias]
			if app.region != "" && app.region != "global" && !slices.Contains(p.Regions, app.region) && !slices.Contains(p.CertificateScopes(), app.region) {
				continue
			}
			rows = append(rows, accountScope{alias, p.Account, p.Regions, p.CertificateScopes(), p.GlobalRegion})
		}
		return app.output(c, rows)
	}))
	acc.AddCommand(cmd("check", "核对 RAM 身份与账号范围", 0, app.checkAccount))

	return acc
}

func (app *application) checkAccount(c *cobra.Command, _ []string) error {

	if app.region != "" {
		return fmt.Errorf("%w: STS checks account identity; use account list --region to filter configured regions", errUsage)
	}
	p, e := app.profile(app.account)
	if e != nil {
		return e
	}
	s, e := aliyun.NewSDK(p)
	if e != nil {
		return e
	}
	id, e := s.Identity(c.Context())
	if e != nil {
		return e
	}
	return app.output(c, map[string]any{"account": id, "regions": p.Regions, "certificate_regions": p.CertificateScopes()})
}
