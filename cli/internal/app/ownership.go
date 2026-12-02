package app

import (
	"fmt"

	"github.com/spf13/cobra"

	cn "github.com/gatework/cloudnet"
	"github.com/gatework/cloudnet/providers/aliyun"
)

func (app *application) edgeOwnership() *cobra.Command {
	g := group("ownership", "验证首次接入 CDN/DCDN 域名的归属权")
	var product, method string
	g.PersistentFlags().StringVar(&product, "product", "cdn", "cdn 或 dcdn")
	for _, op := range []string{"challenge", "verify"} {
		desc := "读取主域名 DNS/TXT 或文件验证内容"
		if op == "verify" {
			desc = "调用云端 DNS 或文件归属验证"
		}
		command := cmd(op+" DOMAIN", desc, 1, func(c *cobra.Command, args []string) error {
			return app.runOwnership(c, args[0], product, op, method)
		})
		if op == "verify" {
			command.Flags().StringVar(&method, "method", "dnsCheck", "dnsCheck 或 fileCheck")
		}
		g.AddCommand(command)
	}
	return g
}
func (app *application) runOwnership(c *cobra.Command, domain, product, op, method string) error {
	if app.offline || app.snapshot != "" {
		return fmt.Errorf("%w: domain ownership requires a live cloud read", errUsage)
	}
	if product != "cdn" && product != "dcdn" {
		return fmt.Errorf("%w: --product must be cdn or dcdn", errUsage)
	}
	if op == "verify" && method != "dnsCheck" && method != "fileCheck" {
		return fmt.Errorf("%w: --method must be dnsCheck or fileCheck", errUsage)
	}
	profile, e := app.profile(app.account)
	if e != nil {
		return e
	}
	p, e := app.provider(profile.Account)
	if e != nil {
		return e
	}
	ref := cn.ResourceRef{Provider: "aliyun", Account: profile.Account, Kind: product + "-domain", ID: domain}
	var result aliyun.DomainOwnership
	if op == "challenge" {
		result, e = p.DomainOwnershipChallenge(c.Context(), ref)
	} else {
		result, e = p.VerifyDomainOwnership(c.Context(), ref, method)
	}
	if result.RequestID != "" {
		if err := app.output(c, result); err != nil {
			return err
		}
	}
	return e
}
