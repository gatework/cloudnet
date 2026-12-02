package aliyun

import (
	"cmp"
	"context"
	"slices"
	"sync"

	cn "github.com/gatework/cloudnet"
)

// A plan records exactly which scopes and read APIs supplied its preconditions,
// including reads performed using the recipient profile for certificate sharing.
type readRecorder struct {
	mu    sync.Mutex
	calls map[[4]string]struct{}
}
type reviewCaller struct {
	Caller
	log *readRecorder
}

func (c reviewCaller) Call(ctx context.Context, product, account, region, method string, input map[string]any) (map[string]any, error) {
	c.log.mu.Lock()
	c.log.calls[[4]string{product, account, region, method}] = struct{}{}
	c.log.mu.Unlock()
	return c.Caller.Call(ctx, product, account, region, method, input)
}
func (c reviewCaller) Validate(product, method string, v map[string]any) error {
	if vld, ok := c.Caller.(interface {
		Validate(product, method string, params map[string]any) error
	}); ok {
		return vld.Validate(product, method, v)
	}
	return nil
}
func (c reviewCaller) VerifiedPrincipal() string {
	if p, ok := c.Caller.(interface{ VerifiedPrincipal() string }); ok {
		return p.VerifiedPrincipal()
	}
	return ""
}
func (r *readRecorder) track(source *Provider) *Provider {
	p := *source
	p.caller = reviewCaller{source.caller, r}
	if source.ShareAccount != nil {
		p.ShareAccount = func(account string) (*Provider, error) {
			other, e := source.ShareAccount(account)
			if e != nil {
				return nil, e
			}
			return r.track(other), nil
		}
	}
	return &p
}

// Review records the product reads used to establish a change’s preconditions.
func (p *Provider) Review(ctx context.Context, c cn.Change) (string, cn.ChangeReview, error) {
	log := &readRecorder{calls: map[[4]string]struct{}{}}
	digest, review, e := log.track(p).review(ctx, c)
	for k := range log.calls {
		access := accessFor(k[0], k[3])
		review.ReadAPIs = append(review.ReadAPIs, cn.ReadAPI{Product: k[0], Account: k[1], Region: k[2], Method: k[3], RAMActions: access.Permissions, Documentation: access.Documentation})
	}
	slices.SortFunc(review.ReadAPIs, func(a, b cn.ReadAPI) int {
		return cmp.Or(cmp.Compare(a.Account, b.Account), cmp.Compare(a.Region, b.Region), cmp.Compare(a.Product, b.Product), cmp.Compare(a.Method, b.Method))
	})
	return digest, review, e
}
