package analyse

import "strings"

const loadBalancerBannerVersion = "1"

type loadBalancerBanner struct {
	Provider  string
	Prefix    string
	Reference string
}

var loadBalancerBanners = []loadBalancerBanner{
	{
		Provider:  "Amazon Web Services",
		Prefix:    "awselb/",
		Reference: "https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html",
	},
}

func recognizedLoadBalancerBanner(provider, server string) (loadBalancerBanner, bool) {
	for _, banner := range loadBalancerBanners {
		if provider == banner.Provider && strings.HasPrefix(server, banner.Prefix) {
			return banner, true
		}
	}
	return loadBalancerBanner{}, false
}
