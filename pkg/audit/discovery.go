package audit

import (
	"fmt"

	"github.com/adedayo/vantage/pkg/discovery"
)

func discoveryEgress() EgressProfile {
	return EgressProfile{Resolver: true, ThirdParty: []ThirdPartyService{
		ServiceCertSpotter, ServiceCRTSh, ServiceHackerTarget,
	}}
}

func (r *Runner) checkCount() int {
	count := len(r.Checks)
	if r.Discover {
		count++
	}
	return count
}

func (r *Runner) discoverySources() []discovery.Source {
	if r.DiscoverySources != nil {
		return r.DiscoverySources
	}
	return discovery.DefaultSources(r.HTTP)
}

func validateDiscovery(enabled, noNetwork bool, opts discovery.Options) error {
	if err := opts.Validate(); err != nil {
		return err
	}
	if !enabled && (opts.Active || opts.HistoryDir != "" || opts.MaxHosts != 0) {
		return fmt.Errorf("error: discovery options require --discover")
	}
	if enabled && noNetwork {
		return fmt.Errorf("error: --discover cannot be combined with --no-network")
	}
	return nil
}
