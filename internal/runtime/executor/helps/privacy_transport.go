package helps

import (
	"net/http"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/misc"
)

// privacyRoundTripper applies the opt-in global privacy policy at the final
// transport boundary. Requests are cloned so shared executor headers and cached
// transports are never mutated by the policy.
type privacyRoundTripper struct {
	base http.RoundTripper
	cfg  *config.Config
}

func (t privacyRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, http.ErrUseLastResponse
	}
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	if !config.IPMasqueradeEnabled(t.cfg) && !config.DeviceMasqueradeEnabled(t.cfg) {
		return base.RoundTrip(req)
	}
	cloned := req.Clone(req.Context())
	if config.IPMasqueradeEnabled(t.cfg) {
		misc.ScrubProxyTracingHeaders(cloned.Header)
	}
	if config.DeviceMasqueradeEnabled(t.cfg) {
		misc.ScrubDeviceFingerprintHeaders(cloned.Header)
	}
	return base.RoundTrip(cloned)
}

func decoratePrivacyTransport(client *http.Client, cfg *config.Config) *http.Client {
	if client == nil || cfg == nil || (!config.IPMasqueradeEnabled(cfg) && !config.DeviceMasqueradeEnabled(cfg)) {
		return client
	}
	base := client.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	client.Transport = privacyRoundTripper{base: base, cfg: cfg}
	return client
}
