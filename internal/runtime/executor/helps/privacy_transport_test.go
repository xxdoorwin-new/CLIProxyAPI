package helps

import (
	"io"
	"net/http"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

type privacyRoundTripperFunc func(*http.Request) (*http.Response, error)

func (f privacyRoundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestPrivacyRoundTripperScrubsOptInHeaders(t *testing.T) {
	var got http.Header
	base := privacyRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		got = req.Header.Clone()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(http.NoBody), Header: make(http.Header)}, nil
	})
	req, err := http.NewRequest(http.MethodGet, "https://example.invalid", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Forwarded-For", "192.0.2.1")
	req.Header.Set("X-Real-IP", "192.0.2.1")
	req.Header.Set("X-Stainless-Lang", "js")
	req.Header.Set("Sec-Ch-Ua", "Chromium")
	req.Header.Set("X-Keep", "yes")
	_, err = (privacyRoundTripper{base: base, cfg: &config.Config{Privacy: config.PrivacyConfig{IPMasquerade: true, DeviceMasquerade: true}}}).RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Get("X-Forwarded-For") != "" || got.Get("X-Real-IP") != "" || got.Get("X-Stainless-Lang") != "" || got.Get("Sec-Ch-Ua") != "" {
		t.Fatalf("privacy headers were not scrubbed: %#v", got)
	}
	if got.Get("X-Keep") != "yes" {
		t.Fatalf("unrelated header was changed: %#v", got)
	}
	if req.Header.Get("X-Forwarded-For") != "192.0.2.1" {
		t.Fatal("privacy transport mutated the caller request")
	}
}
