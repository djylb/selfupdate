package releasesrc

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"time"
)

// Keep a package-owned default so replacing http.DefaultTransport cannot
// change the trust policy.
var defaultTrustTransport = &http.Transport{
	Proxy:                 http.ProxyFromEnvironment,
	DialContext:           (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
	ForceAttemptHTTP2:     true,
	MaxIdleConns:          100,
	IdleConnTimeout:       90 * time.Second,
	TLSHandshakeTimeout:   10 * time.Second,
	ExpectContinueTimeout: time.Second,
}

type trustTransport struct {
	*http.Transport
}

func (t trustTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme != httpsScheme || (r.Host != "" && r.Host != r.URL.Host) {
		return nil, fmt.Errorf("%w: trust requests require HTTPS and its original authority", ErrInvalid)
	}
	// Checking the legacy Dial field detects a caller-provided dialer.
	//goland:noinspection GoDeprecation
	if runtime.GOOS == "js" && t.DialContext == nil && t.Dial == nil {
		// The browser's Fetch API can follow redirects without calling
		// CheckRedirect. Require a response from the requested origin.
		r = r.Clone(r.Context())
		r.Header.Set("js.fetch:redirect", "error")
	}
	return t.Transport.RoundTrip(r)
}

// newTrustClient builds the client for metadata, manifests and checksums.
//
// A supplied trust client is used as configured. Without one, the trust
// client derives from the artifact client so that its dialer, proxy and
// timeouts also bound trust requests; see [Config.TrustClient].
func newTrustClient(trust, artifact *http.Client) (*http.Client, error) {
	var trusted http.Client
	t := defaultTrustTransport
	switch {
	case trust != nil:
		trusted = *trust
	case artifact != nil:
		trusted.Timeout = artifact.Timeout
	}
	source, derive := trusted.Transport, false
	if trust == nil && artifact != nil {
		source, derive = artifact.Transport, true
	}
	if source != nil {
		var err error
		if t, err = trustTransportFrom(source, derive); err != nil {
			return nil, err
		}
	}
	if t == defaultTrustTransport && runtime.GOOS == "js" {
		// Let the browser perform certificate verification with its trust
		// store when using the Fetch API.
		t = new(http.Transport)
	}
	trusted.Transport = trustTransport{t}
	check := trusted.CheckRedirect
	trusted.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != httpsScheme {
			return fmt.Errorf("%w: trust requests cannot redirect to %q", ErrInvalid, req.URL.Scheme)
		}
		if check != nil {
			return check(req, via)
		}
		if len(via) >= 10 {
			return fmt.Errorf("%w: stopped after 10 trust redirects", ErrInvalid)
		}
		return nil
	}
	return &trusted, nil
}

// trustTransportFrom returns a private copy of rt for trust requests. With
// derive set, rt belongs to the artifact client, which may skip verification:
// the copy keeps its dialer, proxy and timeouts but always verifies the peer.
func trustTransportFrom(rt http.RoundTripper, derive bool) (*http.Transport, error) {
	hint := ""
	if derive {
		hint = "; Client cannot seed it, so set TrustClient explicitly"
	}
	configured, ok := rt.(*http.Transport)
	if !ok || configured == nil {
		return nil, &FieldError{Field: "TrustClient", Err: errors.New("requires a standard HTTP transport" + hint)}
	}
	// Clone excludes registered alternate schemes and separates
	// transport configuration and connection pools from the caller.
	t := configured.Clone()
	cfg := t.TLSClientConfig
	if derive && cfg != nil && cfg.InsecureSkipVerify {
		cfg.InsecureSkipVerify = false
	}
	// The legacy hook can establish TLS without verifying the peer.
	//lint:ignore SA1019 Detect the legacy TLS dialer to reject it.
	//goland:noinspection GoDeprecation
	legacyDialTLS := t.DialTLS != nil //nolint:staticcheck // The legacy field can bypass verification.
	if legacyDialTLS || t.DialTLSContext != nil || len(t.TLSNextProto) != 0 ||
		(cfg != nil && (cfg.InsecureSkipVerify || cfg.ServerName != "")) ||
		(t.Protocols != nil && t.Protocols.UnencryptedHTTP2()) {
		return nil, &FieldError{Field: "TrustClient", Err: errors.New("must use standard TLS and verify the requested host" + hint)}
	}
	return t, nil
}
