package main

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/Azure/go-ntlmssp"
)

func createCustomHTTPClient(userAgent string, validate bool, httpTimeout, username, password, domain string) http.Client {
	transport := &http.Transport{
		// NTLM authenticates the underlying TCP connection, not individual
		// requests, so the connection must be kept alive across the
		// challenge/response handshake or the server will re-challenge forever.
		DisableKeepAlives: username == "",
		// NTLM's per-connection auth model is incompatible with HTTP/2's
		// stream multiplexing; force HTTP/1.1 by disabling ALPN's h2 upgrade.
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSClientConfig: &tls.Config{
			Renegotiation:      tls.RenegotiateOnceAsClient,
			InsecureSkipVerify: validate,
		},
	}

	customTimeout, err := time.ParseDuration(httpTimeout)
	if err != nil {
		slog.Error(fmt.Sprintf("Unable to parse HTTP Timeout value: %s", httpTimeout))
		os.Exit(1)
	}

	var roundTripper http.RoundTripper = transport
	if username != "" {
		roundTripper = ntlmssp.Negotiator{RoundTripper: transport, AllowBasicAuth: false}
	}

	// Create a custom http.Client
	client := &http.Client{
		Timeout: customTimeout,
		// Set the User-Agent header and NTLM credentials globally for this client
		Transport: &customTransport{
			Transport: roundTripper,
			UserAgent: userAgent,
			Username:  username,
			Password:  password,
			Domain:    domain,
		},
	}

	return *client
}

// customTransport is a custom http.RoundTripper that sets the User-Agent
// header and, if credentials are configured, NTLM auth on every request
type customTransport struct {
	Transport http.RoundTripper
	UserAgent string
	Username  string
	Password  string
	Domain    string
}

func (t *customTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req.Header.Set("User-Agent", t.UserAgent)
	if t.Username != "" {
		username := t.Username
		if t.Domain != "" {
			username = t.Domain + "\\" + t.Username
		}
		// ntlmssp.Negotiator reads credentials from req.BasicAuth(), which
		// it upgrades to a full NTLM handshake before the request is sent.
		req.SetBasicAuth(username, t.Password)
	}
	return t.Transport.RoundTrip(req)
}
