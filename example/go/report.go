// Package appcheck passes the negotiated group of an existing Go HTTPS request to Peek.
package appcheck

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"strconv"
)

// Evidence builds the private input for session.py from a new client transport.
// Use the response from a trusted client with normal hostname checks.
func Evidence(response *http.Response) ([]byte, error) {
	if response == nil || response.Request == nil || response.Request.URL == nil || response.Request.URL.Scheme != "https" {
		return nil, fmt.Errorf("need an HTTPS response")
	}
	state := response.TLS
	if state == nil || !state.HandshakeComplete || state.DidResume || len(state.VerifiedChains) == 0 || state.CurveID == 0 {
		return nil, fmt.Errorf("need a fresh verified TLS connection with a known group")
	}
	if state.Version != tls.VersionTLS13 || response.StatusCode < 200 || response.StatusCode > 599 {
		return nil, fmt.Errorf("need a final response over TLS 1.3")
	}
	url := response.Request.URL
	if len(state.PeerCertificates) == 0 || state.PeerCertificates[0].VerifyHostname(url.Hostname()) != nil {
		return nil, fmt.Errorf("certificate does not cover the final destination")
	}
	port := 443
	if url.Port() != "" {
		var err error
		port, err = strconv.Atoi(url.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid HTTPS port")
		}
	}
	return json.Marshal(map[string]any{
		"source": "https-response", "host": url.Hostname(), "port": port,
		"verified": true, "resumed": false, "protocol": "TLSv1.3",
		"status": response.StatusCode, "group": fmt.Sprintf("%04x", uint16(state.CurveID)),
	})
}

// Check uses the final URL after redirects. Use a client with normal certificate checks.
// The caller can set PEEK_REPORT in the test environment. Inspect ExitError.ExitCode on failure.
func Check(peek, expected string, response *http.Response) ([]byte, error) {
	if response == nil || response.Request == nil || response.Request.URL == nil {
		return nil, fmt.Errorf("missing HTTP response")
	}
	state := response.TLS
	if state == nil || !state.HandshakeComplete || state.DidResume || len(state.VerifiedChains) == 0 || state.CurveID == 0 {
		return nil, fmt.Errorf("need a fresh verified TLS connection with a known group")
	}
	return exec.Command("sh", peek, "expect", expected, "app", response.Request.URL.Host,
		fmt.Sprintf("%04x", uint16(state.CurveID))).CombinedOutput()
}
