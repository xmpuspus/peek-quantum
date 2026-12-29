// Package appcheck passes the negotiated group of an existing Go HTTPS request to Peek.
package appcheck

import (
	"fmt"
	"net/http"
	"os/exec"
)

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
