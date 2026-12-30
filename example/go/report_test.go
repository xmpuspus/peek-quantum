package appcheck

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestApp(t *testing.T) {
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	s.StartTLS()
	defer s.Close()
	res, err := s.Client().Get(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := Evidence(res)
	var result map[string]any
	if err != nil || json.Unmarshal(data, &result) != nil || result["group"] != "11ec" || result["verified"] != true {
		t.Fatalf("unexpected application evidence %s %v", data, err)
	}

	t.Setenv("PEEK_REPORT", t.TempDir()+"/app.tsv")
	out, err := Check("../../peek.sh", res.Request.URL.Host, res)
	if err != nil || !strings.Contains(string(out), "GOOD: the app reported X25519MLKEM768") {
		t.Fatalf("%s %v", out, err)
	}
	t.Setenv("PEEK_REPORT", "")
	if _, err := Check("../../peek.sh", "another.example", res); err == nil {
		t.Fatal("expected a different destination")
	}
	if _, err := Check("../../peek.sh", "another.example", nil); err == nil {
		t.Fatal("missing connection")
	}
	res.TLS.DidResume = true
	if _, err := Evidence(res); err == nil {
		t.Fatal("resumed session emitted evidence")
	}
	if _, err := Check("../../peek.sh", res.Request.URL.Host, res); err == nil {
		t.Fatal("accepted resumed connection")
	}
	res.TLS.DidResume = false
	res.TLS.VerifiedChains = nil
	if _, err := Check("../../peek.sh", res.Request.URL.Host, res); err == nil {
		t.Fatal("missing certificate verification")
	}
}
