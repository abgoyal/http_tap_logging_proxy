package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// get sends a GET through the proxy and returns the status.
func get(t *testing.T, url string) int {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

// loggedURIs waits for the async logger and returns the logged request URIs, in order.
func loggedURIs(t *testing.T, p *testProxy) []string {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	data, err := os.ReadFile(p.JSONLPath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read log: %v", err)
	}
	var out []string
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var e struct {
			Request struct {
				URL string `json:"url"`
			} `json:"request"`
		}
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		out = append(out, e.Request.URL)
	}
	return out
}

func hasSuffixIn(list []string, suffix string) bool {
	for _, s := range list {
		if strings.HasSuffix(s, suffix) {
			return true
		}
	}
	return false
}

func TestProxy_URIFilterInclude(t *testing.T) {
	upstream := newTestUpstream(t)
	defer upstream.Close()
	proxy := startTestProxyWithOptions(t, testProxyOptions{
		upstream:        upstream.URL(),
		includeURIRegex: []string{`(?i)^/iclock/cdata\.aspx\?.*table=BIODATA`},
	})
	defer proxy.Close()

	get(t, proxy.URL()+"/iclock/cdata.aspx?SN=A1&table=BIODATA")
	get(t, proxy.URL()+"/iclock/cdata.aspx?SN=A1&table=ATTLOG")
	get(t, proxy.URL()+"/iclock/getrequest.aspx?SN=A1")

	got := loggedURIs(t, proxy)
	if len(got) != 1 || !hasSuffixIn(got, "table=BIODATA") {
		t.Fatalf("want only the BIODATA upload logged, got %v", got)
	}
}

func TestProxy_URIFilterExclude(t *testing.T) {
	upstream := newTestUpstream(t)
	defer upstream.Close()
	proxy := startTestProxyWithOptions(t, testProxyOptions{
		upstream:        upstream.URL(),
		excludeURIRegex: []string{`table=ATTLOG`},
	})
	defer proxy.Close()

	get(t, proxy.URL()+"/iclock/cdata.aspx?SN=A1&table=ATTLOG")
	get(t, proxy.URL()+"/iclock/cdata.aspx?SN=A1&table=OPERLOG")

	got := loggedURIs(t, proxy)
	if len(got) != 1 || !hasSuffixIn(got, "table=OPERLOG") {
		t.Fatalf("want only the OPERLOG upload logged, got %v", got)
	}
}

// A path include and a uri include together: a request matching either is logged.
func TestProxy_PathAndURIIncludeEither(t *testing.T) {
	upstream := newTestUpstream(t)
	defer upstream.Close()
	proxy := startTestProxyWithOptions(t, testProxyOptions{
		upstream:          upstream.URL(),
		includePathsRegex: []string{`^/api/`},
		includeURIRegex:   []string{`table=BIODATA`},
	})
	defer proxy.Close()

	get(t, proxy.URL()+"/api/x")
	get(t, proxy.URL()+"/iclock/cdata.aspx?table=BIODATA")
	get(t, proxy.URL()+"/other")

	got := loggedURIs(t, proxy)
	if len(got) != 2 || hasSuffixIn(got, "/other") {
		t.Fatalf("want /api/x and the BIODATA upload logged, got %v", got)
	}
}

func TestProxy_BlockURI(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("OK"))
	}))
	defer upstream.Close()
	proxy := startTestProxyWithOptions(t, testProxyOptions{
		upstream:      upstream.URL,
		blockURIRegex: []string{`SN=BLOCKED1&table=ATTLOG`},
	})
	defer proxy.Close()

	if s := get(t, proxy.URL()+"/iclock/cdata.aspx?SN=BLOCKED1&table=ATTLOG"); s != http.StatusServiceUnavailable {
		t.Fatalf("blocked request: status %d, want 503", s)
	}
	if s := get(t, proxy.URL()+"/iclock/cdata.aspx?SN=OTHER&table=ATTLOG"); s != http.StatusOK {
		t.Fatalf("other request: status %d, want 200", s)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("upstream saw %d requests, want 1 (the blocked one must not be forwarded)", n)
	}
	if n := proxy.proxy.metrics.RequestsBlocked.Load(); n != 1 {
		t.Fatalf("blocked count %d, want 1", n)
	}
	if got := loggedURIs(t, proxy); hasSuffixIn(got, "SN=BLOCKED1&table=ATTLOG") {
		t.Fatalf("a blocked request was logged: %v", got)
	}
}

func TestProxy_BlockStatus(t *testing.T) {
	upstream := newTestUpstream(t)
	defer upstream.Close()
	proxy := startTestProxyWithOptions(t, testProxyOptions{
		upstream:      upstream.URL(),
		blockURIRegex: []string{`^/x`},
		blockStatus:   http.StatusForbidden,
	})
	defer proxy.Close()
	if s := get(t, proxy.URL()+"/x"); s != http.StatusForbidden {
		t.Fatalf("status %d, want 403", s)
	}
}

func TestParseProxyFlag_RuleKeys(t *testing.T) {
	pc, err := parseProxyFlag("name=d,listen_http=:1,upstream=http://u,include_uri=table=BIODATA,exclude_uri=getrequest,block_uri=SN=X,block_status=429")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(pc.IncludeURIRegex, []string{"table=BIODATA"}) || !reflect.DeepEqual(pc.ExcludeURIRegex, []string{"getrequest"}) ||
		!reflect.DeepEqual(pc.BlockURIRegex, []string{"SN=X"}) || pc.BlockStatus != 429 {
		t.Fatalf("parsed %+v", pc)
	}
	if _, err := parseProxyFlag("name=d,listen_http=:1,upstream=http://u,block_status=abc"); err == nil {
		t.Fatal("block_status=abc accepted")
	}
}

func TestCreateAdminHandler_Rules(t *testing.T) {
	upstream := newTestUpstream(t)
	defer upstream.Close()
	proxy := startTestProxyWithOptions(t, testProxyOptions{
		name: "devices", upstream: upstream.URL(), excludeURIRegex: []string{"getrequest"},
	})
	defer proxy.Close()
	proxy.proxy.setRules([]rule{mustRule(t, kindExcludeURI, "getrequest"), mustRule(t, kindBlockURI, "SN=A1")}, 0)

	h := createAdminHandler([]*Proxy{proxy.proxy}, proxy.logManager, time.Now(), &Config{HealthPath: "/_health", MetricsPath: "/_metrics"})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/_rules", nil))
	body := rec.Body.String()
	for _, want := range []string{`"kind":"exclude_uri"`, `"kind":"block_uri"`, `"pattern":"SN=A1"`, `"block_status":503`} {
		if !strings.Contains(body, want) {
			t.Errorf("/_rules lacks %s: %s", want, body)
		}
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/_metrics", nil))
	if !strings.Contains(rec.Body.String(), `http_tap_proxy_requests_blocked_total{route="devices"} 0`) {
		t.Errorf("metrics lack the blocked counter")
	}
}

func mustRule(t *testing.T, kind, pattern string) rule {
	t.Helper()
	r, err := compileRule(kind, pattern)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestArgsWithout_Service(t *testing.T) {
	cases := []struct {
		in, want []string
	}{
		{[]string{"--proxy", "name=a,listen_http=:1,upstream=http://u", "--retention", "-1", "--service", "install"},
			[]string{"--proxy", "name=a,listen_http=:1,upstream=http://u", "--retention", "-1"}},
		{[]string{"-service=install", "--config", `C:\tap\tap.yml`},
			[]string{"--config", `C:\tap\tap.yml`}},
		{[]string{"--service", "install", "--rotate-interval=24h"},
			[]string{"--rotate-interval=24h"}},
	}
	for _, c := range cases {
		if got := argsWithout(c.in, "service", true); !reflect.DeepEqual(got, c.want) {
			t.Errorf("argsWithout(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// The config file goes in by its absolute path, whatever form it was given in.
func TestInstallArgs_Config(t *testing.T) {
	got := installArgs([]string{"--config", "tap.yml", "--service", "install"}, "service", true, "/etc/tap/tap.yml")
	if want := []string{"--config", "/etc/tap/tap.yml"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	got2 := systemdExecStart("/usr/bin/tap", []string{"--print-systemd", "--config=./my tap.yml"}, "/etc/my tap.yml")
	if want := `/usr/bin/tap --config "/etc/my tap.yml"`; got2 != want {
		t.Fatalf("got %s, want %s", got2, want)
	}
}

func TestSystemdExecStart(t *testing.T) {
	got := systemdExecStart("/usr/bin/tap", []string{"--print-systemd", "--proxy", "name=a,listen_http=:1,upstream=http://u,exclude_uri=(?i)a b",
		"--retention", "-1", "--log-level", "debug"}, "")
	want := `/usr/bin/tap --proxy "name=a,listen_http=:1,upstream=http://u,exclude_uri=(?i)a b" --retention -1 --log-level debug`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}
