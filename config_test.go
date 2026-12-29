package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const sampleConfig = `
# a device listener in front of a legacy server
listen_admin: 127.0.0.1:0
log_sqlite: /var/log/tap/
rotate_interval: 24h
retention: -1
proxies:
  - name: devices
    listen_http: 127.0.0.1:0
    upstream: http://localhost:9082
    block_status: 429
    rules:
      include_uri:
        - '(?i)^/iclock/cdata\.aspx\?.*table=BIODATA'
      exclude_path: ['^/health', '^/ready']
      block_uri:
        - 'SN=A1,B2&table=ATTLOG'
`

func writeConfig(t *testing.T, dir, body string) string {
	t.Helper()
	path := filepath.Join(dir, "tap.yml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConfigFile(t *testing.T) {
	c, err := loadConfigFile(writeConfig(t, t.TempDir(), sampleConfig))
	if err != nil {
		t.Fatal(err)
	}
	if c.Retention != -1 || c.RotateInterval != 24*time.Hour || c.LogSQLite != "/var/log/tap/" {
		t.Errorf("globals: retention %d, rotate_interval %v, log_sqlite %q", c.Retention, c.RotateInterval, c.LogSQLite)
	}
	// What the file leaves out takes the flags' defaults.
	if c.RotateSize != 100*1024*1024 || c.MaxBodySize != 100*1024*1024 || !c.InsecureSkipVerify || c.LogLevel != "info" ||
		c.HealthPath != "/_health" || c.MetricsPath != "/_metrics" {
		t.Errorf("defaults: %+v", c)
	}
	if len(c.Proxies) != 1 {
		t.Fatalf("proxies: %+v", c.Proxies)
	}
	pc := c.Proxies[0]
	if pc.Name != "devices" || pc.BlockStatus != 429 || len(pc.IncludeURIRegex) != 1 || len(pc.ExcludePathsRegex) != 2 ||
		pc.BlockURIRegex[0] != "SN=A1,B2&table=ATTLOG" {
		t.Errorf("proxy: %+v", pc)
	}
	if pc.IncludeURIRegex[0] != `(?i)^/iclock/cdata\.aspx\?.*table=BIODATA` {
		t.Errorf("a single-quoted pattern changed: %q", pc.IncludeURIRegex[0])
	}
}

func TestLoadConfigFile_UnknownKeyMessage(t *testing.T) {
	_, err := loadConfigFile(writeConfig(t, t.TempDir(), "log_jsonl: x\nproxies:\n  - name: d\n    listen_htp: :1\n"))
	if err == nil || !strings.Contains(err.Error(), `line 4: unknown key "listen_htp"`) {
		t.Fatalf("got %v", err)
	}
}

func TestLoadConfigFile_Errors(t *testing.T) {
	proxy := "proxies:\n  - name: d\n    listen_http: :1\n    upstream: http://u\n"
	for name, body := range map[string]string{
		"unknown key":       "listen_admn: :9090\nlog_jsonl: x\n" + proxy,
		"unknown rule kind": "log_jsonl: x\n" + proxy + "    rules:\n      drop_uri: [x]\n",
		"bad regex":         "log_jsonl: x\n" + proxy + "    rules:\n      block_uri: ['(']\n",
		"no proxy":          "log_jsonl: x\n",
		"no log":            proxy,
		"no upstream":       "log_jsonl: x\nproxies:\n  - name: d\n    listen_http: :1\n",
		"bad name":          "log_jsonl: x\nproxies:\n  - name: 1d\n    listen_http: :1\n    upstream: http://u\n",
		"bad block_status":  "log_jsonl: x\n" + proxy + "    block_status: 42\n",
		"bad size":          "log_jsonl: x\nrotate_size: lots\n" + proxy,
		"same port twice":   "log_jsonl: x\n" + proxy + "  - name: e\n    listen_http: :1\n    upstream: http://u\n",
		"empty file":        "",
	} {
		if _, err := loadConfigFile(writeConfig(t, t.TempDir(), body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The watcher applies changed rules at once, keeps the rules in force when the file is wrong or gone, and reports
// other changes as needing a restart without applying them.
func TestConfigWatcher_Reload(t *testing.T) {
	var hits atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("OK"))
	}))
	defer upstream.Close()
	proxy := startTestProxyWithOptions(t, testProxyOptions{name: "devices", upstream: upstream.URL})
	defer proxy.Close()

	dir := t.TempDir()
	conf := func(listen, rules string) string {
		return "log_jsonl: " + filepath.Join(dir, "x.jsonl") + "\nproxies:\n  - name: devices\n    listen_http: " + listen +
			"\n    upstream: " + upstream.URL + "\n" + rules
	}
	stamp := 0
	write := func(body string) {
		t.Helper()
		path := writeConfig(t, dir, body)
		stamp++ // a later mtime each time, even on coarse file systems
		later := time.Now().Add(time.Duration(stamp) * time.Second)
		_ = os.Chtimes(path, later, later)
	}

	write(conf("127.0.0.1:0", ""))
	c, err := loadConfigFile(filepath.Join(dir, "tap.yml"))
	if err != nil {
		t.Fatal(err)
	}
	w := newConfigWatcher(c, []*Proxy{proxy.proxy}, time.Hour)

	write(conf("127.0.0.1:0", "    rules:\n      block_uri: ['SN=A1']\n"))
	if err := w.check(); err != nil {
		t.Fatal(err)
	}
	if s := get(t, proxy.URL()+"/x?SN=A1"); s != http.StatusServiceUnavailable {
		t.Fatalf("after adding the block: status %d", s)
	}
	if w.status()["restart_needed"] != false {
		t.Fatalf("a rules-only change asks for a restart: %v", w.status())
	}

	write(conf("127.0.0.1:0", "    rules:\n      block_uri: ['(']\n"))
	if err := w.check(); err == nil {
		t.Fatal("a broken file was accepted")
	}
	if s := get(t, proxy.URL()+"/x?SN=A1"); s != http.StatusServiceUnavailable {
		t.Fatalf("after a broken edit: status %d, want the block kept", s)
	}
	if w.status()["error"] == nil {
		t.Fatalf("status does not report the broken file: %v", w.status())
	}

	// A new listen address waits for a restart; the rules in the same edit apply now.
	write(conf("127.0.0.1:1", ""))
	if err := w.check(); err != nil {
		t.Fatal(err)
	}
	if s := get(t, proxy.URL()+"/x?SN=A1"); s != http.StatusOK {
		t.Fatalf("after removing the block: status %d", s)
	}
	if w.status()["restart_needed"] != true {
		t.Fatalf("a listen change is not reported as needing a restart: %v", w.status())
	}

	write(conf("127.0.0.1:0", "    rules:\n      block_uri: ['SN=A1']\n"))
	_ = w.check()
	if w.status()["restart_needed"] != false {
		t.Fatalf("back to the running settings, still asks for a restart: %v", w.status())
	}
	_ = os.Remove(filepath.Join(dir, "tap.yml"))
	if err := w.check(); err == nil {
		t.Fatal("a missing file was not reported")
	}
	if s := get(t, proxy.URL()+"/x?SN=A1"); s != http.StatusServiceUnavailable {
		t.Fatalf("after the file went: status %d, want the rules kept", s)
	}
	if err := w.check(); err != nil {
		t.Fatal("a missing file was reported again")
	}
}

// The polling loop picks a change up by itself.
func TestConfigWatcher_Polls(t *testing.T) {
	upstream := newTestUpstream(t)
	defer upstream.Close()
	proxy := startTestProxyWithOptions(t, testProxyOptions{name: "devices", upstream: upstream.URL()})
	defer proxy.Close()
	dir := t.TempDir()
	base := "log_jsonl: " + filepath.Join(dir, "x.jsonl") + "\nproxies:\n  - name: devices\n    listen_http: 127.0.0.1:0\n    upstream: " +
		upstream.URL() + "\n"
	path := writeConfig(t, dir, base)
	c, err := loadConfigFile(path)
	if err != nil {
		t.Fatal(err)
	}
	w := newConfigWatcher(c, []*Proxy{proxy.proxy}, 20*time.Millisecond)
	w.start()
	defer w.stop()
	time.Sleep(50 * time.Millisecond)
	writeConfig(t, dir, base+"    rules:\n      block_uri: ['^/p']\n")
	deadline := time.Now().Add(3 * time.Second)
	for get(t, proxy.URL()+"/p") != http.StatusServiceUnavailable {
		if time.Now().After(deadline) {
			t.Fatal("the change was not picked up")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(w.status()["path"].(string), "tap.yml") {
		t.Fatalf("status: %v", w.status())
	}
}
