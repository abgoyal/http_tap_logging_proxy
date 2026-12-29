package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCheckProxyConfig_WellFormed(t *testing.T) {
	for name, pc := range map[string]ProxyConfig{
		"upstream without scheme": {Name: "d", ListenHTTP: ":1", Upstream: "localhost:9082"},
		"upstream ftp":            {Name: "d", ListenHTTP: ":1", Upstream: "ftp://h"},
		"upstream without host":   {Name: "d", ListenHTTP: ":1", Upstream: "http://"},
		"listen without port":     {Name: "d", ListenHTTP: "localhost", Upstream: "http://h"},
		"listen port too big":     {Name: "d", ListenHTTP: ":70000", Upstream: "http://h"},
		"listen port not number":  {Name: "d", ListenHTTPS: ":https", Upstream: "http://h"},
	} {
		if err := checkProxyConfig(&pc); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ok := ProxyConfig{Name: "d", ListenHTTP: "127.0.0.1:9083", ListenHTTPS: ":8443", Upstream: "https://h:9082/base"}
	if err := checkProxyConfig(&ok); err != nil {
		t.Errorf("a good proxy refused: %v", err)
	}
}

func TestValidateConfig_CertAndAdmin(t *testing.T) {
	base := Config{LogJSONL: "x", Proxies: []ProxyConfig{{Name: "d", ListenHTTP: ":1", Upstream: "http://h"}}}
	c := base
	c.CertFile = "cert.pem"
	if validateConfig(&c) == nil {
		t.Error("a cert without its key accepted")
	}
	c = base
	c.ListenAdmin = "9090"
	if validateConfig(&c) == nil {
		t.Error("listen_admin without a port accepted")
	}
}

func TestRunCheck(t *testing.T) {
	dir := t.TempDir()
	c := &Config{
		ConfigFile: filepath.Join(dir, "tap.yml"),
		LogSQLite:  filepath.Join(dir, "logs", "new") + string(filepath.Separator), // not there yet: created at start
		Proxies:    []ProxyConfig{{Name: "devices", ListenHTTP: ":9083", Upstream: "http://h:9082", IncludeURIRegex: []string{"x"}}},
	}
	var out bytes.Buffer
	if code := runCheck(c, &out); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "config OK") || !strings.Contains(out.String(), "proxy devices: :9083 -> http://h:9082, 1 rules") {
		t.Errorf("summary: %s", out.String())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("the check left files behind: %v", entries)
	}

	// A log under a file, and a certificate that is not there.
	blocker := filepath.Join(dir, "afile")
	_ = os.WriteFile(blocker, nil, 0o644)
	c.LogSQLite = ""
	c.Proxies[0].LogJSONL = filepath.Join(blocker, "x.jsonl")
	c.CertFile, c.KeyFile = filepath.Join(dir, "no-cert.pem"), filepath.Join(dir, "no-key.pem")
	out.Reset()
	if code := runCheck(c, &out); code != 1 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	for _, want := range []string{"config NOT OK", "cert:", "key:", "is not a directory"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report lacks %q: %s", want, out.String())
		}
	}
}

func TestCheckWritableDir_ReadOnly(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("permission bits do not stop this user")
	}
	dir := t.TempDir()
	ro := filepath.Join(dir, "ro")
	_ = os.Mkdir(ro, 0o555)
	defer func() { _ = os.Chmod(ro, 0o755) }()
	if err := checkWritableDir(filepath.Join(ro, "x.db")); err == nil {
		t.Error("a read-only directory passed")
	}
}
