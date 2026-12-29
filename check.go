package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
)

// --check reads and checks a configuration (a config file or the flags) without starting anything, so a file can be
// tried before a proxy uses it. It checks everything a start reads and does not need to bind or connect: the file
// parses with known keys, the rules compile, names, addresses and upstreams are well formed, certificate files can
// be read, and every log can be written where it goes.

// checkListenAddr reports whether addr is a host:port a listener can be given (host may be empty).
func checkListenAddr(addr string) error {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
		return fmt.Errorf("port %q is not a port number", port)
	}
	return nil
}

// checkUpstream reports whether u is an http or https URL with a host.
func checkUpstream(u string) error {
	parsed, err := url.Parse(u)
	if err != nil {
		return err
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return fmt.Errorf("%q: the scheme must be http or https", u)
	}
	if parsed.Host == "" {
		return fmt.Errorf("%q has no host", u)
	}
	return nil
}

// checkReadable reports whether a file can be opened for reading.
func checkReadable(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	return f.Close()
}

// checkWritableDir reports whether a log file can be created at path: the writers create missing directories, so
// the nearest directory that exists must take a new file.
func checkWritableDir(path string) error {
	dir := filepath.Dir(path)
	for {
		info, err := os.Stat(dir)
		if err == nil {
			if !info.IsDir() {
				return fmt.Errorf("%s is not a directory", dir)
			}
			break
		}
		if !os.IsNotExist(err) {
			return err
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return fmt.Errorf("no directory of %s exists", path)
		}
		dir = parent
	}
	f, err := os.CreateTemp(dir, ".http-tap-check-*")
	if err != nil {
		return fmt.Errorf("cannot write in %s: %w", dir, err)
	}
	name := f.Name()
	_ = f.Close()
	return os.Remove(name)
}

// logPaths is where a proxy's logs go, as initProxies resolves them.
func logPaths(c *Config, pc *ProxyConfig) []string {
	var out []string
	jsonl := pc.LogJSONL
	if jsonl == "" {
		jsonl = resolveLogPath(c.LogJSONL, pc.Name, ".jsonl")
	}
	sqlite := pc.LogSQLite
	if sqlite == "" {
		sqlite = resolveLogPath(c.LogSQLite, pc.Name, ".db")
	}
	for _, p := range []string{jsonl, sqlite} {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// checkFiles checks what a start reads or writes on disk: certificates, and where every log goes.
func checkFiles(c *Config) []error {
	var errs []error
	for _, f := range []struct{ what, path string }{{"cert", c.CertFile}, {"key", c.KeyFile}} {
		if f.path != "" {
			if err := checkReadable(f.path); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", f.what, err))
			}
		}
	}
	seen := map[string]bool{}
	for i := range c.Proxies {
		for _, p := range logPaths(c, &c.Proxies[i]) {
			if seen[p] {
				continue
			}
			seen[p] = true
			if err := checkWritableDir(p); err != nil {
				errs = append(errs, fmt.Errorf("log %s: %w", p, err))
			}
		}
	}
	return errs
}

// runCheck reports on a configuration that parsed and validated, and returns the exit code.
func runCheck(c *Config, out io.Writer) int {
	errs := checkFiles(c)
	if len(errs) > 0 {
		_, _ = fmt.Fprintln(out, "config NOT OK:")
		for _, err := range errs {
			_, _ = fmt.Fprintln(out, "  "+err.Error())
		}
		return 1
	}
	source := "flags"
	if c.ConfigFile != "" {
		source = c.ConfigFile
	}
	_, _ = fmt.Fprintf(out, "config OK: %s\n", source)
	for i := range c.Proxies {
		pc := &c.Proxies[i]
		rules, _ := proxyRules(pc) // compiled by validation already
		listen := pc.ListenHTTP
		if pc.ListenHTTPS != "" {
			listen = joinNonEmpty(listen, pc.ListenHTTPS+" (https)")
		}
		_, _ = fmt.Fprintf(out, "  proxy %s: %s -> %s, %d rules, logs %v\n", pc.Name, listen, pc.Upstream, len(rules), logPaths(c, pc))
	}
	return 0
}

func joinNonEmpty(a, b string) string {
	if a == "" {
		return b
	}
	return a + ", " + b
}

// errCertWithoutKey is a certificate given without its key, or a key without its certificate.
var errCertWithoutKey = errors.New("cert and key go together: give both or neither")
