package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"reflect"
	"regexp"
	"sync"
	"time"

	"go.yaml.in/yaml/v3"
)

// The config file (--config) holds what the flags hold, for setups too big for a command line. It is read again
// whenever it changes: the proxies' rules are applied at once; any other change is reported as needing a restart
// and not applied, so a running proxy never changes its listeners, upstream or logs under its clients.

// unknownKeyRe finds the YAML decoder's wording for a key the layout lacks, which names Go types.
var unknownKeyRe = regexp.MustCompile(`field (\S+) not found in type main\.\w+`)

// configPollInterval is how often the config file is checked for a change.
const configPollInterval = 2 * time.Second

// fileConfig is the config file's layout. Every key is optional except what a proxy needs; defaults are the flags'.
type fileConfig struct {
	ListenAdmin        string      `yaml:"listen_admin"`
	LogJSONL           string      `yaml:"log_jsonl"`
	LogSQLite          string      `yaml:"log_sqlite"`
	RotateSize         string      `yaml:"rotate_size"`
	RotateInterval     string      `yaml:"rotate_interval"`
	Retention          *int        `yaml:"retention"`
	MaxBodySize        string      `yaml:"max_body_size"`
	Cert               string      `yaml:"cert"`
	Key                string      `yaml:"key"`
	AutoCert           bool        `yaml:"auto_cert"`
	InsecureSkipVerify *bool       `yaml:"insecure_skip_verify"`
	LogLevel           string      `yaml:"log_level"`
	HealthPath         string      `yaml:"health_path"`
	MetricsPath        string      `yaml:"metrics_path"`
	S3                 fileS3      `yaml:"s3"`
	Proxies            []fileProxy `yaml:"proxies"`
}

type fileS3 struct {
	Bucket   string `yaml:"bucket"`
	Prefix   string `yaml:"prefix"`
	Endpoint string `yaml:"endpoint"`
}

type fileProxy struct {
	Name        string    `yaml:"name"`
	ListenHTTP  string    `yaml:"listen_http"`
	ListenHTTPS string    `yaml:"listen_https"`
	Upstream    string    `yaml:"upstream"`
	LogJSONL    string    `yaml:"log_jsonl"`
	LogSQLite   string    `yaml:"log_sqlite"`
	BlockStatus int       `yaml:"block_status"`
	Rules       fileRules `yaml:"rules"`
}

type fileRules struct {
	IncludePath []string `yaml:"include_path"`
	ExcludePath []string `yaml:"exclude_path"`
	IncludeURI  []string `yaml:"include_uri"`
	ExcludeURI  []string `yaml:"exclude_uri"`
	BlockURI    []string `yaml:"block_uri"`
}

// loadConfigFile reads and checks a config file. An unknown key is an error, so a misspelt one is not ignored.
func loadConfigFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var fc fileConfig
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&fc); err != nil && !errors.Is(err, io.EOF) {
		return nil, errors.New(unknownKeyRe.ReplaceAllString(err.Error(), `unknown key "$1"`))
	}

	c := &Config{
		ConfigFile:         path,
		ListenAdmin:        fc.ListenAdmin,
		LogJSONL:           fc.LogJSONL,
		LogSQLite:          fc.LogSQLite,
		Retention:          10,
		CertFile:           fc.Cert,
		KeyFile:            fc.Key,
		AutoCert:           fc.AutoCert,
		InsecureSkipVerify: true,
		LogLevel:           or(fc.LogLevel, "info"),
		HealthPath:         or(fc.HealthPath, "/_health"),
		MetricsPath:        or(fc.MetricsPath, "/_metrics"),
		S3Bucket:           fc.S3.Bucket,
		S3Prefix:           fc.S3.Prefix,
		S3Endpoint:         fc.S3.Endpoint,
	}
	if fc.Retention != nil {
		c.Retention = *fc.Retention
	}
	if fc.InsecureSkipVerify != nil {
		c.InsecureSkipVerify = *fc.InsecureSkipVerify
	}
	if c.RotateSize, err = parseSize(or(fc.RotateSize, "100MB")); err != nil {
		return nil, fmt.Errorf("rotate_size: %w", err)
	}
	if c.MaxBodySize, err = parseSize(or(fc.MaxBodySize, "100MB")); err != nil {
		return nil, fmt.Errorf("max_body_size: %w", err)
	}
	if c.RotateInterval, err = time.ParseDuration(or(fc.RotateInterval, "1h")); err != nil {
		return nil, fmt.Errorf("rotate_interval: %w", err)
	}
	for _, fp := range fc.Proxies {
		pc := ProxyConfig{
			Name:              fp.Name,
			ListenHTTP:        fp.ListenHTTP,
			ListenHTTPS:       fp.ListenHTTPS,
			Upstream:          fp.Upstream,
			LogJSONL:          fp.LogJSONL,
			LogSQLite:         fp.LogSQLite,
			BlockStatus:       fp.BlockStatus,
			IncludePathsRegex: fp.Rules.IncludePath,
			ExcludePathsRegex: fp.Rules.ExcludePath,
			IncludeURIRegex:   fp.Rules.IncludeURI,
			ExcludeURIRegex:   fp.Rules.ExcludeURI,
			BlockURIRegex:     fp.Rules.BlockURI,
		}
		if err := checkProxyConfig(&pc); err != nil {
			return nil, err
		}
		if _, err := proxyRules(&pc); err != nil {
			return nil, err
		}
		c.Proxies = append(c.Proxies, pc)
	}
	if err := validateConfig(c); err != nil {
		return nil, err
	}
	return c, nil
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// withoutRules is c with every part that is applied without a restart taken out: what is left must not change
// while the proxy runs.
func withoutRules(c *Config) Config {
	out := *c
	out.ServiceCmd, out.PrintSystemd = "", false
	out.Proxies = make([]ProxyConfig, len(c.Proxies))
	for i, pc := range c.Proxies {
		out.Proxies[i] = ProxyConfig{
			Name: pc.Name, ListenHTTP: pc.ListenHTTP, ListenHTTPS: pc.ListenHTTPS, Upstream: pc.Upstream,
			LogJSONL: pc.LogJSONL, LogSQLite: pc.LogSQLite,
		}
	}
	return out
}

// configWatcher applies the config file's rules whenever the file changes.
type configWatcher struct {
	path    string
	running Config // what the proxies were started with, rules aside
	proxies []*Proxy
	every   time.Duration
	stopCh  chan struct{}
	stopped sync.Once

	mu            sync.Mutex
	modTime       time.Time
	size          int64
	statFailed    bool      // the file could not be found or read
	loadedAt      time.Time // when the rules in force were read
	lastErr       string    // why the newest version of the file was not used ("" if it was)
	restartNeeded bool      // the file changes more than rules: those changes wait for a restart
}

// newConfigWatcher starts from the config the proxies were started with, read from the file just before.
func newConfigWatcher(c *Config, proxies []*Proxy, every time.Duration) *configWatcher {
	w := &configWatcher{path: c.ConfigFile, running: withoutRules(c), proxies: proxies, every: every,
		stopCh: make(chan struct{}), loadedAt: time.Now()}
	if fi, err := os.Stat(w.path); err == nil {
		w.modTime, w.size = fi.ModTime(), fi.Size()
	}
	return w
}

func (w *configWatcher) start() {
	go func() {
		t := time.NewTicker(w.every)
		defer t.Stop()
		for {
			select {
			case <-w.stopCh:
				return
			case <-t.C:
				if err := w.check(); err != nil {
					slog.Error("config file not applied; the rules in force stay", "file", w.path, "error", err)
				}
			}
		}
	}()
}

func (w *configWatcher) stop() {
	w.stopped.Do(func() { close(w.stopCh) })
}

// check reads the file if it changed and applies its rules. On an error nothing changes.
func (w *configWatcher) check() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	fi, err := os.Stat(w.path)
	if err != nil {
		if w.statFailed {
			return nil // reported already
		}
		w.statFailed, w.lastErr = true, err.Error()
		return err
	}
	if !w.statFailed && fi.ModTime().Equal(w.modTime) && fi.Size() == w.size {
		return nil // unchanged (or the version already refused)
	}
	// Remember this version either way: a bad file is reported once, and read again when it is edited.
	w.statFailed, w.modTime, w.size = false, fi.ModTime(), fi.Size()
	c, err := loadConfigFile(w.path)
	if err != nil {
		w.lastErr = err.Error()
		return err
	}

	byName := map[string]*ProxyConfig{}
	for i := range c.Proxies {
		byName[c.Proxies[i].Name] = &c.Proxies[i]
	}
	applied := 0
	for _, p := range w.proxies {
		pc, ok := byName[p.name]
		if !ok {
			continue // a removed proxy keeps running, with its rules, until the restart
		}
		rules, _ := proxyRules(pc) // checked by loadConfigFile
		p.setRules(rules, pc.BlockStatus)
		applied += len(rules)
	}
	w.loadedAt = time.Now()
	w.lastErr = ""
	w.restartNeeded = !reflect.DeepEqual(withoutRules(c), w.running)
	slog.Info("config file rules applied", "file", w.path, "rules", applied)
	if w.restartNeeded {
		slog.Warn("config file changes more than rules; those changes need a restart", "file", w.path)
	}
	return nil
}

// status is what /_rules shows of the file.
func (w *configWatcher) status() map[string]any {
	w.mu.Lock()
	defer w.mu.Unlock()
	s := map[string]any{"path": w.path, "loaded_at": w.loadedAt.Format(time.RFC3339), "restart_needed": w.restartNeeded}
	if w.lastErr != "" {
		s["error"] = w.lastErr
	}
	return s
}

// activeConfig is the watcher of the running process, if --config was given (for /_rules and shutdown).
var activeConfig *configWatcher

func stopConfigWatcher() {
	if activeConfig != nil {
		activeConfig.stop()
	}
}
