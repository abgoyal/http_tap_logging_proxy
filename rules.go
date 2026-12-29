package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

// Rules decide, per request, whether a proxy logs it and whether it forwards it at all. A proxy's rules come from
// its --proxy flag, or from the config file (--config), which is read again when it changes: the new set replaces
// the old one whole, and each request is judged by the set in force when it arrived.

// Rule kinds, as they are written in --proxy and in the rules file.
const (
	kindIncludePath = "include_path" // log only paths matching (with include_uri: matching either)
	kindExcludePath = "exclude_path" // never log paths matching
	kindIncludeURI  = "include_uri"  // as include_path, matched against the path and query
	kindExcludeURI  = "exclude_uri"  // as exclude_path, matched against the path and query
	kindBlockURI    = "block_uri"    // answer with block_status, do not forward (matched against the path and query)
)

var ruleKinds = []string{kindIncludePath, kindExcludePath, kindIncludeURI, kindExcludeURI, kindBlockURI}

// defaultBlockStatus is what a blocked request is answered with: 503 tells a client to come back later.
const defaultBlockStatus = http.StatusServiceUnavailable

// rule is one pattern of one kind.
type rule struct {
	kind    string
	pattern string
	re      *regexp.Regexp
}

// filterRules is one proxy's complete set of rules. Never changed once built.
type filterRules struct {
	includePath []*regexp.Regexp
	excludePath []*regexp.Regexp
	includeURI  []*regexp.Regexp
	excludeURI  []*regexp.Regexp
	block       []*regexp.Regexp
	blockStatus int    // what a blocked request is answered with
	list        []rule // all of them, in order, for /_rules
}

func newFilterRules(rules []rule, blockStatus int) *filterRules {
	if blockStatus == 0 {
		blockStatus = defaultBlockStatus
	}
	fr := &filterRules{list: rules, blockStatus: blockStatus}
	for _, r := range rules {
		switch r.kind {
		case kindIncludePath:
			fr.includePath = append(fr.includePath, r.re)
		case kindExcludePath:
			fr.excludePath = append(fr.excludePath, r.re)
		case kindIncludeURI:
			fr.includeURI = append(fr.includeURI, r.re)
		case kindExcludeURI:
			fr.excludeURI = append(fr.excludeURI, r.re)
		case kindBlockURI:
			fr.block = append(fr.block, r.re)
		}
	}
	return fr
}

// compileRule checks a kind and compiles its pattern.
func compileRule(kind, pattern string) (rule, error) {
	known := false
	for _, k := range ruleKinds {
		known = known || k == kind
	}
	if !known {
		return rule{}, fmt.Errorf("unknown rule kind %q (one of %s)", kind, strings.Join(ruleKinds, ", "))
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return rule{}, fmt.Errorf("%s %q: %w", kind, pattern, err)
	}
	return rule{kind: kind, pattern: pattern, re: re}, nil
}

// requestURI is what the _uri kinds match: the path and the query, as the client sent them.
func requestURI(r *http.Request) string {
	return r.URL.RequestURI()
}

func anyMatch(res []*regexp.Regexp, s string) bool {
	for _, re := range res {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// shouldLog: with any include rule, the request must match one of them (a path rule by its path, a uri rule by
// its path and query); and it must match no exclude rule.
func (fr *filterRules) shouldLog(r *http.Request) bool {
	path, uri := r.URL.Path, requestURI(r)
	if len(fr.includePath) > 0 || len(fr.includeURI) > 0 {
		if !anyMatch(fr.includePath, path) && !anyMatch(fr.includeURI, uri) {
			return false
		}
	}
	return !anyMatch(fr.excludePath, path) && !anyMatch(fr.excludeURI, uri)
}

// blocked reports whether the request is to be answered by the proxy instead of forwarded.
func (fr *filterRules) blocked(r *http.Request) bool {
	return anyMatch(fr.block, requestURI(r))
}

// proxyRules compiles a proxy's rules from its configuration.
func proxyRules(pc *ProxyConfig) ([]rule, error) {
	var rules []rule
	for _, kp := range []struct {
		kind     string
		patterns []string
	}{
		{kindIncludePath, pc.IncludePathsRegex}, {kindExcludePath, pc.ExcludePathsRegex},
		{kindIncludeURI, pc.IncludeURIRegex}, {kindExcludeURI, pc.ExcludeURIRegex}, {kindBlockURI, pc.BlockURIRegex},
	} {
		for _, pattern := range kp.patterns {
			r, err := compileRule(kp.kind, pattern)
			if err != nil {
				return nil, fmt.Errorf("proxy %q: %w", pc.Name, err)
			}
			rules = append(rules, r)
		}
	}
	return rules, nil
}

// rulesByProxy lists the rules in force, per proxy.
func rulesByProxy(proxies []*Proxy) map[string]any {
	out := map[string]any{}
	for _, p := range proxies {
		list := []map[string]string{}
		for _, r := range p.rules.Load().list {
			list = append(list, map[string]string{"kind": r.kind, "pattern": r.pattern})
		}
		out[p.name] = map[string]any{"rules": list, "block_status": p.rules.Load().blockStatus}
	}
	return out
}
