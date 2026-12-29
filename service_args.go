package main

import "strings"

// Installing as a service (Windows "--service install", Linux "--print-systemd") hands the service the flags the
// install was run with, as they were given, so none is lost (retention, rotation, the rules file, any flag added
// later) and nothing has to list them.

// argsWithout is args without the named flag (in any of its forms: -f, --f, -f=v, --f=v; with hasValue, also the
// "-f v" form's value).
func argsWithout(args []string, name string, hasValue bool) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			n := strings.TrimLeft(a, "-")
			if n == name {
				if hasValue && i+1 < len(args) {
					i++ // its value
				}
				continue
			}
			if strings.HasPrefix(n, name+"=") {
				continue
			}
		}
		out = append(out, a)
	}
	return out
}

// installArgs is args without the install's own flag (drop), and with the config file named by its absolute path,
// which parseFlags made it: a service does not start in the directory the install ran from.
func installArgs(args []string, drop string, dropHasValue bool, configFile string) []string {
	out := argsWithout(args, drop, dropHasValue)
	if configFile != "" {
		out = append(argsWithout(out, "config", true), "--config", configFile)
	}
	return out
}

// systemdExecStart is the ExecStart line for --print-systemd: the executable and the flags it was run with.
func systemdExecStart(exe string, args []string, configFile string) string {
	parts := []string{systemdArg(exe)}
	for _, a := range installArgs(args, "print-systemd", false, configFile) {
		parts = append(parts, systemdArg(a))
	}
	return strings.Join(parts, " ")
}

// systemdArg quotes one argument for a unit file: % and $ are systemd's own, so they are doubled; an argument with
// a space, a quote or a backslash goes in double quotes, with those escaped.
func systemdArg(a string) string {
	a = strings.ReplaceAll(a, "%", "%%")
	a = strings.ReplaceAll(a, "$", "$$")
	if a == "" || strings.ContainsAny(a, " \t\"'\\") {
		a = `"` + strings.ReplaceAll(strings.ReplaceAll(a, `\`, `\\`), `"`, `\"`) + `"`
	}
	return a
}
