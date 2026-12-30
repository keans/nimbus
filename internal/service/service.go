// Package service installs the agent (ADR-0021) and the coordination server
// (ADR-0040) as system services: systemd units on Linux, launchd daemons on
// macOS. Platform code lives behind
// build tags, as in netcfg (ADR-0010).
package service

import (
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/keans/nimbus/internal/atomicfile"
)

// Name is the systemd unit name of the agent and the base of the launchd
// labels.
const Name = "nimbus"

// Unit is one of the services: the agent or the coordination server.
type Unit struct {
	Name        string // systemd unit name; launchd label suffix
	Description string
	Command     string // what installs it, for the header comment
	Remove      string // what removes it
	Log         string // launchd's log file
}

// The services Nimbus installs (ADR-0021, ADR-0040).
var (
	Agent = Unit{Name: Name, Description: "Nimbus mesh agent", Command: "nimbus service install",
		Remove: "nimbus service uninstall", Log: "/var/log/nimbus.log"}
	Server = Unit{Name: Name + "-server", Description: "Nimbus coordination server", Command: "nimbus server init",
		Remove: "nimbus server uninstall", Log: "/var/log/nimbus-server.log"}
)

// Spec is the command the service runs.
type Spec struct {
	Unit Unit     // zero: Agent
	Exe  string   // absolute path of the nimbus binary
	Args []string // arguments, e.g. up --state-dir /var/lib/nimbus
	// User runs the service as this user instead of root, with only the
	// right to bind ports below 1024 (ADR-0058). systemd only.
	User string
}

func (s Spec) unit() Unit {
	if s.Unit.Name == "" {
		return Agent
	}
	return s.Unit
}

// run executes a service-manager command; replaced in tests.
var run = func(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// CheckExe makes sure only root can replace the binary a root service runs:
// the file and its directory must be owned by root and not writable by
// group or others. Otherwise any user who can write there gains root.
func CheckExe(path string) error {
	for _, p := range []string{path, filepath.Dir(path)} {
		fi, err := os.Stat(p)
		if err != nil {
			return err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("cannot read the owner of %s", p)
		}
		if st.Uid != 0 || fi.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s must be owned by root and writable only by root, because the service runs it as root; "+
				"copy the binary to /usr/local/bin first (sudo install -m 0755 nimbus /usr/local/bin/)", p)
		}
	}
	return nil
}

// safeArg reports whether s can be written into a unit file or plist
// without quoting. Paths with spaces, quotes, '%' or '$' are refused rather
// than escaped.
func safeArg(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return r <= ' ' || r == 0x7f || strings.ContainsRune(`"'\%$;`, r)
	})
}

func (s Spec) validate() error {
	if !filepath.IsAbs(s.Exe) {
		return fmt.Errorf("binary path %q is not absolute", s.Exe)
	}
	if s.User != "" && !validUser(s.User) {
		return fmt.Errorf("user %q: want a plain user name", s.User)
	}
	for _, a := range append([]string{s.Exe}, s.Args...) {
		if !safeArg(a) {
			return fmt.Errorf("%q contains spaces or special characters; use a plain path", a)
		}
	}
	return nil
}

// SystemdUnit renders the systemd unit for s.
func SystemdUnit(s Spec) (string, error) {
	if err := s.validate(); err != nil {
		return "", err
	}
	u := s.unit()
	user := ""
	if s.User != "" && s.User != "root" {
		// Ports below 1024 (ACME needs 443) and nothing else root could.
		user = fmt.Sprintf("User=%s\nGroup=%s\nAmbientCapabilities=CAP_NET_BIND_SERVICE\n"+
			"CapabilityBoundingSet=CAP_NET_BIND_SERVICE\nNoNewPrivileges=yes\n", s.User, s.User)
	}
	return fmt.Sprintf(`# Installed by '%s'; remove with '%s'.
[Unit]
Description=%s
Wants=network-online.target
After=network-online.target

[Service]
%sExecStart=%s
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`, u.Command, u.Remove, u.Description, user, strings.Join(append([]string{s.Exe}, s.Args...), " ")), nil
}

// validUser accepts the user names useradd accepts by default.
func validUser(name string) bool {
	if name == "" || len(name) > 32 || name[0] == '-' {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// LaunchdPlist renders the launchd daemon plist for s with the given label.
// KeepAlive restarts the agent after a failure but not after a clean exit,
// so 'nimbus down' keeps it down until the next boot.
func LaunchdPlist(label string, s Spec) (string, error) {
	if err := s.validate(); err != nil {
		return "", err
	}
	esc := func(v string) string {
		var b strings.Builder
		xml.EscapeText(&b, []byte(v))
		return b.String()
	}
	var args strings.Builder
	for _, a := range append([]string{s.Exe}, s.Args...) {
		fmt.Fprintf(&args, "\t\t<string>%s</string>\n", esc(a))
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- Installed by '%s'; remove with '%s'. -->
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
%s	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ThrottleInterval</key>
	<integer>5</integer>
	<key>StandardErrorPath</key>
	<string>%s</string>
</dict>
</plist>
`, esc(s.unit().Command), esc(s.unit().Remove), esc(label), args.String(), esc(s.unit().Log)), nil
}

// writeFile writes a root-owned config file with mode 0644.
func writeFile(path, content string) error {
	return atomicfile.Write(path, []byte(content), 0o644)
}

// ErrNotInstalled is returned by Uninstall when there is nothing to remove.
var ErrNotInstalled = errors.New("the service is not installed")

// PackageFiles are the service files the release packages ship
// (ADR-0059), rendered like the one 'nimbus service install' writes, for
// the binary at exe. Keyed by file name. The agent's unit runs 'up' from
// the remembered settings, so it starts once the node has joined. The
// server's unit is not shipped: 'nimbus server init' writes it, with the
// server's user (ADR-0058).
func PackageFiles(exe string) (map[string]string, error) {
	u := Agent
	u.Command, u.Remove = "the nimbus package", "the package manager"
	agent, err := SystemdUnit(Spec{Unit: u, Exe: exe, Args: []string{"up", "--state-dir", "/var/lib/nimbus"}})
	if err != nil {
		return nil, err
	}
	return map[string]string{Agent.Name + ".service": agent}, nil
}
