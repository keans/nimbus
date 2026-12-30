//go:build linux

package service

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
)

// unitDir is where systemd units are installed.
var unitDir = "/etc/systemd/system/"

func unitPath(u Unit) string { return unitDir + u.Name + ".service" }

// Install writes the unit, enables it at boot and (re)starts it.
func Install(s Spec) error {
	unit, err := SystemdUnit(s)
	if err != nil {
		return err
	}
	u := s.unit()
	if err := writeFile(unitPath(u), unit); err != nil {
		return err
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := run("systemctl", "enable", u.Name); err != nil {
		return err
	}
	return run("systemctl", "restart", u.Name)
}

// Uninstall stops and disables the service and removes the unit.
func Uninstall(u Unit) error {
	if _, err := os.Stat(unitPath(u)); errors.Is(err, fs.ErrNotExist) {
		return ErrNotInstalled
	}
	if err := run("systemctl", "disable", "--now", u.Name); err != nil {
		return err
	}
	if err := os.Remove(unitPath(u)); err != nil {
		return err
	}
	return run("systemctl", "daemon-reload")
}

// StartHint tells the user how to start the installed service again.
func StartHint(u Unit) string { return "sudo systemctl start " + u.Name }

// StopHint tells the user how to stop the running service.
func StopHint(u Unit) string { return "sudo systemctl stop " + u.Name }

// LogHint tells the user where the service logs.
func LogHint(u Unit) string { return "journalctl -u " + u.Name }

// EnsureUser creates the system user name, with its own group, home and
// no login shell, unless it exists (ADR-0058). It reports whether it did.
func EnsureUser(name, home string) (bool, error) {
	if !validUser(name) {
		return false, fmt.Errorf("user %q: want a plain user name", name)
	}
	if _, err := user.Lookup(name); err == nil {
		return false, nil
	}
	shell := "/bin/false"
	for _, s := range []string{"/usr/sbin/nologin", "/sbin/nologin"} {
		if _, err := os.Stat(s); err == nil {
			shell = s
			break
		}
	}
	err := run("useradd", "--system", "--user-group", "--home-dir", home, "--no-create-home", "--shell", shell, name)
	return err == nil, err
}
