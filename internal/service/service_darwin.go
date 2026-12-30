//go:build darwin

package service

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

// Label is the launchd job label of u.
func Label(u Unit) string { return "com.github.keans." + u.Name }

// plistDir is where launchd daemons are installed.
var plistDir = "/Library/LaunchDaemons/"

func plistPath(u Unit) string { return plistDir + Label(u) + ".plist" }

// Install writes the plist and (re)loads it, which starts the agent now and
// at every boot.
func Install(s Spec) error {
	u := s.unit()
	plist, err := LaunchdPlist(Label(u), s)
	if err != nil {
		return err
	}
	if err := writeFile(plistPath(u), plist); err != nil {
		return err
	}
	_ = run("launchctl", "bootout", "system/"+Label(u)) // not loaded yet: fine
	return run("launchctl", "bootstrap", "system", plistPath(u))
}

// Uninstall unloads the daemon and removes the plist.
func Uninstall(u Unit) error {
	if _, err := os.Stat(plistPath(u)); errors.Is(err, fs.ErrNotExist) {
		return ErrNotInstalled
	}
	_ = run("launchctl", "bootout", "system/"+Label(u)) // already stopped: fine
	return os.Remove(plistPath(u))
}

// StartHint tells the user how to start the installed service again.
func StartHint(u Unit) string { return "sudo launchctl kickstart system/" + Label(u) }

// StopHint tells the user how to stop the running service.
func StopHint(u Unit) string { return "sudo launchctl kill TERM system/" + Label(u) }

// LogHint tells the user where the service logs.
func LogHint(u Unit) string { return u.Log }

// EnsureUser refuses: on macOS the server runs as root (ADR-0058).
func EnsureUser(name, _ string) (bool, error) {
	return false, fmt.Errorf("--user %s: on macOS the server runs as root; pass --user root", name)
}
