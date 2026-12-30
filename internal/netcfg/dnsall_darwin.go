//go:build darwin

package netcfg

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
)

// All names through the exit node on macOS (ADR-0062). The system's
// default resolver is the primary network service's: the agent replaces
// that service's DNS in the dynamic store, where the DHCP client and the
// network settings put it, and keeps the originals in a backup file. The
// dynamic store is rebuilt at boot, so the backup lives in /var/run,
// which is too: it outlives a crashed agent, not a reboot, and the next
// start restores from it.

// dnsBackup is where the replaced keys wait; tests change it.
var dnsBackup = "/var/run/nimbus-dns.json"

// runScutil runs scutil commands; tests replace it.
var runScutil = scutil

// dnsValue is one entry of a DNS dictionary in the dynamic store.
type dnsValue struct {
	Array  bool     `json:"array,omitempty"`
	Number bool     `json:"number,omitempty"`
	Values []string `json:"values"`
}

// dnsDict is a DNS dictionary; nil for a key that did not exist.
type dnsDict map[string]dnsValue

type dnsSaved struct {
	Keys map[string]dnsDict `json:"keys"`
}

// Keys whose values are numbers, not strings.
var dnsNumbers = []string{"SearchOrder", "ServerPort", "ServerTimeout", "SupplementalMatchDomainsNoSearch", "SupplementalMatchOrder"}

var primaryService = regexp.MustCompile(`(?m)^\s*PrimaryService : (\S+)$`)

// overridePrimaryDNS points the primary service's DNS at server,
// searching domain, and returns the undo.
func overridePrimaryDNS(server netip.Addr, domain string) (func() error, error) {
	if err := restorePrimaryDNS(); err != nil {
		return nil, err
	}
	keys, err := primaryDNSKeys()
	if err != nil {
		return nil, err
	}
	saved := dnsSaved{Keys: map[string]dnsDict{}}
	for _, k := range keys {
		out, err := runScutil("show " + k + "\n")
		if err != nil {
			return nil, err
		}
		saved.Keys[k] = parseScutilDict(out)
	}
	// The backup first: once the keys are ours, the originals must be
	// recoverable.
	if err := saveDNSBackup(saved); err != nil {
		return nil, err
	}
	ours := ourDNS(server, domain)
	var cmds strings.Builder
	for _, k := range keys {
		// Setup holds DNS servers set by hand, which win over State: only
		// then is it replaced too.
		if k == keys[0] || saved.Keys[k] != nil {
			cmds.WriteString(setScutilDict(k, ours))
		}
	}
	if err := applyScutil(cmds.String()); err != nil {
		_ = restorePrimaryDNS()
		return nil, err
	}
	return restorePrimaryDNS, nil
}

// primaryDNSKeys are the State and Setup DNS keys of the primary service.
func primaryDNSKeys() ([2]string, error) {
	out, err := runScutil("show State:/Network/Global/IPv4\n")
	if err != nil {
		return [2]string{}, err
	}
	m := primaryService.FindStringSubmatch(out)
	if m == nil {
		return [2]string{}, errors.New("no primary network service to take the DNS of")
	}
	return [2]string{"State:/Network/Service/" + m[1] + "/DNS", "Setup:/Network/Service/" + m[1] + "/DNS"}, nil
}

func ourDNS(server netip.Addr, domain string) dnsDict {
	return dnsDict{"ServerAddresses": {Array: true, Values: []string{server.String()}},
		"SearchDomains": {Array: true, Values: []string{domain}}}
}

func saveDNSBackup(saved dnsSaved) error {
	b, err := json.Marshal(saved)
	if err == nil {
		err = writeSynced(dnsBackup, b, 0o600)
	}
	if err != nil {
		return fmt.Errorf("back up the system's DNS: %w", err)
	}
	return nil
}

// loadDNSBackup reads the backup of the system's DNS. ok is false if
// there is none or it cannot be read; an unparsable one is ok, with an
// error.
func loadDNSBackup() (saved dnsSaved, ok bool, err error) {
	b, err := os.ReadFile(dnsBackup)
	if errors.Is(err, fs.ErrNotExist) {
		return saved, false, nil
	}
	if err != nil {
		return saved, false, err
	}
	if err := json.Unmarshal(b, &saved); err != nil {
		return saved, true, fmt.Errorf("read %s: %w", dnsBackup, err)
	}
	return saved, true, nil
}

// applyScutil runs scutil commands that change the DNS, then flushes the
// DNS cache.
func applyScutil(cmds string) error {
	if _, err := runScutil(cmds); err != nil {
		return err
	}
	flushDNSCache()
	return nil
}

// keepPrimaryDNS takes the DNS over again if something changed it since
// overridePrimaryDNS (ADR-0064): the DHCP client or the network settings
// rewrote a key, or another service became the primary one. A rewritten
// key's new value becomes the original that the undo puts back; a new
// primary service gets the old one its DNS back first. It does nothing
// while the DNS is not taken over.
func keepPrimaryDNS(server netip.Addr, domain string) (bool, error) {
	saved, ok, err := loadDNSBackup()
	if !ok {
		return false, err
	}
	keys, kerr := primaryDNSKeys()
	if kerr != nil {
		return false, kerr
	}
	if _, known := saved.Keys[keys[0]]; err != nil || !known {
		// Another primary service, or an unreadable backup.
		if _, err := overridePrimaryDNS(server, domain); err != nil {
			return false, err
		}
		return true, nil
	}
	ours := ourDNS(server, domain)
	var cmds strings.Builder
	backup := false
	for _, k := range keys {
		out, err := runScutil("show " + k + "\n")
		if err != nil {
			return false, err
		}
		cur := parseScutilDict(out)
		switch {
		case slices.Equal(cur["ServerAddresses"].Values, ours["ServerAddresses"].Values):
			continue // still ours
		case k == keys[1] && cur == nil:
			// No servers set by hand (any more): nothing to replace, and
			// nothing to put back.
			if saved.Keys[k] != nil {
				saved.Keys[k], backup = nil, true
			}
			continue
		}
		saved.Keys[k], backup = cur, true
		cmds.WriteString(setScutilDict(k, ours))
	}
	if !backup {
		return false, nil
	}
	if err := saveDNSBackup(saved); err != nil {
		return false, err
	}
	if cmds.Len() == 0 {
		return false, nil
	}
	if err := applyScutil(cmds.String()); err != nil {
		return false, err
	}
	return true, nil
}

// restorePrimaryDNS puts back what overridePrimaryDNS replaced, if a
// backup is there, and drops the backup.
func restorePrimaryDNS() error {
	saved, ok, err := loadDNSBackup()
	if !ok {
		return err
	}
	if err != nil {
		_ = os.Remove(dnsBackup) // unreadable: nothing to restore from
		return err
	}
	var cmds strings.Builder
	for _, k := range slices.Sorted(maps.Keys(saved.Keys)) {
		if d := saved.Keys[k]; d == nil {
			fmt.Fprintf(&cmds, "remove %s\n", k)
		} else {
			cmds.WriteString(setScutilDict(k, d))
		}
	}
	if err := applyScutil(cmds.String()); err != nil {
		return fmt.Errorf("restore the system's DNS: %w", err)
	}
	return os.Remove(dnsBackup)
}

// parseScutilDict reads the scalars and arrays of scalars of a dictionary
// as 'show' prints it; nil for "No such key". Nested dictionaries are
// left out: DNS entries have none.
func parseScutilDict(out string) dnsDict {
	if !strings.Contains(out, "<dictionary>") {
		return nil
	}
	d := dnsDict{}
	sc := bufio.NewScanner(strings.NewReader(out))
	depth, arrayKey := 0, ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "}":
			depth--
			if depth == 1 {
				arrayKey = ""
			}
			continue
		case strings.HasSuffix(line, "<dictionary> {"):
			depth++
			continue
		}
		key, val, ok := strings.Cut(line, " : ")
		if !ok {
			continue
		}
		switch {
		case depth == 1 && val == "<array> {":
			depth++
			arrayKey = key
			d[key] = dnsValue{Array: true, Number: slices.Contains(dnsNumbers, key)}
		case depth == 1:
			d[key] = dnsValue{Number: slices.Contains(dnsNumbers, key), Values: []string{val}}
		case depth == 2 && arrayKey != "":
			v := d[arrayKey]
			v.Values = append(v.Values, val)
			d[arrayKey] = v
		}
	}
	return d
}

// setScutilDict is the scutil commands that set key to d.
func setScutilDict(key string, d dnsDict) string {
	var b strings.Builder
	b.WriteString("d.init\n")
	for _, k := range slices.Sorted(maps.Keys(d)) {
		v := d[k]
		kind := ""
		if v.Number {
			kind = "# "
		}
		if v.Array {
			fmt.Fprintf(&b, "d.add %s %s* %s\n", k, kind, strings.Join(v.Values, " "))
		} else if len(v.Values) > 0 {
			fmt.Fprintf(&b, "d.add %s %s%s\n", k, kind, v.Values[0])
		}
	}
	fmt.Fprintf(&b, "set %s\n", key)
	return b.String()
}

// flushDNSCache makes the system forget answers from the old servers.
func flushDNSCache() {
	_ = exec.Command("dscacheutil", "-flushcache").Run()
	_ = exec.Command("killall", "-HUP", "mDNSResponder").Run()
}
