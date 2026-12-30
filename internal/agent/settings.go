package agent

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/keans/nimbus/internal/atomicfile"
)

// SettingsName is the file in the state directory that remembers how the
// node joined, so later starts need no flags (ADR-0021).
const SettingsName = "settings.json"

// Settings are the flags 'nimbus up' remembers. Zero values mean "not set":
// the agent derives or defaults them on each start. Secrets are never
// stored; after the first join the node key alone proves membership.
type Settings struct {
	Server            string `json:"server"`
	ServerFingerprint string `json:"server_fingerprint,omitempty"`
	Insecure          bool   `json:"insecure,omitempty"`
	Hostname          string `json:"hostname,omitempty"`
	Endpoint          string `json:"endpoint,omitempty"`
	Interface         string `json:"interface,omitempty"`
	ListenPort        int    `json:"listen_port,omitempty"`
	MTU               int    `json:"mtu,omitempty"`
	StatusGroup       string `json:"status_group,omitempty"`
	OperatorGroup     string `json:"operator_group,omitempty"` // ADR-0046
	// AdvertiseExit and ExitNode: ADR-0030; ExitNodeRequired: ADR-0056.
	// NoDNS turns name resolution off (ADR-0031).
	AdvertiseExit    bool   `json:"advertise_exit,omitempty"`
	ExitNode         string `json:"exit_node,omitempty"`
	ExitDNSRequired  bool   `json:"exit_dns_required,omitempty"`
	ExitNodeRequired bool   `json:"exit_node_required,omitempty"`
	NoDNS            bool   `json:"no_dns,omitempty"`
	// AdvertiseRoutes are the offered subnets, comma-separated (ADR-0033).
	AdvertiseRoutes string `json:"advertise_routes,omitempty"`
	// MetricsListen is the Prometheus endpoint's address (ADR-0049).
	MetricsListen string `json:"metrics_listen,omitempty"`
}

// Values that clear a remembered setting: Off for the exit node and the
// metrics address, NoRoutes for the advertised routes.
const (
	Off      = "off"
	NoRoutes = "none"
)

// DefaultListenPort is WireGuard's UDP port when none is set.
const DefaultListenPort = 51820

// Merge combines the settings of this start, want, with the remembered
// ones (ADR-0021): a value in want wins, otherwise the remembered one.
// The pin and the insecure flag belong to the server they were given
// for: they are carried over only while want names that server or none.
// Off and NoRoutes clear their setting. AdvertiseExit, ExitDNSRequired, ExitNodeRequired
// and NoDNS, which have no "not set" value here, are the remembered ones:
// callers apply the ones given.
func (saved Settings) Merge(want Settings) Settings {
	out := want
	if want.Server == "" || want.Server == saved.Server {
		out.Server = saved.Server
		out.ServerFingerprint = cmp.Or(want.ServerFingerprint, saved.ServerFingerprint)
		out.Insecure = want.Insecure || saved.Insecure
	}
	out.Hostname = cmp.Or(want.Hostname, saved.Hostname)
	out.Endpoint = cmp.Or(want.Endpoint, saved.Endpoint)
	out.Interface = cmp.Or(want.Interface, saved.Interface)
	out.ListenPort = cmp.Or(want.ListenPort, saved.ListenPort)
	out.MTU = cmp.Or(want.MTU, saved.MTU)
	out.StatusGroup = cmp.Or(want.StatusGroup, saved.StatusGroup)
	out.OperatorGroup = cmp.Or(want.OperatorGroup, saved.OperatorGroup)
	out.ExitNode = cmp.Or(want.ExitNode, saved.ExitNode)
	out.AdvertiseRoutes = cmp.Or(want.AdvertiseRoutes, saved.AdvertiseRoutes)
	out.MetricsListen = cmp.Or(want.MetricsListen, saved.MetricsListen)
	out.ExitDNSRequired = saved.ExitDNSRequired
	out.AdvertiseExit, out.ExitNodeRequired, out.NoDNS = saved.AdvertiseExit, saved.ExitNodeRequired, saved.NoDNS
	if strings.EqualFold(out.ExitNode, Off) {
		out.ExitNode = ""
	}
	if strings.EqualFold(out.MetricsListen, Off) {
		out.MetricsListen = ""
	}
	if strings.EqualFold(out.AdvertiseRoutes, NoRoutes) {
		out.AdvertiseRoutes = ""
	}
	return out
}

// LoadSettings reads the settings from dir. A missing file returns zero
// Settings and no error.
func LoadSettings(dir string) (Settings, error) {
	var s Settings
	b, err := os.ReadFile(filepath.Join(dir, SettingsName))
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("%s: %w (delete it to start over)", filepath.Join(dir, SettingsName), err)
	}
	return s, nil
}

// Save writes s to dir atomically with mode 0600.
func (s Settings) Save(dir string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writePrivate(dir, SettingsName, append(b, '\n'))
}

// writePrivate replaces dir/name with b atomically, mode 0600.
func writePrivate(dir, name string, b []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return atomicfile.Write(filepath.Join(dir, name), b, 0o600)
}
