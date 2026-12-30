// Package wg wraps an embedded userspace wireguard-go device (ADR-0003).
package wg

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/filter"
)

// Device is a running WireGuard interface backed by a TUN device.
type Device struct {
	name string
	dev  *device.Device
	bind *udpBind
	// Filter holds the access rules for packets from the tunnel
	// (ADR-0038); it allows everything until rules are set.
	Filter *filter.Filter
}

// New creates the TUN interface ifname (on macOS this must be "utun" or
// "utunN"; the kernel picks the number), starts WireGuard on it with the given
// private key and UDP listen port, and brings it up.
func New(t tun.Device, priv wgtypes.Key, listenPort int, log *slog.Logger) (*Device, error) {
	name, err := t.Name()
	if err != nil {
		t.Close()
		return nil, err
	}
	wlog := &device.Logger{
		Verbosef: func(f string, a ...any) {
			// wireguard-go logs every handshake and keepalive: format
			// only what is kept.
			if log.Enabled(context.Background(), slog.LevelDebug) {
				log.Debug(fmt.Sprintf(f, a...), "component", "wireguard")
			}
		},
		Errorf: func(f string, a ...any) { log.Error(fmt.Sprintf(f, a...), "component", "wireguard") },
	}
	bind := newBind(conn.NewDefaultBind())
	flt := filter.New()
	dev := device.NewDevice(&filteredTUN{Device: t, f: flt}, bind, wlog)
	cfg := fmt.Sprintf("private_key=%s\nlisten_port=%d\n", KeyHex(priv), listenPort)
	if err := dev.IpcSet(cfg); err != nil {
		dev.Close()
		return nil, fmt.Errorf("configure device: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, fmt.Errorf("device up: %w", err)
	}
	return &Device{name: name, dev: dev, bind: bind, Filter: flt}, nil
}

// Name returns the OS interface name.
func (d *Device) Name() string { return d.name }

// IpcSet applies a UAPI configuration fragment.
func (d *Device) IpcSet(uapi string) error { return d.dev.IpcSet(uapi) }

// IpcGet returns the UAPI dump of the device.
func (d *Device) IpcGet() (string, error) { return d.dev.IpcGet() }

// Close shuts down the device and removes the TUN interface.
func (d *Device) Close() { d.dev.Close() }

// KeyHex encodes a key the way the UAPI expects it.
func KeyHex(k wgtypes.Key) string { return hex.EncodeToString(k[:]) }

// PeerStats are the runtime counters of one peer, parsed from IpcGet.
type PeerStats struct {
	PublicKey     string // base64
	Endpoint      string
	LastHandshake time.Time // zero if never
	RxBytes       uint64
	TxBytes       uint64
}

// ParseStats parses a UAPI dump into per-peer statistics keyed by base64
// public key.
func ParseStats(uapi string) (map[string]PeerStats, error) {
	out := map[string]PeerStats{}
	var cur *PeerStats
	var hsSec, hsNsec int64
	flush := func() {
		if cur == nil {
			return
		}
		if hsSec != 0 || hsNsec != 0 {
			cur.LastHandshake = time.Unix(hsSec, hsNsec)
		}
		out[cur.PublicKey] = *cur
	}
	sc := bufio.NewScanner(strings.NewReader(uapi))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		switch k {
		case "public_key":
			flush()
			b, err := hex.DecodeString(v)
			if err != nil || len(b) != wgtypes.KeyLen {
				return nil, fmt.Errorf("bad public_key %q", v)
			}
			key, _ := wgtypes.NewKey(b)
			cur = &PeerStats{PublicKey: key.String()}
			hsSec, hsNsec = 0, 0
		case "endpoint":
			if cur != nil {
				cur.Endpoint = v
			}
		case "last_handshake_time_sec":
			hsSec, _ = strconv.ParseInt(v, 10, 64)
		case "last_handshake_time_nsec":
			hsNsec, _ = strconv.ParseInt(v, 10, 64)
		case "rx_bytes":
			if cur != nil {
				cur.RxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		case "tx_bytes":
			if cur != nil {
				cur.TxBytes, _ = strconv.ParseUint(v, 10, 64)
			}
		}
	}
	flush()
	return out, sc.Err()
}
