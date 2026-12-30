package wg

import (
	"golang.zx2c4.com/wireguard/tun"

	"github.com/keans/nimbus/internal/filter"
)

// filteredTUN applies the access rules (ADR-0038) between wireguard-go and
// the TUN device: packets from the tunnel are checked before the OS sees
// them, and packets into the tunnel are recorded so answers pass.
type filteredTUN struct {
	tun.Device
	f *filter.Filter
}

// Read hands packets from the OS to wireguard-go, recording them.
func (t *filteredTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := t.Device.Read(bufs, sizes, offset)
	for i := 0; i < n; i++ {
		t.f.Outgoing(bufs[i][offset : offset+sizes[i]])
	}
	return n, err
}

// Write hands decrypted packets to the OS, without the refused ones.
func (t *filteredTUN) Write(bufs [][]byte, offset int) (int, error) {
	if on, _ := t.f.Active(); !on {
		return t.Device.Write(bufs, offset) // no rules: nothing to drop
	}
	keep := bufs[:0:0]
	for _, b := range bufs {
		if t.f.Incoming(b[offset:]) {
			keep = append(keep, b)
		}
	}
	if len(keep) == 0 {
		return len(bufs), nil
	}
	if _, err := t.Device.Write(keep, offset); err != nil {
		return 0, err
	}
	return len(bufs), nil
}
