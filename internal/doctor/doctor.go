// Package doctor checks the way from a node to its server for the usual
// setup problems (ADR-0041): name, TCP, TLS and pin, API, clock, UDP, and
// the running agent's status. 'nimbus doctor' runs it on the command line,
// the macOS and iOS apps through the core library (ADR-0054).
package doctor

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/keans/nimbus/internal/agent"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/stun"
	"github.com/keans/nimbus/internal/tlspin"
)

// Check results.
const (
	OK   = "ok"
	Warn = "warn"
	Fail = "FAIL"
)

// Check is one finding.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

// MaxClockSkew is what the server accepts in registration proofs (ADR-0011).
const MaxClockSkew = 5 * time.Minute

// Config says what to check.
type Config struct {
	Server *url.URL
	// Pins are the server certificate's fingerprints; none: the system's CAs.
	Pins    []string
	Now     func() time.Time
	Timeout time.Duration
	// Platform checks that the TUN device can be created; nil skips it.
	Platform func() error
	// Status reads the running agent's status; nil skips the agent's checks.
	Status func(context.Context) (*agent.Status, error)
	// NoAgent turns a Status error into the agent's check.
	NoAgent func(error) Check
}

// doctor holds what the checks found so far.
type doctor struct {
	Config
	checks []Check

	addr    netip.Addr // the server's address
	info    proto.ServerKeyResponse
	tlsConf *tls.Config
	status  *agent.Status
}

// Run runs the checks; each check of the way to the server only when the
// one before it passed.
func Run(ctx context.Context, cfg Config) []Check {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	d := &doctor{Config: cfg}
	d.checkPlatform()
	if d.checkName(ctx) && d.checkTCP(ctx) && d.checkTLS(ctx) && d.checkAPI(ctx) {
		d.checkUDP(ctx)
	}
	d.checkAgent(ctx)
	d.checkNames(ctx)
	return d.checks
}

// Failed reports whether a check failed.
func Failed(checks []Check) bool {
	for _, c := range checks {
		if c.Status == Fail {
			return true
		}
	}
	return false
}

func (d *doctor) add(name, status, detail, hint string) {
	d.checks = append(d.checks, Check{Name: name, Status: status, Detail: detail, Hint: hint})
}

func (d *doctor) checkPlatform() {
	if d.Platform == nil {
		return
	}
	if err := d.Platform(); err != nil {
		d.add("tun device", Fail, err.Error(), "")
		return
	}
	d.add("tun device", OK, "this process can create the TUN device", "")
}

func (d *doctor) port() string {
	if p := d.Server.Port(); p != "" {
		return p
	}
	if d.Server.Scheme == "http" {
		return "80"
	}
	return "443"
}

func (d *doctor) checkName(ctx context.Context) bool {
	host := d.Server.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		d.addr = ip.Unmap()
		d.add("server address", OK, host, "")
		return true
	}
	ctx, cancel := context.WithTimeout(ctx, d.Timeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		d.add("server address", Fail, fmt.Sprintf("%s does not resolve: %v", host, err),
			"check the name in the server's --url and this host's DNS settings")
		return false
	}
	d.addr = ips[0].Unmap()
	d.add("server address", OK, fmt.Sprintf("%s is %s", host, d.addr), "")
	return true
}

func (d *doctor) checkTCP(ctx context.Context) bool {
	target := net.JoinHostPort(d.addr.String(), d.port())
	dialer := net.Dialer{Timeout: d.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		hint := "is the server running? On the server host, 'nimbus server init' checks its ports and prints firewall commands"
		if errors.Is(err, syscall.ECONNREFUSED) {
			hint = "nothing listens there: is the server running, and on that port (--listen)?"
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			hint = fmt.Sprintf("no answer: a firewall drops TCP %s on the way, or on the server host, or a router does not forward it", d.port())
		}
		d.add("server tcp", Fail, fmt.Sprintf("cannot connect to %s: %v", target, err), hint)
		return false
	}
	conn.Close()
	d.add("server tcp", OK, "connected to "+target, "")
	return true
}

// checkTLS looks at the certificate the server presents, then checks it
// against the pins or the system's CAs, and says which fingerprint the
// server has when it is not the one this node expects.
func (d *doctor) checkTLS(ctx context.Context) bool {
	if d.Server.Scheme == "http" {
		d.add("server tls", Warn, "plain HTTP: credentials cross the network unencrypted", "test setups only")
		return true
	}
	target := net.JoinHostPort(d.addr.String(), d.port())
	dialer := &tls.Dialer{NetDialer: &net.Dialer{Timeout: d.Timeout},
		Config: &tls.Config{InsecureSkipVerify: true, ServerName: d.Server.Hostname()}} //nolint:gosec // only to read the certificate; verified below
	conn, err := dialer.DialContext(ctx, "tcp", target)
	if err != nil {
		d.add("server tls", Fail, fmt.Sprintf("TLS handshake with %s failed: %v", target, err),
			"is this the Nimbus server's port, and does it use TLS (not --insecure-http)?")
		return false
	}
	state := conn.(*tls.Conn).ConnectionState()
	conn.Close()
	leaf := state.PeerCertificates[0]
	got := tlspin.Fingerprint(leaf)
	if len(d.Pins) > 0 {
		if pins := tlspin.NewPins(d.Pins...); pins.Match(got) {
			d.tlsConf = pins.Config()
			d.add("server tls", OK, "the server presents the pinned certificate "+short(got), "")
			return true
		}
		d.add("server tls", Fail, fmt.Sprintf("the server presents %s, this node pins %s", got, strings.Join(d.Pins, ", ")),
			"the server's TLS key changed while this node was away (a rotation, ADR-0036, or a restore, ADR-0039): "+
				"rejoin with a new join code, or check that the URL is the right server")
		return false
	}
	inter := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: d.Server.Hostname(), Intermediates: inter}); err != nil {
		d.add("server tls", Fail, fmt.Sprintf("the certificate is not trusted: %v", err),
			fmt.Sprintf("a self-signed server needs its pin: use a join code, or --server-fingerprint=%s if that is the server's", got))
		return false
	}
	d.add("server tls", OK, "certificate for "+d.Server.Hostname()+" trusted by the system", "")
	return true
}

func short(fp string) string {
	if len(fp) > 16 {
		return fp[:16] + "…"
	}
	return fp
}

// checkAPI asks for the server's key, and compares the clocks.
func (d *doctor) checkAPI(ctx context.Context) bool {
	hc := &http.Client{Timeout: d.Timeout, Transport: &http.Transport{
		TLSClientConfig: d.tlsConf,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(d.addr.String(), d.port()))
		},
	}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(d.Server.String(), "/")+proto.PathServerKey, nil)
	start := d.Now()
	resp, err := hc.Do(req)
	if err != nil {
		d.add("server api", Fail, err.Error(), "")
		return false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, proto.MaxResponseBytes))
	if resp.StatusCode != http.StatusOK || json.Unmarshal(body, &d.info) != nil || d.info.PublicKey == "" {
		d.add("server api", Fail, fmt.Sprintf("%s answers %s, not like a Nimbus server", d.Server.Host, resp.Status),
			"check the URL: a proxy or another service answers there")
		return false
	}
	d.add("server api", OK, "the coordination server answers", "")

	if date, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
		mid := start.Add(d.Now().Sub(start) / 2)
		skew := mid.Sub(date).Round(time.Second)
		abs := max(skew, -skew)
		switch {
		case abs > MaxClockSkew:
			d.add("clock", Fail, fmt.Sprintf("this clock is %v off the server's", skew),
				"registration needs clocks within 5 minutes of the server's: turn on time sync (timedatectl set-ntp true; on macOS, Date & Time settings)")
		case abs > 30*time.Second:
			d.add("clock", Warn, fmt.Sprintf("this clock is %v off the server's", skew), "turn on time sync before the difference reaches 5 minutes")
		default:
			d.add("clock", OK, fmt.Sprintf("within %v of the server's", max(abs, time.Second)), "")
		}
	}
	return true
}

// checkUDP asks the server's STUN responder from a fresh socket: it shows
// whether UDP reaches the server, which the relay needs too, and whether
// this node is behind NAT.
func (d *doctor) checkUDP(ctx context.Context) {
	if d.info.STUNPort == 0 {
		d.add("server udp", Warn, "the server runs without STUN and relay (--stun-listen='')",
			"nodes behind NAT cannot find their public endpoint, and nodes behind symmetric NAT cannot connect")
		return
	}
	target := netip.AddrPortFrom(d.addr, uint16(d.info.STUNPort))
	network := "udp4"
	if d.addr.Is6() {
		network = "udp6"
	}
	pc, err := net.ListenPacket(network, ":0")
	if err != nil {
		d.add("server udp", Fail, err.Error(), "")
		return
	}
	defer pc.Close()
	var mapped netip.AddrPort
	for try := 0; try < 3; try++ {
		qctx, cancel := context.WithTimeout(ctx, time.Second)
		mapped, err = stun.Query(qctx, pc, target)
		cancel()
		if err == nil {
			break
		}
	}
	if err != nil {
		d.add("server udp", Fail, fmt.Sprintf("no answer from %s over UDP", target),
			fmt.Sprintf("a firewall drops UDP %d, here or at the server: without it nodes find no public endpoint, and the relay cannot help either. "+
				"Open UDP %d on the server (and forward it, if the server is behind a router)", d.info.STUNPort, d.info.STUNPort))
		return
	}
	relay := ""
	if d.info.Relay {
		relay = "; the relay is available"
	}
	local := localAddrTowards(network, target)
	if local.IsValid() && local == mapped.Addr() {
		d.add("server udp", OK, fmt.Sprintf("UDP reaches the server; no NAT on the way (%s)%s", mapped.Addr(), relay), "")
		return
	}
	d.add("server udp", OK, fmt.Sprintf("UDP reaches the server; behind NAT, public address %s%s", mapped.Addr(), relay), "")
}

func localAddrTowards(network string, target netip.AddrPort) netip.Addr {
	conn, err := net.Dial(network, target.String())
	if err != nil {
		return netip.Addr{}
	}
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
}

// checkAgent reads the running agent's status.
func (d *doctor) checkAgent(ctx context.Context) {
	if d.Status == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, d.Timeout)
	defer cancel()
	s, err := d.Status(ctx)
	if err != nil {
		if d.NoAgent != nil {
			c := d.NoAgent(err)
			d.checks = append(d.checks, c)
		}
		return
	}
	d.status = s
	safe := proto.Printable
	if s.LastError != "" {
		d.add("agent", Fail, fmt.Sprintf("%s (%s): %s", safe(s.Hostname), s.OverlayIP, safe(s.LastError)), "")
	} else {
		d.add("agent", OK, fmt.Sprintf("%s (%s), map version %d", safe(s.Hostname), s.OverlayIP, s.MapVersion), "")
	}
	var stale, relayed []string
	for _, p := range s.Peers {
		if p.LastHandshake.IsZero() || d.Now().Sub(p.LastHandshake) > 3*time.Minute {
			stale = append(stale, safe(p.Hostname))
		}
		if p.Relayed {
			relayed = append(relayed, safe(p.Hostname))
		}
	}
	switch {
	case len(s.Peers) == 0:
		d.add("peers", Warn, "no peers", "other nodes are offline, or access rules hide them (nimbus acl test, ADR-0038)")
	case len(stale) > 0:
		d.add("peers", Warn, fmt.Sprintf("%d of %d peers without a recent handshake: %s", len(stale), len(s.Peers), strings.Join(stale, ", ")),
			"those nodes may be offline, or UDP between the nodes is blocked; idle peers also handshake only every two minutes")
	default:
		d.add("peers", OK, fmt.Sprintf("%d peers, all with a recent handshake", len(s.Peers)), "")
	}
	if len(relayed) > 0 {
		d.add("relay", OK, fmt.Sprintf("%d through the server's relay: %s", len(relayed), strings.Join(relayed, ", ")),
			"normal behind symmetric NAT; direct connections are faster")
	}
}

// checkNames resolves this node's own name through the system resolver,
// as other programs would.
func (d *doctor) checkNames(ctx context.Context) {
	if d.status == nil || d.status.Domain == "" {
		return
	}
	safe := proto.Printable
	name := d.status.Hostname + "." + d.status.Domain
	ctx, cancel := context.WithTimeout(ctx, d.Timeout)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	for _, ip := range ips {
		if ip = ip.Unmap(); ip == d.status.OverlayIP || ip == d.status.OverlayIP6 {
			d.add("names", OK, fmt.Sprintf("%s resolves to %s through the system (%s)", safe(name), ip, safe(d.status.DNS)), "")
			return
		}
	}
	detail := fmt.Sprintf("%s does not resolve to %s", safe(name), d.status.OverlayIP)
	if err != nil {
		detail += ": " + err.Error()
	}
	d.add("names", Warn, detail, "see the agent's log for its DNS setup; 'nimbus status' shows the method in use (ADR-0031)")
}
