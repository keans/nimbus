package cli

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/alecthomas/kong"
	"golang.org/x/term"
	"gopkg.in/yaml.v3"

	"github.com/keans/nimbus/internal/atomicfile"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/service"
	"github.com/keans/nimbus/internal/stun"
	"github.com/keans/nimbus/internal/unixsock"
)

// DefaultServerConfig is where 'server init' writes the config file.
const DefaultServerConfig = "/etc/nimbus/server.yaml"

// ServerInitCmd sets the server up in one step (ADR-0040).
type ServerInitCmd struct {
	serverFlags `embed:""`
	ConfigFile  string `name:"config-file" default:"${server_config}" env:"NIMBUS_CONFIG_FILE" type:"path" help:"Config file to write; the service runs 'nimbus server run --config' with it."`
	NoService   bool   `name:"no-service" env:"NIMBUS_NO_SERVICE" help:"Only write the config file, for containers or another service manager; start the server yourself."`
	Yes         bool   `short:"y" env:"NIMBUS_YES" help:"Accept the guessed public URL without asking."`
	Force       bool   `env:"NIMBUS_SERVER_INIT_FORCE" help:"Overwrite an existing config file."`
	JoinSelf    bool   `name:"join-self" env:"NIMBUS_SERVER_INIT_JOIN_SELF" help:"Also join this host to the mesh as a node, with the agent as a service (ADR-0077). Asked on a terminal if not given."`
	JoinExit    bool   `name:"join-self-exit" env:"NIMBUS_SERVER_INIT_JOIN_SELF_EXIT" help:"Join this host as with --join-self, and offer and approve it as exit node."`
	User        string `name:"user" default:"${server_user}" env:"NIMBUS_SERVER_USER" help:"Run the service as this user, created if missing, with its data in ${server_state_dir} and only the right to bind ports below 1024; root for root. Linux; macOS runs it as root."`

	in  io.Reader // stdin; replaced in tests
	out io.Writer // stdout; replaced in tests
	r   *bufio.Reader
	// joinSelf installs the agent with a join code; replaced in tests.
	joinSelf func(g *Globals, code string) error
}

// readLine reads one answer from c.in, trimmed; "" at the end of input.
func (c *ServerInitCmd) readLine() (string, error) {
	if c.r == nil {
		c.r = bufio.NewReader(c.in)
	}
	line, err := c.r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// Run writes the config, installs and starts the service, checks it,
// joins this host if asked, and says how to join machines. It creates no
// join code for them: 'authkeys create' does (ADR-0078).
func (c *ServerInitCmd) Run(g *Globals) error {
	if c.in == nil {
		c.in, c.out = os.Stdin, os.Stdout
	}
	if c.joinSelf == nil {
		c.joinSelf = c.installAgent
	}
	if c.joining() && !c.canJoinSelf() {
		return errors.New("--join-self needs the service and the admin socket: drop --no-service and --admin-socket=''")
	}
	if !c.NoService {
		if err := needRoot(); err != nil {
			return err
		}
	}
	if _, err := c.parse(); err != nil {
		return err
	}
	if err := c.ownPaths(); err != nil {
		return err
	}
	if _, err := os.Stat(c.ConfigFile); err == nil && !c.Force {
		return fmt.Errorf("%s exists; pass --force to replace it, or start the server with 'nimbus server run --config %s'", c.ConfigFile, c.ConfigFile)
	}
	if !c.Force && c.AdminSocket != "" && serverAnswers(c.AdminSocket) {
		return fmt.Errorf("a server already runs on this host (it answers on %s); pass --force to set it up again", c.AdminSocket)
	}
	if err := c.chooseURL(); err != nil {
		return err
	}
	if err := c.chooseJoinSelf(); err != nil {
		return err
	}
	exe := ""
	if !c.NoService {
		var err error
		if exe, err = os.Executable(); err == nil {
			exe, err = filepath.EvalSymlinks(exe)
		}
		if err == nil {
			err = service.CheckExe(exe)
		}
		if err != nil {
			return err
		}
	}

	conf, err := c.renderConfig()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(c.ConfigFile), 0o755); err != nil {
		return err
	}
	if err := atomicfile.Write(c.ConfigFile, conf, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "wrote %s\n", c.ConfigFile)
	if c.NoService {
		fmt.Fprintf(c.out, "\nStart the server with\n  nimbus server run --config %s\nthen create a join code on this host with 'nimbus authkeys create'.\n", c.ConfigFile)
		c.firewallHints()
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(c.DB), 0o700); err != nil {
		return err
	}
	spec := service.Spec{Unit: service.Server, Exe: exe, Args: []string{"server", "run", "--config", c.ConfigFile}}
	if c.asUser() {
		if err := c.setUpUser(); err != nil {
			return err
		}
		spec.User = c.User
	}
	if err := service.Install(spec); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "installed and started the %s service; it starts at boot\n", service.Server.Name)
	if c.AdminSocket == "" {
		fmt.Fprintln(c.out, "the admin socket is disabled (--admin-socket=''), so 'nimbus authkeys create' cannot make join codes here")
		return nil
	}
	if err := waitForServer(c.AdminSocket, 30*time.Second); err != nil {
		return fmt.Errorf("the server did not start: %w; see %s", err, service.LogHint(service.Server))
	}
	c.checkPorts()
	c.firewallHints()

	if c.joining() {
		if err := c.joinThisHost(g); err != nil {
			return err
		}
	}
	fmt.Fprintln(c.out, "\nThe server is ready. To join a machine, create a join code on this host with\n  nimbus authkeys create\n"+
		"and run the command it prints on that machine. Remove the server's service with 'sudo nimbus server uninstall'.")
	return nil
}

// createJoinCode creates a single-use key valid for 24 hours through the
// admin socket, and returns it with its join code: for this host only.
func (c *ServerInitCmd) createJoinCode(desc string, grants proto.AuthKeyGrants) (proto.AdminCreateAuthKeyResponse, string, error) {
	var key proto.AdminCreateAuthKeyResponse
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := unixsock.Call(ctx, c.AdminSocket, http.MethodPost, proto.AdminPathAuthKeys,
		proto.AdminCreateAuthKeyRequest{ExpiresIn: 24 * time.Hour, Description: desc, AuthKeyGrants: grants}, &key)
	return key, cmp.Or(key.JoinCode, key.Key), err
}

// joining reports whether this host joins the mesh too: --join-self-exit
// implies --join-self.
func (c *ServerInitCmd) joining() bool { return c.JoinSelf || c.JoinExit }

// canJoinSelf reports whether this host can join: that needs the service
// and the admin socket.
func (c *ServerInitCmd) canJoinSelf() bool { return !c.NoService && c.AdminSocket != "" }

// chooseJoinSelf asks on a terminal whether this host joins the mesh too,
// unless a flag decided it or --yes accepts the defaults (ADR-0077).
func (c *ServerInitCmd) chooseJoinSelf() error {
	if c.joining() || c.Yes || !c.canJoinSelf() || !isTerminal(c.in) {
		return nil
	}
	fmt.Fprint(c.out, "Also join this host to the mesh as a node? [y/N]: ")
	a, err := c.readLine()
	if err != nil {
		return err
	}
	c.JoinSelf = strings.EqualFold(a, "y") || strings.EqualFold(a, "yes")
	return nil
}

// joinThisHost creates a single-use join code for this host, approved as
// exit node with --join-self-exit, and installs the agent with it. The
// server is ready by then, so a failure says how to join by hand.
func (c *ServerInitCmd) joinThisHost(g *Globals) error {
	if err := c.join(g); err != nil {
		return fmt.Errorf("the server is ready, but this host did not join: %w", err)
	}
	return nil
}

func (c *ServerInitCmd) join(g *Globals) error {
	key, code, err := c.createJoinCode("server init: this host", proto.AuthKeyGrants{ApproveExit: c.JoinExit})
	if err != nil {
		return fmt.Errorf("create its join code: %w", err)
	}
	fmt.Fprintln(c.out, "\nJoining this host to the mesh...")
	err = c.joinSelf(g, code)
	if err == nil {
		return nil
	}
	if _, ok := errors.AsType[*joinedError](err); ok {
		return fmt.Errorf("%w\nInstall the service again with\n  sudo nimbus service install", err)
	}
	// The code was not used: revoke it rather than print it, as the error
	// may end up in a log.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	unixsock.Call(ctx, c.AdminSocket, http.MethodPost, proto.AdminPathAuthKeyRevoke, proto.AdminRevokeAuthKeyRequest{ID: key.ID}, nil)
	approve, exit := "", ""
	if c.JoinExit {
		approve, exit = " --approve-exit", " --advertise-exit"
	}
	return fmt.Errorf("%w\nJoin it with a new code from 'nimbus authkeys create%s':\n  sudo nimbus service install%s --join=<code>", err, approve, exit)
}

// installAgent runs 'nimbus service install --join=code' in this process,
// with the defaults of the agent's flags, and --advertise-exit with
// --join-self-exit.
func (c *ServerInitCmd) installAgent(g *Globals, code string) error {
	nf, err := flagDefaults[nodeFlags]()
	if err != nil {
		return err
	}
	nf.Join = code
	if c.JoinExit {
		nf.AdvertiseExit = &c.JoinExit
	}
	return (&ServiceInstallCmd{nodeFlags: nf}).Run(g)
}

// chooseURL sets --url if it is not given: from the ACME domain, or from
// the address this host uses for outgoing traffic, confirmed by the user.
func (c *ServerInitCmd) chooseURL() error {
	if u, _ := c.publicURL(); u != "" {
		c.URL = u
		return nil
	}
	hostname, _ := os.Hostname()
	guess, private := guessURL(c.Listen, c.InsecureHTTP, hostname, outboundAddr, net.DefaultResolver)
	if private {
		fmt.Fprintf(c.out, "note: %s is a private address. Nodes outside this network need the public address or name\n"+
			"of this host, with TCP %s and UDP %s forwarded to it.\n", guess, portOf(c.Listen), portOf(c.STUNListen))
	}
	switch {
	case c.Yes:
		c.URL = guess
	case isTerminal(c.in):
		fmt.Fprintf(c.out, "Public URL nodes use to reach this server [%s]: ", guess)
		line, err := c.readLine()
		if err != nil {
			return err
		}
		if c.URL = line; c.URL == "" {
			c.URL = guess
		}
	default:
		return fmt.Errorf("pass --url (this host would be %s), or --yes to use that", guess)
	}
	u, err := c.publicURL()
	c.URL = u
	return err
}

// outboundAddr is the address this host uses towards the internet. No
// packet is sent: connecting a UDP socket only picks the route.
func outboundAddr() (netip.Addr, error) {
	for _, dst := range []string{"192.0.2.1:9", "[2001:db8::1]:9"} { // documentation addresses
		conn, err := net.Dial("udp", dst)
		if err != nil {
			continue
		}
		ap := conn.LocalAddr().(*net.UDPAddr).AddrPort()
		conn.Close()
		return ap.Addr().Unmap(), nil
	}
	return netip.Addr{}, errors.New("no route to the internet")
}

// nameTimeout bounds the lookups for a name of the server's address.
const nameTimeout = 3 * time.Second

// resolver is the part of net.Resolver that nameFor uses.
type resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// nameFor returns a DNS name for ip to put into the URL, or "" if there
// is none: the host's name if it is fully qualified, else the address's
// reverse name unless the provider generated it from the address or the
// address is private, as public resolvers often leave those unanswered.
// Either must resolve back to ip.
func nameFor(ctx context.Context, r resolver, hostname string, ip netip.Addr, private bool) string {
	resolves := func(name string) bool {
		addrs, err := r.LookupNetIP(ctx, "ip", name)
		if err != nil {
			return false
		}
		for _, a := range addrs {
			if a.Unmap() == ip {
				return true
			}
		}
		return false
	}
	// The reverse lookup runs while the host's name is checked.
	var ptr chan []string
	if !private {
		ptr = make(chan []string, 1)
		go func() {
			names, _ := r.LookupAddr(ctx, ip.String())
			ptr <- names
		}()
	}
	if h := strings.TrimSuffix(hostname, "."); strings.Contains(h, ".") && resolves(h) {
		return h
	}
	if private {
		return ""
	}
	for _, n := range <-ptr {
		if n = strings.TrimSuffix(n, "."); strings.Contains(n, ".") && !generatedName(n, ip) && resolves(n) {
			return n
		}
	}
	return ""
}

// generatedName reports whether name looks made up from ip by a provider,
// such as static.16.144.69.159.clients.your-server.de or
// ip-10-0-0-1.ec2.internal: its labels, split at dots and dashes, hold
// every byte of an IPv4 address, or the last group of an IPv6 address.
func generatedName(name string, ip netip.Addr) bool {
	tokens := map[string]bool{}
	for _, t := range strings.FieldsFunc(strings.ToLower(name), func(r rune) bool { return r == '.' || r == '-' }) {
		tokens[t] = true
	}
	if ip.Is4() {
		for _, b := range ip.As4() {
			if !tokens[strconv.Itoa(int(b))] {
				return false
			}
		}
		return true
	}
	a := ip.As16()
	last := strconv.FormatUint(uint64(a[14])<<8|uint64(a[15]), 16)
	return tokens[last] || strings.Contains(strings.ReplaceAll(strings.ToLower(name), "-", ""), fmt.Sprintf("%02x%02x", a[14], a[15]))
}

// guessURL builds the URL from the listen address, or from the outbound
// address when it listens on all addresses, and reports whether that
// address is private. It puts the address's name, if r finds one within
// nameTimeout, in place of the address, and falls back to hostname
// without an address.
func guessURL(listen string, insecure bool, hostname string, outbound func() (netip.Addr, error), r resolver) (string, bool) {
	scheme := "https"
	if insecure {
		scheme = "http"
	}
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		host, port = "", "8443"
	}
	ip, err := netip.ParseAddr(host)
	if host == "" || err == nil && ip.IsUnspecified() {
		if ip, err = outbound(); err != nil {
			return fmt.Sprintf("%s://%s:%s", scheme, hostname, port), true
		}
	} else if err != nil {
		return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port)), false
	}
	private := ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
	host = ip.String()
	ctx, cancel := context.WithTimeout(context.Background(), nameTimeout)
	defer cancel()
	if n := nameFor(ctx, r, hostname, ip, private); n != "" {
		host = n
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port)), private
}

func portOf(addr string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil {
		return p
	}
	return addr
}

// isTerminal reports whether r is an interactive terminal; /dev/null, a
// character device too, is not.
func isTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// alwaysWritten are config keys written even with their default value, so
// the file says where the server listens and keeps its data.
var alwaysWritten = map[string]bool{"url": true, "listen": true, "cidr": true, "db": true}

// renderConfig writes the server section with the values that differ from
// the defaults, plus alwaysWritten. An empty value is written only where
// the file can say so (ServerConfig's *string fields), as for
// --stun-listen= ; other empty values are defaults anyway.
func (c *ServerInitCmd) renderConfig() ([]byte, error) {
	def, err := flagDefaults[serverFlags]()
	if err != nil {
		return nil, err
	}
	cur, dv := reflect.ValueOf(c.serverFlags), reflect.ValueOf(def)
	ct := reflect.TypeOf(ServerConfig{})
	section := map[string]any{}
	for i := range ct.NumField() {
		f := ct.Field(i)
		key := f.Tag.Get("yaml")
		v, d := cur.FieldByName(f.Name), dv.FieldByName(f.Name)
		if !v.IsValid() {
			return nil, fmt.Errorf("server flag %s missing", f.Name) // caught by the tests
		}
		canBeEmpty := f.Type.Kind() == reflect.Pointer
		if !alwaysWritten[key] && (reflect.DeepEqual(v.Interface(), d.Interface()) || (v.IsZero() && !canBeEmpty)) {
			continue
		}
		switch x := v.Interface().(type) {
		case time.Duration:
			section[key] = x.String()
		default:
			section[key] = x
		}
	}
	body, err := yaml.Marshal(map[string]any{"server": section})
	if err != nil {
		return nil, err
	}
	head := fmt.Sprintf("# Written by 'nimbus server init' on %s (ADR-0040).\n"+
		"# Every key is described in docs/nimbus.example.yaml (ADR-0023).\n", time.Now().UTC().Format("2006-01-02"))
	return append([]byte(head), body...), nil
}

// flagDefaults are the flags of T with their `default` tags, the values
// kong sets without flags, variables or config file: kong decodes each
// interpolated default itself, but not the NIMBUS_* variables.
func flagDefaults[T any]() (T, error) {
	var d struct {
		Flags T `embed:""`
	}
	k, err := kong.New(&d, Vars())
	if err != nil {
		return d.Flags, err
	}
	for _, f := range k.Model.Flags {
		if !f.HasDefault {
			continue
		}
		if err := f.Parse(kong.ScanFromTokens(kong.Token{Type: kong.FlagValueToken, Value: f.Default}), f.Target); err != nil {
			return d.Flags, err
		}
	}
	return d.Flags, nil
}

func serverAnswers(socket string) bool {
	if _, err := os.Stat(socket); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return unixsock.Call(ctx, socket, http.MethodGet, proto.AdminPathAuthKeys, nil, nil) == nil
}

func waitForServer(socket string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if serverAnswers(socket) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no answer on %s within %v", socket, timeout)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// checkPorts checks from this host that the server answers on its TCP and
// UDP ports. Whether they are reachable from outside, through firewalls
// and NAT, only a node can tell.
func (c *ServerInitCmd) checkPorts() {
	port := portOf(c.Listen)
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("localhost", port), 3*time.Second)
	if err != nil {
		fmt.Fprintf(c.out, "warning: nothing answers on TCP port %s: %v\n", port, err)
	} else {
		conn.Close()
		fmt.Fprintf(c.out, "ok: the server answers on TCP port %s\n", port)
	}
	if c.STUNListen == "" {
		return
	}
	sport := portOf(c.STUNListen)
	ap, err := netip.ParseAddrPort("127.0.0.1:" + sport)
	if err != nil {
		return
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		return
	}
	defer pc.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := stun.Query(ctx, pc, ap); err != nil {
		fmt.Fprintf(c.out, "warning: no STUN answer on UDP port %s: %v\n", sport, err)
	} else {
		fmt.Fprintf(c.out, "ok: the server answers on UDP port %s (STUN and relay)\n", sport)
	}
}

// firewallHints prints how to open the ports when a host firewall that
// Nimbus recognizes is active, and where the URL does not point at this
// host, what to forward.
func (c *ServerInitCmd) firewallHints() {
	tcp, udp := portOf(c.Listen), portOf(c.STUNListen)
	if out, err := exec.Command("ufw", "status").Output(); err == nil && strings.Contains(string(out), "Status: active") {
		fmt.Fprintf(c.out, "ufw is active; open the ports with\n  sudo ufw allow %s/tcp\n", tcp)
		if c.STUNListen != "" {
			fmt.Fprintf(c.out, "  sudo ufw allow %s/udp\n", udp)
		}
	}
	if err := exec.Command("firewall-cmd", "--state").Run(); err == nil {
		fmt.Fprintf(c.out, "firewalld is active; open the ports with\n  sudo firewall-cmd --permanent --add-port=%s/tcp\n", tcp)
		if c.STUNListen != "" {
			fmt.Fprintf(c.out, "  sudo firewall-cmd --permanent --add-port=%s/udp\n", udp)
		}
		fmt.Fprintln(c.out, "  sudo firewall-cmd --reload")
	}
	if u, err := url.Parse(c.URL); err == nil && !isLocalHost(u.Hostname()) {
		fmt.Fprintf(c.out, "%s is not an address of this host: if it is a router or a cloud's public address, forward TCP %s", u.Hostname(), tcp)
		if c.STUNListen != "" {
			fmt.Fprintf(c.out, " and UDP %s", udp)
		}
		fmt.Fprintln(c.out, " to this host.")
	}
}

// isLocalHost reports whether host resolves to an address of this host.
func isLocalHost(host string) bool {
	ips, err := net.LookupIP(host)
	if err != nil {
		return false
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, ip := range ips {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && n.IP.Equal(ip) {
				return true
			}
		}
	}
	return false
}

// ServerUninstallCmd removes the server service (ADR-0040).
type ServerUninstallCmd struct{}

// Run stops and removes the service; data and config stay.
func (c *ServerUninstallCmd) Run(*Globals) error {
	if err := needRoot(); err != nil {
		return err
	}
	if err := service.Uninstall(service.Server); err != nil {
		if errors.Is(err, service.ErrNotInstalled) || errors.Is(err, fs.ErrNotExist) {
			return errors.New("the server service is not installed")
		}
		return err
	}
	fmt.Println("Server service removed. The database and the config file stay; 'nimbus server init --force' sets it up again.")
	return nil
}

// asUser reports whether the service runs as its own user (ADR-0058).
func (c *ServerInitCmd) asUser() bool { return !c.NoService && c.User != "" && c.User != "root" }

// ownPaths moves the database and the admin socket into ServerStateDir
// when the server runs as its own user and they are at their root
// defaults. That user must not share the agent's state directory, where it
// could change the root agent's key and settings.
func (c *ServerInitCmd) ownPaths() error {
	if !c.asUser() {
		return nil
	}
	if c.DB == DefaultServerDB {
		if _, err := os.Stat(DefaultServerDB); err == nil {
			return fmt.Errorf("a server database exists at %s, from a server that runs as root. Keep it that way with --user root, "+
				"or stop that server and move %s and its audit.log to %s first", DefaultServerDB, DefaultServerDB, ServerStateDir)
		}
		c.DB = filepath.Join(ServerStateDir, "server.db")
	}
	if c.AdminSocket == DefaultAdminSocket {
		c.AdminSocket = filepath.Join(ServerStateDir, "admin.sock")
	}
	for _, p := range []string{c.DB, c.AdminSocket} {
		if p != "" && filepath.Clean(filepath.Dir(p)) == DefaultStateDir {
			return fmt.Errorf("%s is in the agent's state directory %s; with --user %s the server needs a directory of its own, such as %s",
				p, DefaultStateDir, c.User, ServerStateDir)
		}
	}
	return nil
}

// setUpUser creates the user and gives it the server's directories and
// existing files. Certificate files must be readable by it.
func (c *ServerInitCmd) setUpUser() error {
	created, err := service.EnsureUser(c.User, ServerStateDir)
	if err != nil {
		return err
	}
	if created {
		fmt.Fprintf(c.out, "created the system user %s\n", c.User)
	}
	u, err := user.Lookup(c.User)
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	dirs := []string{filepath.Dir(c.DB)}
	if c.AdminSocket != "" {
		dirs = append(dirs, filepath.Dir(c.AdminSocket))
	}
	if a := c.AuditLog; a != "" && a != "off" {
		dirs = append(dirs, filepath.Dir(a))
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := chownTree(d, uid, gid); err != nil {
			return err
		}
	}
	for _, f := range []string{c.TLSCert, c.TLSKey} {
		if f == "" {
			continue
		}
		if err := readableBy(f, uid, gid); err != nil {
			return fmt.Errorf("%w; the server runs as %s (or pass --user root)", err, c.User)
		}
	}
	return nil
}

// chownTree gives dir and everything in it to uid:gid, without following
// links.
func chownTree(dir string, uid, gid int) error {
	return filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, uid, gid)
	})
}

// readableBy reports an error if uid:gid cannot read path by its mode.
func readableBy(path string, uid, gid int) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	perm := fi.Mode().Perm()
	switch {
	case !ok:
		return nil
	case int(st.Uid) == uid && perm&0o400 != 0, int(st.Gid) == gid && perm&0o040 != 0, perm&0o004 != 0:
		return nil
	}
	return fmt.Errorf("%s is not readable by its user: chown it to that user, or give its group read access", path)
}
