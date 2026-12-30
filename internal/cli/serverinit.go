package cli

import (
	"bufio"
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
	Force       bool   `env:"NIMBUS_FORCE" help:"Overwrite an existing config file."`
	User        string `name:"user" default:"${server_user}" env:"NIMBUS_SERVER_USER" help:"Run the service as this user, created if missing, with its data in ${server_state_dir} and only the right to bind ports below 1024; root for root. Linux; macOS runs it as root."`

	in  io.Reader // stdin; replaced in tests
	out io.Writer // stdout; replaced in tests
}

// Run writes the config, installs and starts the service, checks it and
// prints the first join code.
func (c *ServerInitCmd) Run(*Globals) error {
	if c.in == nil {
		c.in, c.out = os.Stdin, os.Stdout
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
		fmt.Fprintln(c.out, "the admin socket is disabled (--admin-socket=''), so no join code can be created here")
		return nil
	}
	if err := waitForServer(c.AdminSocket, 30*time.Second); err != nil {
		return fmt.Errorf("the server did not start: %w; see %s", err, service.LogHint(service.Server))
	}
	c.checkPorts()
	c.firewallHints()

	var key proto.AdminCreateAuthKeyResponse
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := unixsock.Call(ctx, c.AdminSocket, http.MethodPost, proto.AdminPathAuthKeys,
		proto.AdminCreateAuthKeyRequest{ExpiresIn: 24 * time.Hour, Description: "server init"}, &key); err != nil {
		return fmt.Errorf("create the first join code: %w", err)
	}
	code := key.JoinCode
	if code == "" {
		code = key.Key
	}
	if key.InstallCommand != "" {
		fmt.Fprintf(c.out, "\nThe server is ready. Join a new machine, once, within 24 hours, with\n  %s\n"+
			"or, where nimbus is installed already,\n  sudo nimbus service install --join=%s\n", key.InstallCommand, code)
	} else {
		fmt.Fprintf(c.out, "\nThe server is ready. Join a node, once, within 24 hours, with\n  sudo nimbus service install --join=%s\n", code)
	}
	fmt.Fprintln(c.out, "More join codes: 'nimbus authkeys create' on this host. Remove the service with 'sudo nimbus server uninstall'.")
	return nil
}

// chooseURL sets --url if it is not given: from the ACME domain, or from
// the address this host uses for outgoing traffic, confirmed by the user.
func (c *ServerInitCmd) chooseURL() error {
	if u, _ := c.publicURL(); u != "" {
		c.URL = u
		return nil
	}
	guess, private := guessURL(c.Listen, c.InsecureHTTP, outboundAddr)
	if private {
		fmt.Fprintf(c.out, "note: %s is a private address. Nodes outside this network need the public address or name\n"+
			"of this host, with TCP %s and UDP %s forwarded to it.\n", guess, portOf(c.Listen), portOf(c.STUNListen))
	}
	switch {
	case c.Yes:
		c.URL = guess
	case isTerminal(c.in):
		fmt.Fprintf(c.out, "Public URL nodes use to reach this server [%s]: ", guess)
		line, err := bufio.NewReader(c.in).ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		if c.URL = strings.TrimSpace(line); c.URL == "" {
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

// guessURL builds the URL from the listen address, or from the outbound
// address when it listens on all addresses, and reports whether that
// address is private.
func guessURL(listen string, insecure bool, outbound func() (netip.Addr, error)) (string, bool) {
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
			h, _ := os.Hostname()
			return fmt.Sprintf("%s://%s:%s", scheme, h, port), true
		}
	} else if err != nil {
		return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port)), false
	}
	private := ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(ip.String(), port)), private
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
	def, err := serverFlagDefaults()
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

// serverFlagDefaults are the server flags with their `default` tags, the
// values kong sets without flags, variables or config file: kong decodes
// each interpolated default itself, but not the NIMBUS_* variables.
func serverFlagDefaults() (serverFlags, error) {
	var d struct {
		serverFlags `embed:""`
	}
	k, err := kong.New(&d, Vars())
	if err != nil {
		return serverFlags{}, err
	}
	for _, f := range k.Model.Flags {
		if !f.HasDefault {
			continue
		}
		if err := f.Parse(kong.ScanFromTokens(kong.Token{Type: kong.FlagValueToken, Value: f.Default}), f.Target); err != nil {
			return serverFlags{}, err
		}
	}
	return d.serverFlags, nil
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
