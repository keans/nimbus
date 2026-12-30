// Package server implements the Nimbus coordination server (ADR-0002, ADR-0005).
//
// The server never forwards data-plane traffic. It registers nodes, assigns
// overlay addresses and distributes the network map by HTTP long-polling.
package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/audit"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/regauth"
	"github.com/keans/nimbus/internal/relay"
	"github.com/keans/nimbus/internal/server/ipam"
	"github.com/keans/nimbus/internal/server/store"
)

// Config configures a Server.
type Config struct {
	Prefix netip.Prefix
	// Prefix6, if valid, is the IPv6 overlay; nodes get the address Map6
	// derives from their IPv4 one (ADR-0029). Zero: IPv4 only.
	Prefix6      netip.Prefix
	PollTimeout  time.Duration // max time a map request blocks
	OfflineAfter time.Duration // a node with no poll for this long leaves the map
	// RemoveAfter removes a node that has been offline this long
	// (ADR-0057); 0 keeps it.
	RemoveAfter time.Duration
	Logger      *slog.Logger
	Now         func() time.Time // for tests

	// Failed registrations per source IP: FailBurst attempts, then one more
	// per FailRefill (ADR-0012).
	FailBurst  int
	FailRefill time.Duration

	// EndpointAllow lists ranges a node may advertise as its endpoint in
	// addition to the address it connects from (ADR-0018).
	EndpointAllow []netip.Prefix
	// HostAddrs lists this host's addresses, which a node on this host may
	// advertise (ADR-0080); nil reads the network interfaces. For tests.
	HostAddrs func() ([]netip.Addr, error)
	// TrustedProxies are reverse proxies whose X-Forwarded-For header is
	// believed (ADR-0016).
	TrustedProxies []netip.Prefix

	// PublicURL is the URL nodes use to reach this server; it goes into
	// join codes (ADR-0020).
	PublicURL string
	// SelfSignedTLS: the server presents a self-signed certificate for its
	// stored TLS key, which agents pin and which rotates (ADR-0036).
	// TLSConfig and Fingerprint serve it.
	SelfSignedTLS bool

	// STUNPort is announced to agents for endpoint discovery; 0 means the
	// server runs no STUN responder (ADR-0026).
	STUNPort int
	// Relay is announced to agents: the STUN port also relays (ADR-0027).
	Relay bool
	// RelayRate caps the bytes a second each node may send through the
	// relay (ADR-0066); 0 for no limit.
	RelayRate float64
	// Domain is the mesh's DNS domain sent in every map (ADR-0031); empty
	// turns name resolution off.
	Domain string
	// Audit records admin actions (ADR-0051); nil records nothing.
	Audit *audit.Log
	// Downloads maps platforms ("linux-amd64") to nimbus binaries that
	// the install script installs (ADR-0044). Empty: no install script.
	Downloads map[string]string
}

// Server is the coordination server. Create it with New.
type Server struct {
	cfg     Config
	store   *store.Store
	ipam    *ipam.Allocator
	log     *slog.Logger
	limiter *failLimiter
	// downloads limits binary downloads per address (ADR-0067).
	downloads *failLimiter

	mu       sync.Mutex
	keys     serverKeys             // X25519 key for registration proofs, TLS key (ADR-0036)
	acl      *acl                   // access rules; nil allows everything (ADR-0038)
	nodes    map[string]*store.Node // by id
	byToken  map[string]string      // token hash -> id
	byPubKey map[string]string      // public key -> id
	// relayIDs is a copy of byPubKey for the relay, which reads it for
	// every packet without s.mu; replaced, never changed, by syncRelayLocked.
	relayIDs atomic.Pointer[map[string]relay.ID]
	// x25519 is the X25519 part of keys, for validKeys.
	x25519   atomic.Pointer[serverKeys]
	lastSeen map[string]time.Time
	online   map[string]bool
	version  uint64
	changed  chan struct{} // closed and replaced on every version bump
	bumped   time.Time     // when version was published

	relay *relay.Server // nil until NewRelay
	stats stats         // for the metrics (ADR-0049)
}

// New loads state from st and returns a ready server.
func New(cfg Config, st *store.Store) (*Server, error) {
	if cfg.FailBurst <= 0 {
		cfg.FailBurst = 10
	}
	if cfg.FailRefill <= 0 {
		cfg.FailRefill = 6 * time.Second
	}
	if cfg.PollTimeout <= 0 {
		cfg.PollTimeout = 30 * time.Second
	}
	if cfg.OfflineAfter <= 0 {
		cfg.OfflineAfter = 3 * cfg.PollTimeout
	}
	if cfg.RemoveAfter < 0 || (cfg.RemoveAfter > 0 && cfg.RemoveAfter <= cfg.OfflineAfter) {
		return nil, fmt.Errorf("--remove-after %s must be longer than --offline-after %s, or 0 to keep offline nodes", cfg.RemoveAfter, cfg.OfflineAfter)
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	nodes, err := st.ListNodes()
	if err != nil {
		return nil, err
	}
	used := make([]netip.Addr, 0, len(nodes))
	for _, n := range nodes {
		used = append(used, n.OverlayIP)
	}
	alloc, err := ipam.New(cfg.Prefix, used)
	if err != nil {
		return nil, err
	}
	if cfg.Domain != "" {
		if err := proto.ValidateDomain(cfg.Domain); err != nil {
			return nil, err
		}
	}
	if cfg.Prefix6.IsValid() {
		if err := proto.ValidateOverlay6(cfg.Prefix6); err != nil {
			return nil, err
		}
		if err := ipam.CheckPrefix6(cfg.Prefix, cfg.Prefix6); err != nil {
			return nil, err
		}
	}
	v, err := st.Version()
	if err != nil {
		return nil, err
	}
	keys, err := loadKeys(st, cfg.SelfSignedTLS, cfg.Now())
	if err != nil {
		return nil, err
	}
	policy, err := loadPolicy(st)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg: cfg, store: st, ipam: alloc, log: cfg.Logger, acl: policy,
		limiter: newFailLimiter(cfg.FailBurst, cfg.FailRefill, cfg.Now),
		// Downloads per address: 10 at once, then one a minute (ADR-0067).
		downloads: newFailLimiter(10, time.Minute, cfg.Now),
		nodes:     map[string]*store.Node{}, byToken: map[string]string{},
		byPubKey: map[string]string{}, lastSeen: map[string]time.Time{},
		online: map[string]bool{}, version: v, changed: make(chan struct{}),
		stats: newStats(),
	}
	s.setKeysLocked(keys)
	now := cfg.Now()
	for _, n := range nodes {
		s.index(n)
		if !n.AwaySince.IsZero() {
			// Offline before the restart: it comes back with its next poll.
			s.lastSeen[n.ID] = n.AwaySince
			continue
		}
		// Grace period after a restart: assume every other node is online.
		s.lastSeen[n.ID] = now
		s.online[n.ID] = true
	}
	if s.acl != nil {
		s.acl.addrsOf = s.addrs
	}
	// Bump so that clients holding a pre-restart version resync.
	s.bumpLocked()
	return s, nil
}

// NewRelay returns the packet relay for this server's nodes (ADR-0027). It
// serves registered nodes only and checks membership for every packet, so
// removed and revoked nodes lose it at once.
func (s *Server) NewRelay() *relay.Server {
	r := relay.NewServer(s.validKeys, func(pub string) (relay.ID, bool) {
		m := s.relayIDs.Load()
		if m == nil {
			return relay.ID{}, false
		}
		id, ok := (*m)[pub]
		return id, ok
	}, s.cfg.Now)
	r.SetRate(s.cfg.RelayRate)
	s.mu.Lock()
	s.relay = r
	s.mu.Unlock()
	return r
}

func (s *Server) index(n *store.Node) {
	s.nodes[n.ID] = n
	s.byToken[n.TokenHash] = n.ID
	s.byPubKey[n.PublicKey] = n.ID
	s.syncRelayLocked()
}

// syncRelayLocked publishes byPubKey to the relay after it changed. Node
// ids that are not relay ids cannot use the relay.
func (s *Server) syncRelayLocked() {
	m := make(map[string]relay.ID, len(s.byPubKey))
	for pub, id := range s.byPubKey {
		if rid, err := relay.ParseID(id); err == nil {
			m[pub] = rid
		}
	}
	s.relayIDs.Store(&m)
}

// s.mu must be held.
// commitLocked runs fn and persists the next map version in one
// transaction, then publishes the new version to waiting pollers. Nothing
// is published if the transaction fails.
func (s *Server) commitLocked(fn func(*store.Tx) error) error {
	next := s.version + 1
	err := s.store.Update(func(tx *store.Tx) error {
		if err := fn(tx); err != nil {
			return err
		}
		return tx.SetVersion(next)
	})
	if err != nil {
		return err
	}
	s.publishLocked(next)
	return nil
}

// bumpLocked publishes a change that has nothing to store but the version,
// such as a node going on- or offline.
func (s *Server) bumpLocked() {
	if err := s.commitLocked(func(*store.Tx) error { return nil }); err != nil {
		s.log.Error("persist map version", "err", err)
		s.publishLocked(s.version + 1)
	}
}

func (s *Server) publishLocked(v uint64) {
	s.version = v
	s.bumped = time.Now()
	close(s.changed)
	s.changed = make(chan struct{})
}

// Handler returns the HTTP handler for the API.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+proto.PathRegister, s.handleRegister)
	mux.HandleFunc("GET "+proto.PathServerKey, func(w http.ResponseWriter, _ *http.Request) {
		s.mu.Lock()
		pub := s.keys.pub
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, proto.ServerKeyResponse{
			PublicKey: pub, STUNPort: s.cfg.STUNPort, Relay: s.cfg.Relay && s.cfg.STUNPort != 0,
			RelayStream: s.cfg.Relay && s.cfg.STUNPort != 0,
		})
	})
	mux.Handle(proto.PathAdmin+"/", http.StripPrefix(proto.PathAdmin, s.remoteAdmin(s.AdminHandler())))
	mux.HandleFunc("GET "+proto.PathMap, s.handleMap)
	mux.HandleFunc("GET "+relay.StreamPath, s.handleRelayStream)
	if s.installable() {
		mux.HandleFunc("GET "+proto.PathInstall, s.handleInstall)
		mux.HandleFunc("GET "+proto.PathDownload+"{file}", s.handleDownload)
	}
	mux.HandleFunc("GET "+proto.PathHealth, func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("ok\n"))
	})
	return mux
}

// Run expires silent nodes until ctx is done.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(s.cfg.OfflineAfter / 3)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.expire()
			s.removeStale()
			s.finishRotations()
			s.limiter.gc()
			s.downloads.gc()
		}
	}
}

func (s *Server) expire() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	var away []store.Node
	for id, seen := range s.lastSeen {
		if s.online[id] && now.Sub(seen) > s.cfg.OfflineAfter {
			s.online[id] = false
			n := *s.nodes[id]
			n.AwaySince = seen.UTC()
			away = append(away, n)
			s.log.Info("node offline", "node", id, "hostname", n.Hostname)
		}
	}
	if len(away) == 0 {
		return
	}
	err := s.commitLocked(func(tx *store.Tx) error {
		for i := range away {
			if err := tx.PutNode(&away[i]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		// Still offline; only the time it went away is not kept.
		s.log.Error("remember offline nodes", "err", err)
		s.bumpLocked()
		return
	}
	for i := range away {
		*s.nodes[away[i].ID] = away[i]
	}
}

// removeStale removes the nodes that have been offline for longer than
// --remove-after, as 'nimbus nodes remove' would, and records it in the
// audit log (ADR-0057).
func (s *Server) removeStale() {
	if s.cfg.RemoveAfter <= 0 {
		return
	}
	s.mu.Lock()
	now := s.cfg.Now()
	var stale []string
	for id, n := range s.nodes {
		if !s.online[id] && !n.AwaySince.IsZero() && now.Sub(n.AwaySince) > s.cfg.RemoveAfter {
			stale = append(stale, id)
		}
	}
	s.mu.Unlock()
	for _, id := range stale {
		n, err := s.RemoveNode(id, false)
		if errors.Is(err, ErrNodeNotFound) {
			continue // removed meanwhile
		}
		d := nodeDetails(n.AdminNode, err, map[string]any{"remove_after": s.cfg.RemoveAfter.String(), "last_seen": n.LastSeen})
		result, msg := audit.Result(err)
		s.writeAudit(audit.Entry{Time: now, Actor: audit.Actor{Type: audit.ActorServer}, Action: "nodes.remove",
			Target: id, Details: d, Result: result, Error: msg})
		if err != nil {
			s.log.Error("remove stale node", "node", id, "err", err)
			continue
		}
		s.log.Info("stale node removed", "node", id, "hostname", n.Hostname, "offline_since", n.LastSeen, "remove_after", s.cfg.RemoveAfter)
	}
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	client := s.clientIP(r)
	src := client.String()
	reason := rejectInvalid // of the next fail call
	failWith := func(code int, e proto.Error) {
		s.stats.rejected.Inc(reason)
		s.limiter.fail(client)
		s.log.Warn("registration rejected", "client", src, "reason", e.Error)
		writeJSON(w, code, e)
	}
	fail := func(code int, msg string) { failWith(code, proto.Error{Error: msg}) }

	var req proto.RegisterRequest
	decodeErr := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req)
	// Over the limit, only keys the server knows may register, so that
	// failures by others behind the same address do not lock out its
	// nodes (ADR-0067). Their proof is still checked below.
	if !s.limiter.allow(client) && (decodeErr != nil || !s.knownKey(req.PublicKey, req.RotateFrom)) {
		s.stats.rejected.Inc(rejectRateLimited)
		w.Header().Set("Retry-After", strconv.Itoa(int(s.cfg.FailRefill.Seconds())+1))
		writeErr(w, http.StatusTooManyRequests, "too many failed registrations, slow down")
		return
	}
	if decodeErr != nil {
		fail(http.StatusBadRequest, "invalid JSON")
		return
	}
	pk, err := wgtypes.ParseKey(req.PublicKey)
	if err != nil {
		fail(http.StatusBadRequest, "invalid public key")
		return
	}
	req.PublicKey = pk.String() // canonical form, as signed by the client
	if err := proto.ValidateHostname(req.Hostname); err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	if err := proto.ValidateEndpoint(req.Endpoint); err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	if err := s.checkEndpoint(req.Endpoint, client); err != nil {
		reason = rejectEndpoint
		fail(http.StatusBadRequest, err.Error())
		return
	}
	if err := proto.ValidateRoutes(req.AdvertiseRoutes, s.cfg.Prefix, s.cfg.Prefix6); err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	if req.LocalEndpoint != "" {
		if err := proto.ValidateLocalEndpoint(req.LocalEndpoint); err != nil {
			fail(http.StatusBadRequest, err.Error())
			return
		}
	}
	// Any key valid now: the previous one during a rotation (ADR-0036).
	var serverKey wgtypes.Key
	var verr error
	for i, k := range s.validKeys() {
		err := regauth.Verify(k, &req, s.cfg.Now())
		if err == nil {
			serverKey, verr = k, nil
			break
		}
		if i == 0 {
			verr = err
		}
	}
	if verr != nil {
		reason = rejectProof
		fail(http.StatusUnauthorized, verr.Error())
		return
	}
	var rotateFrom string // the old key of a node moving to pk (ADR-0035)
	if req.RotateFrom != "" {
		old, err := wgtypes.ParseKey(req.RotateFrom)
		if err != nil {
			fail(http.StatusBadRequest, "invalid previous public key")
			return
		}
		req.RotateFrom = old.String()
		if err := regauth.VerifyRotation(serverKey, &req); err != nil {
			reason = rejectProof
			fail(http.StatusUnauthorized, "key rotation: "+err.Error())
			return
		}
		rotateFrom = old.String()
	}
	// Checked after the proof, so only the key's owner learns it is banned.
	if revoked, err := s.store.IsRevoked(pk.String()); err != nil {
		writeErr(w, http.StatusInternalServerError, "store: "+err.Error())
		return
	} else if revoked {
		reason = rejectRevoked
		fail(http.StatusForbidden, "this node's key has been revoked by the administrator")
		return
	}

	token, tokenHash, err := newToken()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "token generation failed")
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now().UTC()
	var n *store.Node
	if id, ok := s.byPubKey[pk.String()]; ok {
		// Re-registration of a known key: the proof of possession is enough,
		// no auth key needed (ADR-0017). Keep id and IP, rotate token.
		n = s.nodes[id]
		rotateFrom = "" // done already: an ordinary re-registration
	} else if id, ok := s.byPubKey[rotateFrom]; ok && rotateFrom != "" {
		n = s.nodes[id] // the node moves to its new key, keeping id and address
	} else {
		rotateFrom = "" // unknown old key: the node joins like a new one
	}
	if n != nil && req.Timestamp <= n.LastRegister {
		reason = rejectReplay
		fail(http.StatusUnauthorized, "replayed registration")
		return
	}
	known := n != nil
	var updated store.Node
	var key *store.AuthKey
	err = s.commitLocked(func(tx *store.Tx) error {
		if !known {
			var err error
			if n, key, err = s.admitLocked(tx, req.AuthKey, pk.String(), now); err != nil {
				return err
			}
		}
		updated = *n
		updated.PublicKey = pk.String()
		if rotateFrom != "" {
			updated.KeyRotatedAt = now
		}
		updated.Hostname = s.uniqueHostnameLocked(req.Hostname, n.ID)
		updated.Endpoint = req.Endpoint
		updated.LocalEndpoint = req.LocalEndpoint
		updated.AdvertiseExit = req.AdvertiseExit
		updated.AdvertisedRoutes = sortedRoutes(req.AdvertiseRoutes)
		updated.TokenHash = tokenHash
		updated.LastRegister = req.Timestamp
		updated.UpdatedAt = now
		updated.AwaySince = time.Time{}
		if key != nil {
			grantRoles(&updated, key)
		}
		return tx.PutNode(&updated)
	})
	if err != nil {
		if !known && n != nil {
			s.ipam.Release(n.OverlayIP)
		}
		switch {
		case errors.Is(err, errInvalidAuthKey):
			reason = rejectAuthKey
			failWith(http.StatusUnauthorized, proto.Error{Error: err.Error(), Code: proto.CodeAuthKeyRejected})
		case errors.Is(err, ipam.ErrExhausted):
			s.stats.rejected.Inc(rejectExhausted)
			writeErr(w, http.StatusServiceUnavailable, err.Error())
		default:
			writeErr(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	if known {
		delete(s.byToken, n.TokenHash)
	}
	if rotateFrom != "" {
		delete(s.byPubKey, rotateFrom) // index below publishes it
		s.log.Info("node key rotated", "node", updated.ID, "hostname", updated.Hostname,
			"from", rotateFrom, "to", updated.PublicKey)
	}
	s.index(&updated)
	switch {
	case !known:
		s.stats.registered.Inc(regNew)
	case rotateFrom != "":
		s.stats.registered.Inc(regRotate)
	default:
		s.stats.registered.Inc(regRenew)
	}
	s.lastSeen[updated.ID] = now
	s.online[updated.ID] = true
	// Addresses only at debug level: logged at every roam, they would make
	// the log a history of where each device has been (ADR-0071).
	s.log.Info("node registered", "node", updated.ID, "hostname", updated.Hostname, "ip", updated.OverlayIP)
	s.log.Debug("node addresses", "node", updated.ID, "endpoint", updated.Endpoint,
		"local_endpoint", updated.LocalEndpoint, "client", src)
	if key != nil && (len(updated.Tags) > 0 || updated.ExitApproved || len(updated.ApprovedRoutes) > 0) {
		s.log.Info("roles granted by the auth key", "node", updated.ID, "key", key.ID, "tags", updated.Tags,
			"exit_approved", updated.ExitApproved, "approved_routes", updated.ApprovedRoutes)
	}
	if pending := unapproved(&updated); len(pending) > 0 && (!known || !slices.Equal(n.AdvertisedRoutes, updated.AdvertisedRoutes)) {
		s.log.Info("node offers subnet routes; approve with 'nimbus nodes routes "+updated.Hostname+" all'",
			"node", updated.ID, "hostname", updated.Hostname, "routes", pending)
	}
	if updated.AdvertiseExit && !updated.ExitApproved && (!known || !n.AdvertiseExit) {
		s.log.Info("node offers itself as exit node; approve with 'nimbus nodes exit "+updated.Hostname+" on'",
			"node", updated.ID, "hostname", updated.Hostname)
	}

	port := s.freePortLocked(&updated)
	if port != 0 {
		s.log.Info("listen port taken behind the same NAT, suggesting another", "node", updated.ID,
			"hostname", updated.Hostname, "port", port)
	}
	writeJSON(w, http.StatusOK, proto.RegisterResponse{
		NodeID: updated.ID, Hostname: updated.Hostname, OverlayIP: updated.OverlayIP,
		Prefix: s.ipam.Prefix(), NodeToken: token,
		OverlayIP6: s.ip6(&updated), Prefix6: s.cfg.Prefix6, ListenPort: port,
	})
}

// knownKey reports whether pub, or the key a node rotates from, belongs to
// a registered node. Keys are compared in canonical form.
func (s *Server) knownKey(pub, rotateFrom string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range []string{pub, rotateFrom} {
		if pk, err := wgtypes.ParseKey(k); err == nil {
			if _, ok := s.byPubKey[pk.String()]; ok {
				return true
			}
		}
	}
	return false
}

// uniqueHostnameLocked returns want, or want-2, want-3, ... if another node
// already uses the name, so a node cannot pose as another by name.
func (s *Server) uniqueHostnameLocked(want, selfID string) string {
	taken := func(h string) bool {
		for id, n := range s.nodes {
			if id != selfID && strings.EqualFold(n.Hostname, h) {
				return true
			}
		}
		return false
	}
	if !taken(want) {
		return want
	}
	for i := 2; ; i++ {
		suffix := "-" + strconv.Itoa(i)
		base := want
		if len(base)+len(suffix) > proto.MaxHostnameLen {
			base = base[:proto.MaxHostnameLen-len(suffix)]
		}
		if h := base + suffix; !taken(h) {
			return h
		}
	}
}

// checkEndpoint enforces ADR-0015 and ADR-0018: the endpoint must be a
// literal IP that is either the address the node connects from or inside an
// administrator-approved range, so a member cannot point peers at arbitrary
// third parties. A node that connects over loopback runs on this host and
// may advertise one of its addresses (ADR-0080).
func (s *Server) checkEndpoint(endpoint string, client netip.Addr) error {
	ip := parseHostAddr(endpoint)
	if !ip.IsValid() {
		return fmt.Errorf("endpoint host must be an IP address, got %q", endpoint)
	}
	if ip == client || containsAddr(s.cfg.EndpointAllow, ip) || client.IsLoopback() && s.hostAddr(ip) {
		return nil
	}
	msg := fmt.Sprintf("endpoint %s is neither the address this node connects from (%s) nor in a range allowed with --endpoint-allow", ip, client)
	if ip.IsPrivate() || ip.IsLinkLocalUnicast() {
		bits := 24
		if ip.Is6() {
			bits = 64
		}
		return fmt.Errorf("%s. The node is probably behind NAT. Either forward its WireGuard UDP port and start it with "+
			"--endpoint=%s:<port>, or, if all nodes share its private network, have the administrator start the server with "+
			"--endpoint-allow=%s", msg, client, netip.PrefixFrom(ip, bits).Masked())
	}
	return fmt.Errorf("%s. Start the node with --endpoint=%s:<port>, or have the administrator allow its range with --endpoint-allow", msg, client)
}

// hostAddr reports whether ip is an address of this host.
func (s *Server) hostAddr(ip netip.Addr) bool {
	list := s.cfg.HostAddrs
	if list == nil {
		list = interfaceAddrs
	}
	addrs, err := list()
	if err != nil {
		if s.log != nil {
			s.log.Warn("this host's addresses", "err", err)
		}
		return false
	}
	return slices.Contains(addrs, ip.Unmap())
}

// interfaceAddrs are the addresses of this host's network interfaces.
func interfaceAddrs() ([]netip.Addr, error) {
	ifaddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range ifaddrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out, nil
}

func (s *Server) handleMap(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		writeErr(w, http.StatusUnauthorized, "missing bearer token")
		return
	}
	since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)

	s.mu.Lock()
	id, ok := s.byToken[hashToken(tok)]
	if !ok {
		s.mu.Unlock()
		s.unknownToken(w, r)
		return
	}
	s.touchLocked(id)
	wait := s.changed
	current := s.version
	s.mu.Unlock()

	// since > current: the agent saw a newer map than this server has,
	// after a restore from backup (ADR-0039); it gets the map at once.
	result := pollImmediate
	if current == since {
		timer := time.NewTimer(s.cfg.PollTimeout)
		select {
		case <-wait:
			result = pollChanged
		case <-timer.C:
			result = pollTimeout
		case <-r.Context().Done():
			timer.Stop()
			return
		}
		timer.Stop()
	}

	s.mu.Lock()
	s.touchLocked(id)
	m, ok := s.mapLocked(id)
	bumped := s.bumped
	s.mu.Unlock()
	if !ok {
		writeErr(w, http.StatusUnauthorized, "node removed")
		return
	}
	writeJSON(w, http.StatusOK, m)
	s.stats.polls.Inc(result)
	if result == pollChanged {
		s.stats.delivery.Observe(time.Since(bumped).Seconds())
	}
}

// unknownToken answers a request with an unknown node token. It counts as
// a failed attempt for the client's address (ADR-0066); valid tokens are
// looked up first, so a client that keeps failing behind a shared address
// does not lock out the nodes there (ADR-0067).
func (s *Server) unknownToken(w http.ResponseWriter, r *http.Request) {
	client := s.clientIP(r)
	if !s.limiter.allow(client) {
		writeErr(w, http.StatusTooManyRequests, "too many failed requests, slow down")
		return
	}
	s.limiter.fail(client)
	writeErr(w, http.StatusUnauthorized, "unknown node token")
}

// touchLocked records liveness and brings an offline node back online.
// A node removed while its poll waited is not brought back.
func (s *Server) touchLocked(id string) {
	if _, ok := s.nodes[id]; !ok {
		return
	}
	s.lastSeen[id] = s.cfg.Now()
	if s.online[id] {
		return
	}
	s.online[id] = true
	s.log.Info("node online", "node", id)
	n := s.nodes[id]
	if n.AwaySince.IsZero() {
		s.bumpLocked()
		return
	}
	back := *n
	back.AwaySince = time.Time{}
	if err := s.commitLocked(func(tx *store.Tx) error { return tx.PutNode(&back) }); err != nil {
		s.log.Error("remember node online", "node", id, "err", err)
		s.bumpLocked()
		return
	}
	*n = back
}

func (s *Server) mapLocked(selfID string) (proto.NetworkMap, bool) {
	self, ok := s.nodes[selfID]
	if !ok {
		return proto.NetworkMap{}, false
	}
	m := proto.NetworkMap{Version: s.version, Self: s.toPeer(self), Peers: []proto.Peer{}, Domain: s.cfg.Domain,
		ServerKey: s.keys.pub, ServerPins: s.keys.pins()}
	for id, n := range s.nodes {
		if id == selfID || !s.online[id] {
			continue
		}
		p := s.toPeer(n)
		if !sameNAT(self, n) {
			// Only peers behind the same public address use the LAN
			// address; others need not learn it (ADR-0071).
			p.LocalEndpoint = ""
		}
		if a := s.acl; a != nil {
			// Only peers this node may reach or be reached by, and only
			// the routes and exit nodes it may use (ADR-0038).
			if !a.reaches(self, n) && !a.reaches(n, self) && !a.subnetReaches(self, n) && !a.subnetReaches(n, self) {
				continue
			}
			p.Routes = a.routesFor(self, n)
			p.ExitNode = p.ExitNode && a.exitFor(self, n)
		}
		m.Peers = append(m.Peers, p)
	}
	if s.acl != nil {
		m.Filter = s.filterLocked(self)
	}
	slices.SortFunc(m.Peers, func(a, b proto.Peer) int { return strings.Compare(a.NodeID, b.NodeID) })
	return m, true
}

// sameNAT reports whether a and b advertise the same public address, as
// the agent requires before it uses a peer's local endpoint (ADR-0026).
func sameNAT(a, b *store.Node) bool {
	pa, err := netip.ParseAddrPort(a.Endpoint)
	if err != nil {
		return false
	}
	pb, err := netip.ParseAddrPort(b.Endpoint)
	return err == nil && pa.Addr().Unmap() == pb.Addr().Unmap()
}

func (s *Server) toPeer(n *store.Node) proto.Peer {
	p := proto.Peer{
		NodeID: n.ID, Hostname: n.Hostname, PublicKey: n.PublicKey, Endpoint: n.Endpoint,
		LocalEndpoint: n.LocalEndpoint,
		AllowedIPs:    s.addrs(n),
		ExitNode:      n.AdvertiseExit && n.ExitApproved,
		Routes:        activeRoutes(n),
	}
	return p
}

// activeRoutes are the routes n offers that are approved (ADR-0033).
func activeRoutes(n *store.Node) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range n.AdvertisedRoutes {
		if slices.Contains(n.ApprovedRoutes, r) {
			out = append(out, r)
		}
	}
	return out
}

// unapproved are the routes n offers that are not approved.
func unapproved(n *store.Node) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range n.AdvertisedRoutes {
		if !slices.Contains(n.ApprovedRoutes, r) {
			out = append(out, r)
		}
	}
	return out
}

func sortedRoutes(rs []netip.Prefix) []netip.Prefix {
	if len(rs) == 0 {
		return nil
	}
	out := slices.Clone(rs)
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out)
}

// ip6 is n's IPv6 overlay address, or the zero address without an IPv6
// overlay (ADR-0029).
func (s *Server) ip6(n *store.Node) netip.Addr {
	if !s.cfg.Prefix6.IsValid() {
		return netip.Addr{}
	}
	return ipam.Map6(n.OverlayIP, s.cfg.Prefix, s.cfg.Prefix6)
}

func newToken() (token, hash string, err error) {
	token, err = randHex(32)
	if err != nil {
		return "", "", err
	}
	return token, hashToken(token), nil
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, proto.Error{Error: msg})
}
