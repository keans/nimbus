package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"github.com/keans/nimbus/internal/audit"
	"github.com/keans/nimbus/internal/joincode"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/server/store"
)

// ErrNodeNotFound is returned when an admin reference matches no node.
var ErrNodeNotFound = errors.New("no such node")

// AdminHandler returns the admin API. It must only be served on a local,
// access-controlled socket (ADR-0014).
func (s *Server) AdminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+proto.AdminPathNodes, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.ListNodes())
	})
	mux.HandleFunc("POST "+proto.AdminPathRemove, func(w http.ResponseWriter, r *http.Request) {
		var req proto.AdminRemoveRequest
		if !decodeAdmin(w, r, &req) {
			return
		}
		n, err := s.RemoveNode(req.Node, req.Revoke)
		d := nodeDetails(n.AdminNode, err, map[string]any{"revoke": req.Revoke})
		if n.RevokedAuthKey != "" {
			d["revoked_auth_key"] = n.RevokedAuthKey
		}
		s.audit(r, "nodes.remove", req.Node, d, err)
		respondAdmin(w, n, err)
	})
	mux.HandleFunc("POST "+proto.AdminPathExit, func(w http.ResponseWriter, r *http.Request) {
		var req proto.AdminExitRequest
		if !decodeAdmin(w, r, &req) {
			return
		}
		n, err := s.ApproveExit(req.Node, req.Approve)
		s.audit(r, "nodes.exit", req.Node, nodeDetails(n, err, map[string]any{"approve": req.Approve}), err)
		respondAdmin(w, n, err)
	})
	mux.HandleFunc("POST "+proto.AdminPathRoutes, func(w http.ResponseWriter, r *http.Request) {
		var req proto.AdminRoutesRequest
		if !decodeAdmin(w, r, &req) {
			return
		}
		n, err := s.ApproveRoutes(req.Node, req.Routes, req.All)
		d := map[string]any{"routes": req.Routes, "all": req.All}
		if err == nil {
			d["approved_routes"] = n.ApprovedRoutes
		}
		s.audit(r, "nodes.routes", req.Node, nodeDetails(n, err, d), err)
		respondAdmin(w, n, err)
	})
	mux.HandleFunc("POST "+proto.AdminPathAdmin, func(w http.ResponseWriter, r *http.Request) {
		var req proto.AdminRoleRequest
		if !decodeAdmin(w, r, &req) {
			return
		}
		n, err := s.SetAdmin(req.Node, req.Admin)
		s.audit(r, "nodes.admin", req.Node, nodeDetails(n, err, map[string]any{"admin": req.Admin}), err)
		respondAdmin(w, n, err)
	})
	mux.HandleFunc("GET "+proto.AdminPathBackup, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		n, err := s.store.Backup(w)
		s.audit(r, "backup", "", map[string]any{"bytes": n}, err)
		if err != nil {
			s.log.Error("backup failed", "err", err)
			return // the client sees a short file, which fails its check
		}
		s.log.Info("backup written", "bytes", n)
	})
	mux.HandleFunc("POST "+proto.AdminPathTags, func(w http.ResponseWriter, r *http.Request) {
		var req proto.AdminTagsRequest
		if !decodeAdmin(w, r, &req) {
			return
		}
		n, err := s.SetTags(req.Node, req.Tags)
		d := map[string]any{"tags": req.Tags}
		if err == nil {
			d["tags"] = n.Tags
		}
		s.audit(r, "nodes.tags", req.Node, nodeDetails(n, err, d), err)
		respondAdmin(w, n, err)
	})
	mux.HandleFunc("GET "+proto.AdminPathACL, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.Policy())
	})
	mux.HandleFunc("POST "+proto.AdminPathACL, func(w http.ResponseWriter, r *http.Request) {
		var req proto.AdminPolicy
		if !decodeAdminLimit(w, r, &req, 1<<20) { // policies are larger than other requests
			return
		}
		p, err := s.SetPolicy(req.Policy)
		action, d := "acl.clear", map[string]any{}
		if req.Policy != nil {
			action, d["rules"] = "acl.set", len(req.Policy.Rules)
			if b, jerr := json.Marshal(req.Policy); jerr == nil {
				d["sha256"] = hashToken(string(b)) // which policy, without copying it into the log
			}
		}
		s.audit(r, action, "", d, err)
		respondAdmin(w, p, err)
	})
	mux.HandleFunc("POST "+proto.AdminPathACLTest, func(w http.ResponseWriter, r *http.Request) {
		var req proto.AdminACLTestRequest
		if !decodeAdmin(w, r, &req) {
			return
		}
		res, err := s.TestAccess(req)
		respondAdmin(w, res, err)
	})
	mux.HandleFunc("GET "+proto.AdminPathServerKeys, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, s.ServerKeys())
	})
	mux.HandleFunc("POST "+proto.AdminPathServerKeysRotate, func(w http.ResponseWriter, r *http.Request) {
		var req proto.AdminRotateRequest
		if !decodeAdmin(w, r, &req) {
			return
		}
		k, err := s.RotateKeys(req)
		s.audit(r, "server-keys.rotate", "", map[string]any{"x25519": req.X25519, "tls": req.TLS, "grace": req.Grace.String()}, err)
		respondAdmin(w, k, err)
	})
	mux.HandleFunc("GET "+proto.AdminPathAuthKeys, func(w http.ResponseWriter, _ *http.Request) {
		keys, err := s.ListAuthKeys()
		respondAdmin(w, keys, err)
	})
	mux.HandleFunc("POST "+proto.AdminPathAuthKeys, func(w http.ResponseWriter, r *http.Request) {
		var req proto.AdminCreateAuthKeyRequest
		if !decodeAdmin(w, r, &req) {
			return
		}
		info, key, err := s.CreateAuthKey(req)
		d := map[string]any{"reusable": req.Reusable, "expires_in": req.ExpiresIn.String()}
		if req.Description != "" {
			d["description"] = req.Description
		}
		if g := req.AuthKeyGrants; len(g.Tags) > 0 || g.ApproveExit || len(g.ApproveRoutes) > 0 || g.ApproveAllRoutes {
			d["grants"] = g // what joining nodes get (ADR-0042); never the key itself
		}
		s.audit(r, "authkeys.create", info.ID, d, err)
		if err != nil {
			respondAdmin(w, nil, err)
			return
		}
		resp := proto.AdminCreateAuthKeyResponse{AdminAuthKey: info, Key: key}
		if s.cfg.PublicURL != "" {
			resp.JoinCode = joincode.Code{Server: s.cfg.PublicURL, Fingerprint: s.Fingerprint(), AuthKey: key}.String()
			resp.InstallCommand = s.InstallCommand(resp.JoinCode, info.Reusable)
		}
		writeJSON(w, http.StatusOK, resp)
	})
	mux.HandleFunc("POST "+proto.AdminPathAuthKeyRevoke, func(w http.ResponseWriter, r *http.Request) {
		var req proto.AdminRevokeAuthKeyRequest
		if !decodeAdmin(w, r, &req) {
			return
		}
		info, err := s.RevokeAuthKey(req.ID)
		s.audit(r, "authkeys.revoke", req.ID, nil, err)
		respondAdmin(w, info, err)
	})
	mux.HandleFunc("GET "+proto.AdminPathRevoked, func(w http.ResponseWriter, _ *http.Request) {
		l, err := s.store.ListRevoked()
		out := make([]proto.AdminRevocation, len(l))
		for i, r := range l {
			out[i] = proto.AdminRevocation(*r)
		}
		respondAdmin(w, out, err)
	})
	mux.HandleFunc("POST "+proto.AdminPathUnrevoke, func(w http.ResponseWriter, r *http.Request) {
		var req proto.AdminUnrevokeRequest
		if !decodeAdmin(w, r, &req) {
			return
		}
		k, err := wgtypes.ParseKey(req.PublicKey)
		if err != nil {
			s.audit(r, "nodes.unrevoke", req.PublicKey, nil, errors.New("invalid public key"))
			writeErr(w, http.StatusBadRequest, "invalid public key")
			return
		}
		err = s.store.Unrevoke(k.String())
		s.audit(r, "nodes.unrevoke", k.String(), nil, err)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				writeErr(w, http.StatusNotFound, fmt.Sprintf("key %s is not revoked", k))
				return
			}
			respondAdmin(w, nil, err)
			return
		}
		s.log.Info("revocation lifted", "public_key", k.String())
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

// decodeAdmin reads a small JSON request body into v, answering 400 itself
// when it cannot.
func decodeAdmin(w http.ResponseWriter, r *http.Request, v any) bool {
	return decodeAdminLimit(w, r, v, 4<<10)
}

func decodeAdminLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON")
		return false
	}
	return true
}

// respondAdmin writes v, or err with 404 for unknown objects and 500 otherwise.
func respondAdmin(w http.ResponseWriter, v any, err error) {
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, v)
	case errors.Is(err, ErrNodeNotFound), errors.Is(err, ErrAuthKeyNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, errBadRequest), errors.Is(err, errBadRoute):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

// ListNodes returns every registered node with its liveness.
func (s *Server) ListNodes() []proto.AdminNode {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]proto.AdminNode, 0, len(s.nodes))
	for id, n := range s.nodes {
		a := s.adminNode(n)
		a.Online, a.LastSeen = s.online[id], s.lastSeen[id]
		if !a.Online && !n.AwaySince.IsZero() && s.cfg.RemoveAfter > 0 {
			a.RemoveAt = n.AwaySince.Add(s.cfg.RemoveAfter)
		}
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b proto.AdminNode) int { return a.OverlayIP.Compare(b.OverlayIP) })
	return out
}

// RemoveNode deletes the node identified by ref (id, hostname or public key),
// releases its address and invalidates its token. With revoke, its public
// key can never register again until unrevoked, and a still-usable reusable
// auth key the node joined with is revoked too, so the machine cannot
// rejoin under a new key (ADR-0017).
func (s *Server) RemoveNode(ref string, revoke bool) (proto.AdminRemoveResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.findLocked(ref)
	if n == nil {
		return proto.AdminRemoveResponse{}, fmt.Errorf("%w: %q", ErrNodeNotFound, ref)
	}
	var revokedKey string
	err := s.commitLocked(func(tx *store.Tx) error {
		if err := tx.DeleteNode(n.ID); err != nil || !revoke {
			return err
		}
		err := tx.Revoke(&store.Revocation{PublicKey: n.PublicKey, NodeID: n.ID, Hostname: n.Hostname,
			RevokedAt: s.cfg.Now().UTC()})
		if err != nil || n.AuthKeyID == "" {
			return err
		}
		k, err := tx.GetAuthKey(n.AuthKeyID)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil || s.keyState(k) != proto.AuthKeyUsable {
			return err
		}
		k.Revoked = true
		revokedKey = k.ID
		return tx.PutAuthKey(k)
	})
	if err != nil {
		return proto.AdminRemoveResponse{}, err
	}
	info := proto.AdminRemoveResponse{AdminNode: s.adminNode(n)}
	if revokedKey != "" {
		info.RevokedAuthKey = revokedKey
		s.log.Info("auth key revoked with node", "id", revokedKey, "node", n.ID)
	}
	delete(s.nodes, n.ID)
	delete(s.byToken, n.TokenHash)
	delete(s.byPubKey, n.PublicKey)
	s.syncRelayLocked()
	delete(s.lastSeen, n.ID)
	delete(s.online, n.ID)
	s.ipam.Release(n.OverlayIP)
	s.log.Info("node removed", "node", n.ID, "hostname", n.Hostname, "ip", n.OverlayIP, "revoked", revoke)
	return info, nil
}

// ApproveExit lets the node identified by ref serve as exit node, or
// withdraws that (ADR-0030). The approval is kept while the node does not
// offer itself, and takes effect when it does.
func (s *Server) ApproveExit(ref string, approve bool) (proto.AdminNode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.findLocked(ref)
	if n == nil {
		return proto.AdminNode{}, fmt.Errorf("%w: %q", ErrNodeNotFound, ref)
	}
	if n.ExitApproved != approve {
		updated := *n
		updated.ExitApproved = approve
		if err := s.commitLocked(func(tx *store.Tx) error { return tx.PutNode(&updated) }); err != nil {
			return proto.AdminNode{}, err
		}
		*n = updated
		s.log.Info("exit node approval changed", "node", n.ID, "hostname", n.Hostname, "approved", approve)
	}
	a := s.adminNode(n)
	a.Online, a.LastSeen = s.online[n.ID], s.lastSeen[n.ID]
	return a, nil
}

var (
	errBadRoute   = errors.New("invalid route")
	errBadRequest = errors.New("invalid request")
)

// ApproveRoutes sets the subnet routes the node identified by ref may
// serve (ADR-0033): routes, or with all every route it offers now. Routes
// approved but not offered take effect once the node offers them.
func (s *Server) ApproveRoutes(ref string, routes []netip.Prefix, all bool) (proto.AdminNode, error) {
	if err := proto.ValidateRoutes(routes, s.cfg.Prefix, s.cfg.Prefix6); err != nil {
		return proto.AdminNode{}, fmt.Errorf("%w: %w", errBadRoute, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.findLocked(ref)
	if n == nil {
		return proto.AdminNode{}, fmt.Errorf("%w: %q", ErrNodeNotFound, ref)
	}
	if all {
		routes = n.AdvertisedRoutes
	}
	routes = sortedRoutes(routes)
	if !slices.Equal(routes, n.ApprovedRoutes) {
		updated := *n
		updated.ApprovedRoutes = routes
		if err := s.commitLocked(func(tx *store.Tx) error { return tx.PutNode(&updated) }); err != nil {
			return proto.AdminNode{}, err
		}
		*n = updated
		s.log.Info("approved routes changed", "node", n.ID, "hostname", n.Hostname, "routes", routes)
	}
	a := s.adminNode(n)
	a.Online, a.LastSeen = s.online[n.ID], s.lastSeen[n.ID]
	return a, nil
}

func (s *Server) adminNode(n *store.Node) proto.AdminNode {
	return proto.AdminNode{NodeID: n.ID, Hostname: n.Hostname, PublicKey: n.PublicKey,
		OverlayIP: n.OverlayIP, OverlayIP6: s.ip6(n), Endpoint: n.Endpoint, CreatedAt: n.CreatedAt,
		AdvertiseExit: n.AdvertiseExit, ExitApproved: n.ExitApproved,
		AdvertisedRoutes: n.AdvertisedRoutes, ApprovedRoutes: n.ApprovedRoutes,
		Admin: n.Admin, KeyRotatedAt: n.KeyRotatedAt, Tags: n.Tags}
}

func (s *Server) findLocked(ref string) *store.Node {
	if n, ok := s.nodes[ref]; ok {
		return n
	}
	if k, err := wgtypes.ParseKey(ref); err == nil {
		if id, ok := s.byPubKey[k.String()]; ok {
			return s.nodes[id]
		}
	}
	return s.byHostnameLocked(ref)
}

// SetAdmin grants the node identified by ref admin rights, or withdraws
// them (ADR-0037). Only the server's own admin socket offers this.
func (s *Server) SetAdmin(ref string, admin bool) (proto.AdminNode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.findLocked(ref)
	if n == nil {
		return proto.AdminNode{}, fmt.Errorf("%w: %q", ErrNodeNotFound, ref)
	}
	if n.Admin != admin {
		updated := *n
		updated.Admin = admin
		if err := s.commitLocked(func(tx *store.Tx) error { return tx.PutNode(&updated) }); err != nil {
			return proto.AdminNode{}, err
		}
		*n = updated
		s.log.Info("admin rights changed", "node", n.ID, "hostname", n.Hostname, "admin", admin)
	}
	a := s.adminNode(n)
	a.Online, a.LastSeen = s.online[n.ID], s.lastSeen[n.ID]
	return a, nil
}

// remoteAdmin serves the admin API to admin nodes, authenticated by their
// node token, which their agent adds for its root user (ADR-0037). Only
// granting admin rights is left to the server's own socket.
func (s *Server) remoteAdmin(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		src := s.clientIP(r).String()
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		s.mu.Lock()
		id, known := s.byToken[hashToken(tok)]
		var n store.Node
		if known {
			n = *s.nodes[id]
		}
		s.mu.Unlock()
		if !ok || tok == "" || !known {
			s.unknownToken(w, r)
			return
		}
		actor := audit.Actor{Type: audit.ActorNode, NodeID: n.ID, Hostname: n.Hostname, Client: src}
		deny := func(reason string) {
			if action, ok := auditedRequest(r, r.URL.Path); ok {
				s.writeAudit(audit.Entry{Time: s.cfg.Now(), Actor: actor, Action: action, Result: audit.ResultDenied, Error: reason})
			}
			writeErr(w, http.StatusForbidden, reason)
		}
		switch {
		case !n.Admin:
			s.log.Warn("remote admin request refused", "node", n.ID, "hostname", n.Hostname, "path", r.URL.Path)
			deny(fmt.Sprintf("node %s has no admin rights; grant them on the server host with 'nimbus nodes admin %s on'", n.Hostname, n.Hostname))
			return
		case r.URL.Path == proto.AdminPathAdmin:
			deny("admin rights can only be granted on the server host")
			return
		case r.URL.Path == proto.AdminPathBackup:
			deny("backups contain the server's private keys and are only made on the server host")
			return
		}
		s.log.Info("remote admin request", "node", n.ID, "hostname", n.Hostname, "method", r.Method, "path", r.URL.Path, "client", src)
		h.ServeHTTP(w, withActor(r, actor))
	})
}
