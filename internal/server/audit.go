package server

import (
	"context"
	"net/http"

	"github.com/keans/nimbus/internal/audit"
	"github.com/keans/nimbus/internal/proto"
)

type actorKey struct{}

// actorOf is who sent r: an admin node through remoteAdmin, or else the
// local admin socket.
func actorOf(r *http.Request) audit.Actor {
	if a, ok := r.Context().Value(actorKey{}).(audit.Actor); ok {
		return a
	}
	return audit.Actor{Type: audit.ActorSocket}
}

func withActor(r *http.Request, a audit.Actor) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), actorKey{}, a))
}

// Audited admin actions, by request path (ADR-0051). Reads are not
// audited; backups are, as they copy the server's private keys.
var auditActions = map[string]string{
	proto.AdminPathRemove:           "nodes.remove",
	proto.AdminPathExit:             "nodes.exit",
	proto.AdminPathRoutes:           "nodes.routes",
	proto.AdminPathAdmin:            "nodes.admin",
	proto.AdminPathTags:             "nodes.tags",
	proto.AdminPathUnrevoke:         "nodes.unrevoke",
	proto.AdminPathACL:              "acl.set", // or acl.clear, see the handler
	proto.AdminPathServerKeysRotate: "server-keys.rotate",
	proto.AdminPathAuthKeys:         "authkeys.create",
	proto.AdminPathAuthKeyRevoke:    "authkeys.revoke",
	proto.AdminPathBackup:           "backup",
}

// auditedRequest reports whether r is an action the audit log records.
func auditedRequest(r *http.Request, path string) (string, bool) {
	action, ok := auditActions[path]
	if !ok || (r.Method == http.MethodGet && path != proto.AdminPathBackup) {
		return "", false
	}
	return action, true
}

// audit records an admin action and its outcome. A failure to write is
// logged; the action itself is done by then.
func (s *Server) audit(r *http.Request, action, target string, details map[string]any, err error) {
	result, msg := audit.Result(err)
	s.writeAudit(audit.Entry{Time: s.cfg.Now(), Actor: actorOf(r), Action: action, Target: target,
		Details: details, Result: result, Error: msg})
}

func (s *Server) writeAudit(e audit.Entry) {
	if err := s.cfg.Audit.Write(e); err != nil {
		s.log.Error("audit log not written", "err", err, "action", e.Action, "target", e.Target, "result", e.Result)
	}
}

// nodeDetails names the node an action changed, once it was found.
func nodeDetails(n proto.AdminNode, err error, more map[string]any) map[string]any {
	if more == nil {
		more = map[string]any{}
	}
	if err == nil && n.NodeID != "" {
		more["node_id"], more["hostname"] = n.NodeID, n.Hostname
	}
	return more
}
