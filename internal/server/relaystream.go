package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/keans/nimbus/internal/relay"
)

// handleRelayStream serves the relay over the API's port (ADR-0063): an
// HTTP/1.1 upgrade to relay.StreamProtocol, then the relay's frames, each
// with its length. The relay checks the node's hello, as over UDP.
func (s *Server) handleRelayStream(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	rl := s.relay
	s.mu.Unlock()
	if rl == nil || !s.cfg.Relay {
		writeErr(w, http.StatusNotFound, "this server does not relay")
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), relay.StreamProtocol) || !hasToken(r.Header.Get("Connection"), "upgrade") {
		writeErr(w, http.StatusBadRequest, "want Connection: Upgrade and Upgrade: "+relay.StreamProtocol)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		// HTTP/2 cannot be hijacked; the agent asks for HTTP/1.1.
		writeErr(w, http.StatusHTTPVersionNotSupported, "the relay stream needs HTTP/1.1")
		return
	}
	// A stream is charged as a failed attempt until its hello is
	// accepted, so an address can have only a few streams waiting for one
	// (ADR-0066, ADR-0067).
	client := s.clientIP(r)
	if !s.limiter.take(client) {
		writeErr(w, http.StatusTooManyRequests, "too many failed requests, slow down")
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		s.limiter.refund(client)
		return
	}
	_ = conn.SetDeadline(time.Time{}) // the server's timeouts are for requests
	brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: " + relay.StreamProtocol + "\r\nConnection: Upgrade\r\n\r\n")
	if err := brw.Flush(); err != nil {
		_ = conn.Close()
		return
	}
	err = rl.ServeStream(conn, brw.Reader, func() { s.limiter.refund(client) })
	if errors.Is(err, relay.ErrTooManyStreams) {
		s.limiter.refund(client) // the server's limit, not the client's fault
		s.log.Warn("relay stream refused", "err", err, "client", client)
	}
}

// hasToken reports whether the comma-separated header value v holds token.
func hasToken(v, token string) bool {
	for t := range strings.SplitSeq(v, ",") {
		if strings.EqualFold(strings.TrimSpace(t), token) {
			return true
		}
	}
	return false
}
