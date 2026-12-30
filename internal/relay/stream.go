package relay

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// The relay over the server's HTTPS port (ADR-0063), for nodes whose
// network blocks UDP towards the server. A node sends GET StreamPath with
// "Upgrade: nimbus-relay"; after "101 Switching Protocols" both sides
// exchange the same frames as over UDP, each with a 2-byte big-endian
// length in front. The node's first frame is a hello, as over UDP, and it
// says hello again every HelloEvery.
const (
	StreamPath     = "/api/v1/relay"
	StreamProtocol = "nimbus-relay"
	// MaxFrame bounds a frame on a stream: a WireGuard packet of the
	// largest MTU plus the header.
	MaxFrame = 65535
)

// AppendFrame appends frame to dst with its length in front. Writers
// collect several frames this way and write them at once: one TLS record
// and one syscall for a batch, and a single Write never interleaves with
// another writer's.
func AppendFrame(dst, frame []byte) ([]byte, error) {
	if len(frame) > MaxFrame {
		return dst, fmt.Errorf("relay frame of %d bytes", len(frame))
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(frame)))
	return append(dst, frame...), nil
}

// WriteFrame writes one length-prefixed frame in a single Write.
func WriteFrame(w io.Writer, frame []byte) error {
	b, err := AppendFrame(make([]byte, 0, 2+len(frame)), frame)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// ReadFrame reads one length-prefixed frame into buf, which must hold
// MaxFrame bytes, and returns it.
func ReadFrame(r io.Reader, buf []byte) ([]byte, error) {
	var n [2]byte
	if _, err := io.ReadFull(r, n[:]); err != nil {
		return nil, err
	}
	size := int(binary.BigEndian.Uint16(n[:]))
	if size > len(buf) {
		return nil, errors.New("relay frame larger than the buffer")
	}
	if _, err := io.ReadFull(r, buf[:size]); err != nil {
		return nil, err
	}
	return buf[:size], nil
}
