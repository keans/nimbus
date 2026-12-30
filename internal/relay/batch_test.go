package relay

import (
	"bytes"
	"testing"
)

func TestAppendFrames(t *testing.T) {
	q := make(chan []byte, 4)
	q <- []byte("two")
	q <- []byte("three")
	out := appendFrames(nil, []byte("one"), q)
	if len(q) != 0 {
		t.Fatalf("%d frames left waiting", len(q))
	}
	r := bytes.NewReader(out)
	buf := make([]byte, MaxFrame)
	for _, want := range []string{"one", "two", "three"} {
		f, err := ReadFrame(r, buf)
		if err != nil || string(f) != want {
			t.Fatalf("got %q, %v; want %q", f, err, want)
		}
	}

	// A full batch leaves the rest waiting.
	q <- []byte("next")
	out = appendFrames(nil, make([]byte, MaxFrame), q)
	if len(q) != 1 || len(out) != 2+MaxFrame {
		t.Fatalf("batch of %d bytes, %d waiting", len(out), len(q))
	}

	// A closed queue ends the batch.
	close(q)
	<-q
	if out = appendFrames(nil, []byte("last"), q); len(out) != 2+len("last") {
		t.Fatalf("batch of %d bytes", len(out))
	}
}
