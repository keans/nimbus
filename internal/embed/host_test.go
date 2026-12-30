package embed

import (
	"os"
	"testing"
	"time"
)

// A read of the tunnel ends when the device closes, as stopping the
// extension needs; the descriptor the system gave stays open.
func TestPollableClose(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	defer r.Close()
	f, err := pollable(int(r.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := f.Read(make([]byte, 1))
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	f.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("read after close succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read still blocked after close")
	}
	if _, err := w.Write([]byte("x")); err != nil {
		t.Fatalf("the original descriptor was closed: %v", err)
	}
	if _, err := pollable(-1); err == nil {
		t.Fatal("pollable(-1) succeeded")
	}
}
