package cli

import (
	"strings"
	"testing"

	"rsc.io/qr"
)

// The drawing, read back module by module, is the QR code with its border.
func TestWriteQR(t *testing.T) {
	text := "nimbus://join?code=nj1-" + strings.Repeat("x", 220)
	var b strings.Builder
	if err := writeQR(&b, text); err != nil {
		t.Fatal(err)
	}
	code, _ := qr.Encode(text, qr.M)
	size := code.Size + 8
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) != (size+1)/2 {
		t.Fatalf("%d lines for %d module rows", len(lines), size)
	}
	if size > 80 {
		t.Errorf("%d columns: too wide for a terminal", size)
	}
	for i, line := range lines {
		cells := []rune(strings.TrimSuffix(strings.TrimPrefix(line, "\x1b[30;107m"), "\x1b[0m"))
		if len(cells) != size {
			t.Fatalf("line %d: %d cells, want %d", i, len(cells), size)
		}
		for x, r := range cells {
			top, bottom := r == '█' || r == '▀', r == '█' || r == '▄'
			if top != code.Black(x-4, 2*i-4) || bottom != code.Black(x-4, 2*i+1-4) {
				t.Fatalf("module %d,%d drawn wrong", x, 2*i)
			}
		}
	}
	if _, err := qr.Encode(strings.Repeat("x", 5000), qr.M); err == nil {
		t.Skip("encoder takes anything")
	}
	if err := writeQR(&b, strings.Repeat("x", 5000)); err == nil {
		t.Error("oversized text accepted")
	}
}
