package metrics

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func scrape(t *testing.T, h http.Handler) string {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", Path, nil))
	if rec.Code != 200 || rec.Header().Get("Content-Type") != ContentType {
		t.Fatalf("code %d, type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	return rec.Body.String()
}

func TestFormat(t *testing.T) {
	var rejected CounterVec
	rejected.Inc("proof")
	rejected.Inc("proof")
	h := NewHistogram(0.1, 1)
	for _, v := range []float64{0.05, 0.5, 0.5, 3} {
		h.Observe(v)
	}
	got := scrape(t, Handler(func(w *Writer) {
		w.Family("x_peers", Gauge, "Peers.\nSecond line \\ end.")
		w.Sample("x_peers", 2, "path", "direct", "peer", "a\"b\\c\nd")
		w.Sample("x_bytes", 12345678901)
		rejected.Write(w, "x_rejections_total", "Rejections.", "reason", "replay", "proof")
		h.Write(w, "x_seconds", "Latency.")
	}))
	want := `# HELP x_peers Peers.\nSecond line \\ end.
# TYPE x_peers gauge
x_peers{path="direct",peer="a\"b\\c\nd"} 2
x_bytes 12345678901
# HELP x_rejections_total Rejections.
# TYPE x_rejections_total counter
x_rejections_total{reason="proof"} 2
x_rejections_total{reason="replay"} 0
# HELP x_seconds Latency.
# TYPE x_seconds histogram
x_seconds_bucket{le="0.1"} 1
x_seconds_bucket{le="1"} 3
x_seconds_bucket{le="+Inf"} 4
x_seconds_sum 4.05
x_seconds_count 4
`
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestHandlerRefusesPost(t *testing.T) {
	rec := httptest.NewRecorder()
	Handler(func(*Writer) {}).ServeHTTP(rec, httptest.NewRequest("POST", Path, nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("code %d", rec.Code)
	}
}

func TestServe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	addr, err := Serve(ctx, "127.0.0.1:0", Handler(func(w *Writer) { w.One("x_up", Gauge, "Up.", 1) }), log)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get("http://" + addr.String() + Path)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "x_up 1\n") {
		t.Fatalf("body %q", body)
	}
	resp, err = http.Get("http://" + addr.String() + "/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("other path: %d", resp.StatusCode)
	}
	if _, err := Serve(ctx, addr.String(), nil, log); err == nil {
		t.Fatal("bound a used address")
	}
}
