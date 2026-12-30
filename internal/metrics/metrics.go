// Package metrics writes the Prometheus text exposition format and serves
// it on a listen address of its own (ADR-0049). It holds only what the
// server and the agent need: values are read from their state at scrape
// time, plus counters, labelled counters and histograms they update.
package metrics

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ContentType is the text exposition format, version 0.0.4.
const ContentType = "text/plain; version=0.0.4; charset=utf-8"

// Metric types.
const (
	Counter = "counter"
	Gauge   = "gauge"
)

// Writer writes metric families. Write each family's samples right after
// its Family call.
type Writer struct {
	w *bufio.Writer
}

// Family starts a metric family.
func (w *Writer) Family(name, typ, help string) {
	fmt.Fprintf(w.w, "# HELP %s %s\n# TYPE %s %s\n", name, escapeHelp(help), name, typ)
}

// Sample writes one sample; labels are name, value pairs.
func (w *Writer) Sample(name string, v float64, labels ...string) {
	w.w.WriteString(name)
	if len(labels) > 0 {
		w.w.WriteByte('{')
		for i := 0; i+1 < len(labels); i += 2 {
			if i > 0 {
				w.w.WriteByte(',')
			}
			w.w.WriteString(labels[i])
			w.w.WriteString(`="`)
			labelEscaper.WriteString(w.w, labels[i+1])
			w.w.WriteByte('"')
		}
		w.w.WriteByte('}')
	}
	w.w.WriteByte(' ')
	w.w.WriteString(formatValue(v))
	w.w.WriteByte('\n')
}

// One writes a family with a single unlabelled sample.
func (w *Writer) One(name, typ, help string, v float64) {
	w.Family(name, typ, help)
	w.Sample(name, v)
}

func formatValue(v float64) string {
	switch {
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	case math.IsNaN(v):
		return "NaN"
	}
	if v == math.Trunc(v) && math.Abs(v) < 1e15 {
		return strconv.FormatFloat(v, 'f', -1, 64) // counters: 1234567, not 1.234567e+06
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

// The format escapes only these in label values and help texts.
var (
	labelEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	helpEscaper  = strings.NewReplacer(`\`, `\\`, "\n", `\n`)
)

func escapeHelp(s string) string { return helpEscaper.Replace(s) }

// Handler serves the families that collect writes.
func Handler(collect func(*Writer)) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			rw.Header().Set("Allow", "GET, HEAD")
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		rw.Header().Set("Content-Type", ContentType)
		bw := bufio.NewWriter(rw)
		collect(&Writer{w: bw})
		bw.Flush()
	})
}

// Path is where Serve answers; the listener serves nothing else.
const Path = "/metrics"

// Serve serves handler at Path on addr until ctx is done. It returns once
// the address is bound, so a wrong address fails the start.
func Serve(ctx context.Context, addr string, handler http.Handler, log *slog.Logger) (net.Addr, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle(Path, handler)
	hs := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	go func() {
		if err := hs.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Warn("metrics listener stopped", "err", err)
		}
	}()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		hs.Shutdown(sctx)
	}()
	return ln.Addr(), nil
}

// CounterVec counts by the value of one label, such as a reason.
type CounterVec struct {
	mu sync.Mutex
	m  map[string]uint64
}

// Inc adds one for value.
func (c *CounterVec) Inc(value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]uint64{}
	}
	c.m[value]++
}

// Get returns the count for value.
func (c *CounterVec) Get(value string) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.m[value]
}

// Write writes the family with one sample per value seen, plus zero for
// each of known not seen yet, so that rates work from the first scrape.
func (c *CounterVec) Write(w *Writer, name, help, label string, known ...string) {
	c.mu.Lock()
	m := make(map[string]uint64, len(c.m)+len(known))
	for _, k := range known {
		m[k] = 0
	}
	for k, v := range c.m {
		m[k] = v
	}
	c.mu.Unlock()
	w.Family(name, Counter, help)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		w.Sample(name, float64(m[k]), label, k)
	}
}

// Histogram counts observations into buckets with fixed upper bounds.
type Histogram struct {
	bounds []float64
	mu     sync.Mutex
	counts []uint64 // per bucket, not cumulative; the last is +Inf
	sum    float64
}

// NewHistogram returns a histogram with the given ascending upper bounds.
func NewHistogram(bounds ...float64) *Histogram {
	return &Histogram{bounds: bounds, counts: make([]uint64, len(bounds)+1)}
}

// Observe records one value.
func (h *Histogram) Observe(v float64) {
	i, _ := slices.BinarySearch(h.bounds, v)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.counts[i]++
	h.sum += v
}

// Write writes the histogram's family.
func (h *Histogram) Write(w *Writer, name, help string) {
	h.mu.Lock()
	counts := slices.Clone(h.counts)
	sum := h.sum
	h.mu.Unlock()
	w.Family(name, "histogram", help)
	var cum uint64
	for i, b := range h.bounds {
		cum += counts[i]
		w.Sample(name+"_bucket", float64(cum), "le", formatValue(b))
	}
	cum += counts[len(h.bounds)]
	w.Sample(name+"_bucket", float64(cum), "le", "+Inf")
	w.Sample(name+"_sum", sum)
	w.Sample(name+"_count", float64(cum))
}
