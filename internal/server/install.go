package server

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"io"
	"maps"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/keans/nimbus/internal/proto"
)

// The install script and the binaries it installs (ADR-0044). Both are
// served without authentication: the binaries are no secret, and the
// script holds nothing but the server's URL, pin and checksums. Integrity
// comes from the pin in the command 'authkeys create' prints, which curl
// checks for the script, and the script for each binary through its
// checksum.

//go:embed install.sh.tmpl
var installTemplate string

var installTmpl = template.Must(template.New("install").Funcs(template.FuncMap{"quote": shellQuote}).Parse(installTemplate))

// platformRe is the form of a platform name: os-arch as Go spells them.
var platformRe = regexp.MustCompile(`^(linux|darwin)-(amd64|arm64)$`)

// ValidPlatform reports whether p names a platform the script can detect.
func ValidPlatform(p string) bool { return platformRe.MatchString(p) }

func (s *Server) installable() bool {
	return s.cfg.PublicURL != "" && len(s.cfg.Downloads) > 0
}

// pinOption is curl's --pinnedpubkey value for the self-signed key, or
// "" when the certificate is checked against the system's CAs.
func (s *Server) pinOption() string {
	fp := s.Fingerprint()
	if fp == "" {
		return ""
	}
	b, err := hex.DecodeString(fp)
	if err != nil {
		return ""
	}
	return "sha256//" + base64.StdEncoding.EncodeToString(b)
}

// InstallCommand is the line that installs nimbus on a new machine and
// joins it, or "" without downloads. A join code on a command line shows
// in shell history and to other users through ps, so it is put there only
// for single-use keys; for reusable ones the script asks for it.
func (s *Server) InstallCommand(joinCode string, reusable bool) string {
	if !s.installable() {
		return ""
	}
	curl := "curl -fsS"
	if pin := s.pinOption(); pin != "" {
		// -k: the certificate is self-signed; --pinnedpubkey still
		// checks its key, which is what the join code pins too.
		curl += " -k --pinnedpubkey " + pin
	}
	line := curl + " " + shellQuote(strings.TrimRight(s.cfg.PublicURL, "/")+proto.PathInstall) + " | sudo sh"
	if !reusable {
		line += " -s -- --join=" + joinCode
	}
	return line
}

type checksum struct {
	size    int64
	modTime time.Time
	sum     string
}

var (
	sumsMu sync.Mutex
	sums   = map[string]checksum{}
)

// fileSum returns the SHA-256 of a download, computed again only when the
// file changed.
func fileSum(path string) (string, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	sumsMu.Lock()
	c, ok := sums[path]
	sumsMu.Unlock()
	if ok && c.size == fi.Size() && c.modTime.Equal(fi.ModTime()) {
		return c.sum, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	sumsMu.Lock()
	sums[path] = checksum{fi.Size(), fi.ModTime(), sum}
	sumsMu.Unlock()
	return sum, nil
}

type installData struct {
	URL, Pin  string
	Platforms []installPlatform
	Offered   string
}

type installPlatform struct{ Name, Sum string }

func (s *Server) handleInstall(w http.ResponseWriter, _ *http.Request) {
	d := installData{URL: strings.TrimRight(s.cfg.PublicURL, "/"), Pin: s.pinOption()}
	for _, p := range slices.Sorted(maps.Keys(s.cfg.Downloads)) {
		sum, err := fileSum(s.cfg.Downloads[p])
		if err != nil {
			s.log.Warn("download not available", "platform", p, "err", err)
			continue
		}
		d.Platforms = append(d.Platforms, installPlatform{p, sum})
	}
	names := make([]string, len(d.Platforms))
	for i, p := range d.Platforms {
		names[i] = p.Name
	}
	d.Offered = strings.Join(names, " ")
	var b bytes.Buffer
	if err := installTmpl.Execute(&b, d); err != nil {
		writeErr(w, http.StatusInternalServerError, "install script: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b.Bytes())
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	p, ok := strings.CutPrefix(r.PathValue("file"), "nimbus-")
	path := s.cfg.Downloads[p]
	if !ok || path == "" {
		writeErr(w, http.StatusNotFound, "no such download")
		return
	}
	// Each binary is megabytes: a few at once per address, then one a
	// minute, so downloads cannot fill the server's link (ADR-0067).
	if !s.downloads.take(s.clientIP(r)) {
		w.Header().Set("Retry-After", "60")
		writeErr(w, http.StatusTooManyRequests, "too many downloads from this address, try again in a minute")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		s.log.Warn("download not available", "platform", p, "err", err)
		writeErr(w, http.StatusNotFound, "download not available")
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "download not available")
		return
	}
	// A binary takes longer than the API's write timeout on a slow link.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(15 * time.Minute))
	w.Header().Set("Content-Type", "application/octet-stream")
	s.log.Info("binary downloaded", "platform", p)
	s.log.Debug("binary download", "platform", p, "client", s.clientIP(r))
	http.ServeContent(w, r, "", fi.ModTime(), f)
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
