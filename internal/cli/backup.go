package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/keans/nimbus/internal/audit"
	"github.com/keans/nimbus/internal/proto"
	"github.com/keans/nimbus/internal/server/store"
	"github.com/keans/nimbus/internal/tlspin"
	"github.com/keans/nimbus/internal/unixsock"
)

// BackupCmd copies the server database (ADR-0039).
type BackupCmd struct {
	File        string `arg:"" type:"path" help:"Backup file to write (mode 0600). It holds the server's private keys: keep it as safe as the server."`
	AdminSocket string `default:"${admin_socket}" env:"NIMBUS_ADMIN_SOCKET" type:"path" help:"Server admin socket; a running server writes the backup through it."`
	DB          string `default:"${server_db}" env:"NIMBUS_DB" type:"path" help:"Server database, read directly when the server is not running."`
	Force       bool   `env:"NIMBUS_BACKUP_FORCE" help:"Overwrite an existing backup file."`
	AuditLog    string `name:"audit-log" env:"NIMBUS_AUDIT_LOG" type:"path" help:"Audit log of the server; a backup read from the database file is recorded here, one through the server by the server. Default: audit.log next to --db; off for none."`
}

// Run writes the backup to a temporary file, checks it and renames it.
func (c *BackupCmd) Run(*Globals) error {
	direct := false // read from the database file: audited here, not by the server
	err := c.run(&direct)
	if direct {
		auditLocal(c.AuditLog, c.DB, "backup", map[string]any{"file": c.File}, err)
	}
	return err
}

func (c *BackupCmd) run(direct *bool) error {
	if _, err := os.Stat(c.File); err == nil && !c.Force {
		return fmt.Errorf("%s exists; pass --force to overwrite it", c.File)
	}
	tmp, err := os.CreateTemp(filepath.Dir(c.File), ".nimbus-backup-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // after the rename, this fails harmlessly
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	from, err := c.write(tmp, direct)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	sum, err := store.Inspect(tmp.Name())
	if err != nil {
		return fmt.Errorf("the backup failed its check: %w", err)
	}
	if err := os.Rename(tmp.Name(), c.File); err != nil {
		return err
	}
	syncDir(filepath.Dir(c.File))
	fmt.Printf("backup of %s written to %s\n", from, c.File)
	printSummary(sum)
	return nil
}

// write copies the database through the running server or, without its
// admin socket, directly from the file.
func (c *BackupCmd) write(w io.Writer, direct *bool) (string, error) {
	if _, err := os.Stat(c.AdminSocket); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		_, err := unixsock.Download(ctx, c.AdminSocket, proto.AdminPathBackup, w)
		return "the running server", err
	}
	if _, err := store.BackupFile(c.DB, w); err != nil {
		*direct = !errors.Is(err, fs.ErrNotExist) // no database: nothing to audit
		if !*direct {
			return "", fmt.Errorf("neither the admin socket %s nor the database %s exists: run this on the server host, with --db or --config if needed", c.AdminSocket, c.DB)
		}
		return "", inUse(fmt.Errorf("%s: %w", c.DB, err))
	}
	*direct = true
	return c.DB, nil
}

// inUse adds what to do to err if a server has the database open.
func inUse(err error) error {
	if errors.Is(err, store.ErrInUse) {
		return fmt.Errorf("%w: stop the server first, or run this through its admin socket", err)
	}
	return err
}

// RestoreCmd replaces the server database with a backup (ADR-0039).
type RestoreCmd struct {
	File     string `arg:"" type:"existingfile" help:"Backup file from 'nimbus backup'."`
	DB       string `default:"${server_db}" env:"NIMBUS_DB" type:"path" help:"Server database to replace; the server must be stopped. The old one is kept next to it."`
	AuditLog string `name:"audit-log" env:"NIMBUS_AUDIT_LOG" type:"path" help:"Audit log of the server, where the restore is recorded. Default: audit.log next to --db; off for none."`
}

// Run checks the backup, keeps the current database and puts the backup
// in its place.
func (c *RestoreCmd) Run(*Globals) error {
	details := map[string]any{"file": c.File}
	err := c.run(details)
	auditLocal(c.AuditLog, c.DB, "restore", details, err)
	return err
}

func (c *RestoreCmd) run(details map[string]any) error {
	sum, err := store.Inspect(c.File)
	if err != nil {
		return inUse(err)
	}
	cur, curErr := store.Inspect(c.DB)
	switch {
	case errors.Is(curErr, store.ErrInUse):
		return fmt.Errorf("%s is in use: stop the server first", c.DB)
	case errors.Is(curErr, fs.ErrNotExist):
	case curErr != nil:
		fmt.Fprintf(os.Stderr, "warning: the current database is unreadable (%v); it is kept anyway\n", curErr)
	}
	exists := !errors.Is(curErr, fs.ErrNotExist)

	// Write the backup next to the database, then swap.
	if err := os.MkdirAll(filepath.Dir(c.DB), 0o700); err != nil {
		return err
	}
	tmp := c.DB + ".restore-tmp"
	if err := copyFile(c.File, tmp); err != nil {
		os.Remove(tmp)
		return err
	}
	kept := ""
	owner := filepath.Dir(c.DB) // a new database belongs to its directory's owner
	if exists {
		owner = c.DB
	}
	if st, err := os.Stat(owner); err == nil {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			// The server may run as its own user: keep the owner.
			_ = os.Chown(tmp, int(sys.Uid), int(sys.Gid))
		}
	}
	if exists {
		kept = c.DB + ".before-restore-" + time.Now().UTC().Format("20060102T150405Z")
		if err := os.Rename(c.DB, kept); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	if err := os.Rename(tmp, c.DB); err != nil {
		return err
	}
	syncDir(filepath.Dir(c.DB))
	if curErr == nil {
		// Keep the map version moving forward, so agents take the restored
		// map at once.
		if err := store.RaiseVersion(c.DB, max(cur.Version, sum.Version)+1); err != nil {
			return err
		}
	}

	details["map_version"], details["nodes"] = sum.Version, sum.Nodes
	if kept != "" {
		details["kept"] = kept
	}
	fmt.Printf("restored %s from %s\n", c.DB, c.File)
	if kept != "" {
		fmt.Printf("the previous database is kept as %s\n", kept)
	}
	printSummary(sum)
	if curErr == nil {
		restoreWarnings(cur, sum)
	}
	fmt.Println("start the server again; nodes that joined after the backup must join again with a new join code")
	return nil
}

// restoreWarnings explains what agents notice when the restored keys
// differ from the ones they follow now (ADR-0036).
func restoreWarnings(cur, restored store.Summary) {
	if cur.ServerKey != restored.ServerKey {
		fmt.Println("note: the server's X25519 key differs from the current one; agents fetch it again on their next registration")
	}
	if cur.TLSKey == nil || restored.TLSKey == nil {
		return
	}
	fp := tlspin.FingerprintKey(restored.TLSKey)
	known := tlspin.FingerprintKey(cur.TLSKey) == fp ||
		(cur.NextTLSKey != nil && tlspin.FingerprintKey(cur.NextTLSKey) == fp)
	if !known {
		fmt.Printf("warning: the self-signed TLS key differs from the current one. With the self-signed certificate, agents pin %s\n"+
			"and refuse the restored server (%s). Restore a newer backup, or rejoin the nodes with new join codes.\n",
			tlspin.FingerprintKey(cur.TLSKey), fp)
	}
}

// auditLocal records an action of this command on the server's audit log
// (ADR-0051). Not being able to is reported, not fatal: the action is done.
func auditLocal(flag, db, action string, details map[string]any, err error) {
	l, oerr := openAudit(flag, db)
	if oerr == nil {
		result, msg := audit.Result(err)
		oerr = l.Write(audit.Entry{Actor: audit.Local(), Action: action, Details: details, Result: result, Error: msg})
	}
	if oerr != nil {
		fmt.Fprintf(os.Stderr, "warning: %v\n", oerr)
	}
}

func printSummary(s store.Summary) {
	fmt.Printf("  nodes %d, auth keys %d, revoked keys %d, map version %d\n", s.Nodes, s.AuthKeys, s.Revoked, s.Version)
	fmt.Printf("  server key %s\n", s.ServerKey)
	if s.TLSKey != nil {
		fmt.Printf("  self-signed TLS fingerprint %s\n", tlspin.FingerprintKey(s.TLSKey))
	}
	if s.NextTLSKey != nil {
		fmt.Printf("  pending TLS fingerprint %s\n", tlspin.FingerprintKey(s.NextTLSKey))
	}
	if s.Policy {
		fmt.Println("  access rules set")
	}
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// syncDir makes a rename in dir durable; errors are ignored, as some file
// systems do not support it.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
}
