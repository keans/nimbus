package netcfg

import (
	"errors"
	"net"
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"
)

// PeerCred returns the user id and groups of the process at the other end
// of a unix socket connection (ADR-0046). SO_PEERCRED gives the primary
// group; supplementary groups come from the group database.
func PeerCred(c net.Conn) (uid uint32, gids []uint32, err error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, nil, errors.New("not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, nil, err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, nil, err
	}
	if serr != nil {
		return 0, nil, serr
	}
	gids = []uint32{cred.Gid}
	if u, err := user.LookupId(strconv.FormatUint(uint64(cred.Uid), 10)); err == nil {
		if ids, err := u.GroupIds(); err == nil {
			for _, s := range ids {
				if g, err := strconv.ParseUint(s, 10, 32); err == nil {
					gids = append(gids, uint32(g))
				}
			}
		}
	}
	return cred.Uid, gids, nil
}
