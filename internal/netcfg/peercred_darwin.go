package netcfg

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

// PeerCred returns the user id and groups of the process at the other end
// of a unix socket connection (ADR-0046), from LOCAL_PEERCRED, which also
// carries the groups that directory services know.
func PeerCred(c net.Conn) (uid uint32, gids []uint32, err error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, nil, errors.New("not a unix socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, nil, err
	}
	var cred *unix.Xucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, nil, err
	}
	if serr != nil {
		return 0, nil, serr
	}
	for i := 0; i < int(cred.Ngroups) && i < len(cred.Groups); i++ {
		gids = append(gids, cred.Groups[i])
	}
	return cred.Uid, gids, nil
}
