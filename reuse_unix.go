//go:build unix

package nova

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func reuseAddress(_, _ string, c syscall.RawConn) (err error) {
	e := c.Control(func(fd uintptr) {
		if err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err == nil {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1)
		}
	})
	if e != nil {
		return e
	}
	return err
}
