package nova

import (
	"syscall"

	"golang.org/x/sys/windows"
)

func reuseAddress(_, _ string, c syscall.RawConn) (err error) {
	e := c.Control(func(fd uintptr) {
		err = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
	})
	if e != nil {
		return e
	}
	return err
}
