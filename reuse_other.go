//go:build !unix && !windows

package nova

import "syscall"

func reuseAddress(_, _ string, _ syscall.RawConn) error { return nil }
