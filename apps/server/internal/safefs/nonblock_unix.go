//go:build unix

package safefs

import "syscall"

// openNonBlock makes opening a FIFO return immediately instead of waiting for
// a writer. It has no effect on regular files.
const openNonBlock = syscall.O_NONBLOCK
