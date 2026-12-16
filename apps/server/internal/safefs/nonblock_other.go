//go:build !unix

package safefs

// openNonBlock is a no-op outside Unix; FIFOs are a Unix concern.
const openNonBlock = 0
