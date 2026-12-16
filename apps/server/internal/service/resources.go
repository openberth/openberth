package service

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"

	"github.com/AmirSoleimani/openberth/apps/server/internal/store"
)

// dockerSizeRe mirrors the size grammar Docker uses for --memory
// (go-units RAMInBytes), so every value Docker accepts is accepted here.
var dockerSizeRe = regexp.MustCompile(`^(\d+(\.\d+)*) ?([kKmMgGtTpP])?[iI]?[bB]?$`)

// minContainerMemory is Docker's own floor for --memory.
const minContainerMemory = 6 << 20

// parseMemoryBytes converts a Docker memory size ("512m", "1.5g", "2GiB")
// to bytes, using binary multiples as Docker does.
func parseMemoryBytes(s string) (int64, error) {
	m := dockerSizeRe.FindStringSubmatch(s)
	if m == nil {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	f, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	mult := 1.0
	switch strings.ToLower(m[3]) {
	case "k":
		mult = 1 << 10
	case "m":
		mult = 1 << 20
	case "g":
		mult = 1 << 30
	case "t":
		mult = 1 << 40
	case "p":
		mult = 1 << 50
	}
	return int64(f * mult), nil
}

// validateResourceOverrides checks per-deployment memory / cpus overrides
// before they reach `docker run --memory/--cpus`. Empty means "use the
// default" and is always fine.
//
// Docker reads 0 as "no limit", so a user could previously lift their own
// deployment's memory and CPU ceilings entirely. Non-admins must now request
// a positive amount, and — when an admin has set container.max_memory /
// container.max_cpus — no more than that. Admins are not restricted.
func (svc *Service) validateResourceOverrides(user *store.User, memory, cpus string) error {
	admin := IsAdmin(user)
	if memory != "" {
		b, err := parseMemoryBytes(memory)
		if err != nil {
			return ErrBadRequest(fmt.Sprintf("Invalid memory %q: use a size like 512m or 2g.", memory))
		}
		if !admin {
			if b < minContainerMemory {
				return ErrBadRequest("Memory must be at least 6m (a value of 0 would remove the limit).")
			}
			if max, _ := svc.Store.GetSetting("container.max_memory"); max != "" {
				if mb, err := parseMemoryBytes(max); err == nil && mb > 0 && b > mb {
					return ErrBadRequest(fmt.Sprintf("Memory %s exceeds this server's maximum of %s.", memory, max))
				}
			}
		}
	}
	if cpus != "" {
		c, err := strconv.ParseFloat(cpus, 64)
		if err != nil || math.IsNaN(c) || math.IsInf(c, 0) || c < 0 {
			return ErrBadRequest(fmt.Sprintf("Invalid cpus %q: use a number like 0.5 or 2.", cpus))
		}
		if !admin {
			if c == 0 {
				return ErrBadRequest("CPUs must be greater than 0 (a value of 0 would remove the limit).")
			}
			if max, _ := svc.Store.GetSetting("container.max_cpus"); max != "" {
				if mc, err := strconv.ParseFloat(max, 64); err == nil && mc > 0 && c > mc {
					return ErrBadRequest(fmt.Sprintf("CPUs %s exceeds this server's maximum of %s.", cpus, max))
				}
			}
		}
	}
	return nil
}
