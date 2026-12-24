package release

import "sync"

var defaultDepsMu sync.RWMutex
var defaultDeps Deps

// SetDefaultDeps configures application callbacks for callers of the direct
// delivery helpers. APIs that accept Deps continue to use their explicit value.
func SetDefaultDeps(d Deps) {
	defaultDepsMu.Lock()
	defaultDeps = d
	defaultDepsMu.Unlock()
}

func DefaultDeps() Deps {
	defaultDepsMu.RLock()
	defer defaultDepsMu.RUnlock()
	return defaultDeps
}
