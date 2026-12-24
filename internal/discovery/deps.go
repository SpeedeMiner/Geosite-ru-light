package discovery

import "github.com/SpeedeMiner/Geosite-ru-light/internal/geosite"

// Deps supplies the application's current discovery exclusion policy.
type Deps struct{ Excluded func(string) bool }
type rules = geosite.Rules
