package ruunregistered

// Full losses require independent typed approval. Historical RootDomain
// exclusions do not authorize Full losses.
var autoVerifiedFullLosses = [...]string{
}

func FullLossAllowed(name string) bool {
	for _, domain := range autoVerifiedFullLosses {
		if domain == name && Contains(name) {
			return true
		}
	}
	return false
}
