package lockcas

var LockedRevision = lockedRevision

type ProposalLock = proposalLock
type StoreEntry = storeEntry

func FingerprintSHA(b []byte) string            { return fingerprintSHA(b) }
func FingerprintJSON(value any) ([]byte, error) { return fingerprintJSON(value) }
