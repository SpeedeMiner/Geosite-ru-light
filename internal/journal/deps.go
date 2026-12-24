package journal

import (
	"io"
	"sync"
)

// Parking types expose only the lifecycle facts journal needs from the
// application-owned parking registry.
type ParkingFingerprint struct {
	ID string `json:"id"`
}
type ParkingSignal struct {
	Category string
	Strength string
	ID       string
	Excerpt  string
}
type ParkingRegistry struct {
	Digest     string
	Schema     int                                        `json:"schema_version"`
	Categories map[string]map[string][]ParkingFingerprint `json:"categories"`
}
type parkingFingerprint = ParkingFingerprint
type parkingSignal = ParkingSignal
type parkingRegistry = ParkingRegistry
type Git func(env []string, input []byte, limit int, args ...string) ([]byte, error)

// Deps contains callbacks for the few command and data boundaries that remain
// in tools/geosite-delta. Pure helpers and delivery behavior live in their
// existing internal packages.
type Deps struct {
	StateCodecCanonical     func(any) ([]byte, error)
	StateCodecDecode        func(map[string]any) (map[string]any, error)
	StateCodecParse         func([]byte) (map[string]any, error)
	ReadParkingRegistry     func(string) (*ParkingRegistry, error)
	RegistrationPSLSuffix   func(string) (string, error)
	PromotionTargetCommand  func(io.Reader, io.Writer, Git) error
	StateTransactionCommand func(io.Reader, io.Writer, Git) error
}

var depsMu sync.RWMutex

func SetDeps(d Deps)    { depsMu.Lock(); journalDeps = d; depsMu.Unlock() }
func currentDeps() Deps { depsMu.RLock(); defer depsMu.RUnlock(); return journalDeps }
func stateCodecCanonical(v any) ([]byte, error) {
	d := currentDeps()
	if d.StateCodecCanonical == nil {
		return nil, errJournalDeps
	}
	return d.StateCodecCanonical(v)
}
func stateCodecDecode(v map[string]any) (map[string]any, error) {
	d := currentDeps()
	if d.StateCodecDecode == nil {
		return nil, errJournalDeps
	}
	return d.StateCodecDecode(v)
}
func stateCodecParse(v []byte) (map[string]any, error) {
	d := currentDeps()
	if d.StateCodecParse == nil {
		return nil, errJournalDeps
	}
	return d.StateCodecParse(v)
}
func readParkingRegistry(path string) (*parkingRegistry, error) {
	d := currentDeps()
	if d.ReadParkingRegistry == nil {
		return nil, errJournalDeps
	}
	return d.ReadParkingRegistry(path)
}
func registrationPSLSuffix(host string) (string, error) {
	d := currentDeps()
	if d.RegistrationPSLSuffix == nil {
		return "", errJournalDeps
	}
	return d.RegistrationPSLSuffix(host)
}
func promotionTargetCommand(in io.Reader, out io.Writer, git Git) error {
	d := currentDeps()
	if d.PromotionTargetCommand == nil {
		return errJournalDeps
	}
	return d.PromotionTargetCommand(in, out, git)
}
func stateTransactionCommand(in io.Reader, out io.Writer, git Git) error {
	d := currentDeps()
	if d.StateTransactionCommand == nil {
		return errJournalDeps
	}
	return d.StateTransactionCommand(in, out, git)
}

// NewConfiguredJournalOrchestrator preserves the application-specific root,
// Git transport and GitHub API adapter at the package boundary.
func NewConfiguredJournalOrchestrator(root string, env map[string]string, git Git, ghAPI func(string) (map[string]any, error)) (*Orchestrator, error) {
	o, err := NewDefaultJournalOrchestrator()
	if err != nil {
		return nil, err
	}
	o.root = root
	o.cwd = root
	o.env = CloneEnvMap(env)
	o.git = git
	if ghAPI != nil {
		o.ghAPI = ghAPI
	}
	return o, nil
}
