package vpntunnel

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
)

const vpnPreAdmissionCap = 16

type vpnBudgetServer struct {
	IP      string  `json:"ip"`
	Hint    int     `json:"hint"`
	Catalog string  `json:"catalog"`
	Score   float64 `json:"score"`
}

type vpnBudgetState struct {
	Charged           int             `json:"charged"`
	PreAdmissionFails int             `json:"pre_admission_fails,omitempty"`
	Failed            int             `json:"failed"`
	UsedSkips         int             `json:"used_skips"`
	DegradedSkips     int             `json:"degraded_skips"`
	Healthy           int             `json:"healthy"`
	Known             map[string]bool `json:"known"`
	Seen              map[string]int  `json:"seen"`
	Origins           map[string]int  `json:"origins"`
	Catalogs          map[string]int  `json:"catalogs"`
	Failures          map[string]int  `json:"failures"`
	DegradedOrigins   map[string]bool `json:"degraded_origins"`
	Stop              string          `json:"stop"`
}

type vpnBudgetRequest struct {
	Operation string            `json:"operation"`
	State     vpnBudgetState    `json:"state"`
	Servers   []vpnBudgetServer `json:"servers"`
	Excluded  []int             `json:"excluded"`
	Accepted  []int             `json:"accepted"`
	Degraded  []int             `json:"degraded"`
	Limit     int               `json:"limit"`
	Required  int               `json:"required"`
	Expired   bool              `json:"expired"`
	Outcome   string            `json:"outcome"`
	Connected bool              `json:"connected"`
	Tested    int               `json:"tested"`
	Targets   int               `json:"targets"`
}

func vpnBudgetGroups(s vpnBudgetServer) (string, string, string, error) {
	ip, err := netip.ParseAddr(s.IP)
	if err != nil || !ip.Is4() {
		return "", "", "", fmt.Errorf("invalid VPN budget IPv4")
	}
	broad := netip.PrefixFrom(ip, 16).Masked().String()
	narrow := netip.PrefixFrom(ip, 20).Masked().String()
	group := broad
	if s.Hint > 0 {
		group = "AS" + strconv.Itoa(s.Hint)
	}
	return broad, narrow, group, nil
}

func vpnBudgetStep(r vpnBudgetRequest) (vpnBudgetState, int, error) {
	s := r.State
	if s.Known == nil {
		s.Known = map[string]bool{}
	}
	if s.Seen == nil {
		s.Seen = map[string]int{}
	}
	if s.Origins == nil {
		s.Origins = map[string]int{}
	}
	if s.Catalogs == nil {
		s.Catalogs = map[string]int{}
	}
	if s.Failures == nil {
		s.Failures = map[string]int{}
	}
	if s.DegradedOrigins == nil {
		s.DegradedOrigins = map[string]bool{}
	}
	if r.Limit < 1 || r.Limit > 6 || r.Required < 1 || r.Required > r.Limit || len(r.Servers) > vpnPoolSkipCap+6 {
		return s, -1, fmt.Errorf("invalid VPN budget")
	}
	switch r.Operation {
	case "next":
		switch {
		case s.Healthy >= r.Required:
			s.Stop = "complete"
		case r.Expired:
			s.Stop = "wall_clock_exhausted"
		case s.Charged >= r.Limit:
			s.Stop = "real_attempt_cap"
		case s.PreAdmissionFails >= vpnPreAdmissionCap:
			s.Stop = "pre_admission_fail_cap"
		case s.UsedSkips+s.DegradedSkips >= vpnPoolSkipCap:
			s.Stop = "asn_skip_cap"
		default:
			if len(r.Servers) == 0 {
				s.Stop = "candidate_pool_exhausted"
				return s, -1, nil
			}
			contains := func(values []int, n int) bool {
				for _, v := range values {
					if v == n {
						return true
					}
				}
				return false
			}
			rank := func(server vpnBudgetServer) ([]int, error) {
				broad, narrow, group, err := vpnBudgetGroups(server)
				if err != nil {
					return nil, err
				}
				bit := func(b bool) int {
					if b {
						return 1
					}
					return 0
				}
				cat := server.Catalog
				return []int{bit(contains(r.Degraded, server.Hint) || s.DegradedOrigins[group]),
					bit(contains(r.Accepted, server.Hint) || contains(r.Excluded, server.Hint)),
					s.Failures[cat], s.Origins[group], s.Catalogs[cat], bit(s.Known[broad]),
					bit(s.Known[narrow]), s.Seen[broad], s.Seen[narrow], bit(cat != "VPNOBRATNO")}, nil
			}
			best := 0
			br, err := rank(r.Servers[0])
			if err != nil {
				return s, -1, err
			}
			for i := 1; i < len(r.Servers); i++ {
				cr, err := rank(r.Servers[i])
				if err != nil {
					return s, -1, err
				}
				less, equal := false, true
				for j := range cr {
					if cr[j] != br[j] {
						less = cr[j] < br[j]
						equal = false
						break
					}
				}
				if less || (equal && r.Servers[i].Score > r.Servers[best].Score) {
					best, br = i, cr
				}
			}
			broad, narrow, group, err := vpnBudgetGroups(r.Servers[best])
			if err != nil {
				return s, -1, err
			}
			s.Seen[broad]++
			s.Seen[narrow]++
			s.Origins[group]++
			s.Catalogs[r.Servers[best].Catalog]++
			return s, best, nil
		}
		return s, -1, nil
	case "finish":
		if len(r.Servers) != 1 {
			return s, -1, fmt.Errorf("invalid VPN budget completion")
		}
		server := r.Servers[0]
		broad, narrow, group, err := vpnBudgetGroups(server)
		if err != nil {
			return s, -1, err
		}
		if r.Outcome == "" && !r.Connected {
			s.Failures[server.Catalog]++
			s.PreAdmissionFails++
			s.Failed++
			return s, -1, nil
		}
		if r.Outcome == "degraded" || r.Outcome == "degraded_asn" {
			s.DegradedOrigins[group] = true
		}
		switch r.Outcome {
		case "healthy", "degraded", "already_used_asn", "degraded_asn":
			s.Known[broad] = true
			s.Known[narrow] = true
		}
		switch r.Outcome {
		case "already_used_asn":
			s.UsedSkips++
		case "degraded_asn":
			s.DegradedSkips++
		default:
			s.Charged++
			if r.Outcome == "healthy" && r.Connected && r.Tested == r.Targets {
				s.Healthy++
			} else {
				s.Failed++
			}
		}
		return s, -1, nil
	default:
		return s, -1, fmt.Errorf("invalid VPN budget operation")
	}
}

func vpnBudgetCommand(raw []byte) error {
	var r vpnBudgetRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("invalid VPN budget request")
	}
	state, index, err := vpnBudgetStep(r)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"state": state, "index": index})
}

// BudgetCommand runs the budget transition JSON command.
func BudgetCommand(raw []byte) error { return vpnBudgetCommand(raw) }
