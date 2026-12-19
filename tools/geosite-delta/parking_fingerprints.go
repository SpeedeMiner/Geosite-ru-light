package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// The registry describes observations only; retirement admission is separate.
type parkingFingerprint struct {
	ID      string `json:"id"`
	Match   string `json:"match"`
	Value   string `json:"value"`
	pattern *regexp.Regexp
	bounded bool
}
type parkingSignal struct {
	Category string `json:"category"`
	Strength string `json:"strength"`
	ID       string `json:"id"`
	Excerpt  string `json:"excerpt"`
}
type parkingRegistry struct {
	digest     string
	Schema     int                                        `json:"schema_version"`
	Categories map[string]map[string][]parkingFingerprint `json:"categories"`
}

var parkingCategories = []string{"dns_ns", "dns_cname", "ip_asn", "http_redirect", "tls_cert", "html_content", "registry_status"}
var parkingCategorySet = vpnAdmissionSet(parkingCategories)
var parkingWeak = vpnAdmissionSet(strings.Fields("default_hosting lander_script shutdown_ru icq_shutdown lander_path"))

func readParkingRegistry(path string) (*parkingRegistry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 1024*1024+1))
	if err != nil || len(b) > 1024*1024 {
		return nil, fmt.Errorf("invalid parking registry size")
	}
	var r parkingRegistry
	if err = ctDecode(strings.NewReader(string(b)), &r); err != nil {
		return nil, err
	}
	if r.Schema != 1 || len(r.Categories) != len(parkingCategories) || len(r.Categories["ip_asn"]["strong"]) != 0 {
		return nil, fmt.Errorf("unsupported parking registry")
	}
	for _, c := range parkingCategories {
		groups := r.Categories[c]
		if len(groups) != 2 || groups["strong"] == nil || groups["supporting"] == nil {
			return nil, fmt.Errorf("invalid parking strengths: %s", c)
		}
		for _, strength := range []string{"strong", "supporting"} {
			for i := range groups[strength] {
				p := &groups[strength][i]
				if p.ID == "" || p.Value == "" {
					return nil, fmt.Errorf("empty parking fingerprint")
				}
				switch p.Match {
				case "suffix", "exact":
				case "regex":
					s := strings.ReplaceAll(p.Value, `\s`, `[\s\p{Z}\x{0085}\x{000B}\x{001C}-\x{001F}]`)
					// Python's Unicode word boundaries differ from RE2's ASCII \b.
					// The registry uses boundaries around entire alternatives only.
					if strings.Contains(s, `\b`) {
						if !strings.HasPrefix(s, `\b`) || !strings.HasSuffix(s, `\b`) {
							return nil, fmt.Errorf("unsupported parking regex boundary")
						}
						s = strings.TrimSuffix(strings.TrimPrefix(s, `\b`), `\b`)
						s = strings.ReplaceAll(s, `\b|\b`, `|`)
						if strings.Contains(s, `\b`) {
							return nil, fmt.Errorf("unsupported parking regex boundary")
						}
						s = `(?:^|[^\pL\pN_])(` + s + `)(?:$|[^\pL\pN_])`
						p.bounded = true
					}
					p.pattern, err = regexp.Compile(`(?is)` + s)
					if err != nil {
						return nil, err
					}
				default:
					return nil, fmt.Errorf("invalid parking matcher")
				}
			}
		}
	}
	r.digest = fmt.Sprintf("%x", sha256.Sum256(b))
	return &r, nil
}
func (r *parkingRegistry) matches(category string, values []any) []parkingSignal {
	out := []parkingSignal{}
	for _, strength := range []string{"strong", "supporting"} {
		for _, p := range r.Categories[category][strength] {
			for _, v := range values {
				s, ok := v.(string)
				if !ok {
					continue
				}
				excerpt := vpnLimitRunes(s, 350)
				matched := false
				switch p.Match {
				case "suffix":
					v := strings.TrimPrefix(strings.TrimRight(strings.ToLower(s), "."), "*.")
					matched = v == p.Value || strings.HasSuffix(v, "."+p.Value)
				case "exact":
					matched = s == p.Value
				case "regex":
					normalized := vpnNegativeText(s)
					idx := p.pattern.FindStringSubmatchIndex(normalized)
					if idx != nil {
						matched = true
						start, end := idx[0], idx[1]
						if p.bounded {
							start, end = idx[2], idx[3]
						}
						runes := []rune(s)
						a := max(0, utf8.RuneCountInString(normalized[:start])-40)
						b := min(len(runes), utf8.RuneCountInString(normalized[:end])+40)
						excerpt = vpnLimitRunes(string(runes[a:b]), 350)
					}
				}
				if matched {
					out = append(out, parkingSignal{category, strength, p.ID, excerpt})
					break
				}
			}
		}
	}
	return out
}
func parkingConfirmed(signals []parkingSignal) bool {
	cats := map[string]bool{}
	strong := false
	for _, s := range signals {
		if !parkingWeak[s.ID] && parkingCategorySet[s.Category] {
			cats[s.Category] = true
			strong = strong || (s.Strength == "strong" && (s.Category == "html_content" || s.Category == "http_redirect"))
		}
	}
	return len(cats) >= 2 && strong
}
func (r *parkingRegistry) redirect(raw string) []parkingSignal {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		return []parkingSignal{}
	}
	return r.matches("http_redirect", []any{strings.ToLower(u.Hostname()), vpnRawPath(raw, u)})
}
func parkingHidden(tag string) bool {
	return tag == "script" || tag == "style" || tag == "template" || tag == "noscript"
}
func (r *parkingRegistry) page(body, title string) []parkingSignal {
	body = vpnLimitRunes(body, 65536)
	z := html.NewTokenizer(strings.NewReader(body))
	hidden := []string{}
	parts := []string{}
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		switch tt {
		case html.StartTagToken, html.SelfClosingTagToken:
			tag := z.Token().Data
			if tag != "script" && tag != "style" {
				z.NextIsNotRawText()
			}
			if parkingHidden(tag) && tt == html.StartTagToken {
				hidden = append(hidden, tag)
			}
		case html.EndTagToken:
			tag := z.Token().Data
			for i := len(hidden) - 1; i >= 0; i-- {
				if hidden[i] == tag {
					hidden = append(hidden[:i], hidden[i+1:]...)
					break
				}
			}
		case html.TextToken:
			if len(hidden) == 0 {
				parts = append(parts, string(z.Text()))
			}
		}
	}
	parts = append(parts, title)
	visible := strings.Join(strings.FieldsFunc(strings.Join(parts, " "), vpnPythonSpace), " ")
	out := r.matches("html_content", []any{visible})
	for _, s := range r.matches("html_content", []any{body}) {
		if s.ID == "lander_script" {
			found := false
			for _, x := range out {
				found = found || x == s
			}
			if !found {
				out = append(out, s)
			}
		}
	}
	return out
}
func (r *parkingRegistry) registry(reg vpnAdmissionRow, host any) []parkingSignal {
	name, ok := host.(string)
	if !ok || vpnText(reg, "registrable_domain") != name {
		return []parkingSignal{}
	}
	rdap := vpnAdmissionMap(reg["rdap"])
	if vpnText(rdap, "status") != "registered" {
		return []parkingSignal{}
	}
	return r.matches("registry_status", vpnAdmissionList(rdap["domain_status"]))
}
func (r *parkingRegistry) hop(h vpnAdmissionRow) []parkingSignal {
	out := []parkingSignal{}
	for _, c := range []string{"dns_ns", "dns_cname"} {
		out = append(out, r.matches(c, vpnAdmissionList(h[c]))...)
	}
	out = append(out, r.matches("ip_asn", []any{h["ip"]})...)
	headers := vpnAdmissionMap(h["headers"])
	if !vpnFlag(h, "tls_verified") || vpnAdmissionTruthy(h["error"]) || !vpnInspected(h, headers) {
		return out
	}
	status := vpnCode(h, "http")
	switch status {
	case 301, 302, 303, 307, 308:
		out = append(out, r.redirect(vpnText(headers, "location"))...)
	}
	if status >= 200 && status < 300 {
		out = append(out, r.page(vpnText(h, "body_sample"), vpnText(h, "title"))...)
	}
	return append(out, r.matches("tls_cert", vpnAdmissionList(h["san"]))...)
}
func (r *parkingRegistry) annotate(in vpnClassificationInput) vpnClassificationInput {
	ev := vpnAdmissionMap(in.Evidence)
	hops := vpnAdmissionList(ev["hops"])
	in.Parking = nil
	in.RegistryExpired = false
	if len(hops) <= 6 {
		for _, v := range hops {
			h := vpnAdmissionMap(v)
			a := vpnParkingAnnotation{}
			if h == nil {
				a.Invalid = true
			} else {
				signals := r.hop(h)
				a.Confirmed = parkingConfirmed(signals)
				for _, s := range signals {
					a.Suspect = a.Suspect || s.Category == "html_content" || s.Category == "http_redirect"
					a.ExpiredPage = a.ExpiredPage || s.ID == "expired_ru" || s.ID == "expired_en"
					a.ExpiredDelegation = a.ExpiredDelegation || (s.Category == "dns_ns" && strings.HasSuffix(strings.TrimRight(strings.ToLower(s.Excerpt), "."), ".expired.reg.ru"))
					a.Shutdown = a.Shutdown || s.ID == "icq_shutdown" || s.ID == "shutdown_ru"
				}
			}
			in.Parking = append(in.Parking, a)
		}
	}
	for _, s := range r.registry(in.Registration, ev["host"]) {
		in.RegistryExpired = in.RegistryExpired || s.ID == "registry_expired"
	}
	return in
}
func parkingFingerprintCommand(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: vpn-evidence parking REGISTRY")
	}
	r, err := readParkingRegistry(args[0])
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, 16*1024*1024+1))
	if err != nil || len(raw) > 16*1024*1024 {
		return fmt.Errorf("invalid parking input size")
	}
	var req struct {
		Mode         string          `json:"mode"`
		Category     string          `json:"category"`
		Values       []any           `json:"values"`
		Body         string          `json:"body"`
		Title        string          `json:"title"`
		URL          string          `json:"url"`
		Hop          vpnAdmissionRow `json:"hop"`
		Registration vpnAdmissionRow `json:"registration"`
		Host         any             `json:"host"`
		Signals      []parkingSignal `json:"signals"`
	}
	if err = ctDecode(strings.NewReader(string(raw)), &req); err != nil {
		return err
	}
	var out any
	switch req.Mode {
	case "matches":
		if r.Categories[req.Category] == nil {
			return fmt.Errorf("invalid parking category")
		}
		out = r.matches(req.Category, req.Values)
	case "redirect":
		out = r.redirect(req.URL)
	case "page":
		out = r.page(req.Body, req.Title)
	case "hop":
		out = r.hop(req.Hop)
	case "registry":
		out = r.registry(req.Registration, req.Host)
	case "confirmed":
		out = parkingConfirmed(req.Signals)
	case "inspected":
		out = vpnInspected(req.Hop, vpnAdmissionMap(req.Hop["headers"]))
	default:
		return fmt.Errorf("unknown parking operation")
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
