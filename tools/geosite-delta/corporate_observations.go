package main

// Read-only extraction and DNS attribution. Page hints and DNS records are
// observations, not routing authorizations; the caller still applies Level0
// and the graph's exact-origin/depth policy before allocating DNS slots.
import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/net/html"
)

func corporateCandidate(raw string) string {
	raw = strings.Trim(strings.TrimSpace(raw), "'\"")
	if raw == "" || strings.HasPrefix(raw, "*.") || strings.HasPrefix(raw, "data:") || strings.HasPrefix(raw, "blob:") || strings.HasPrefix(raw, "about:") {
		return ""
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.User != nil {
			return ""
		}
		switch strings.ToLower(u.Scheme) {
		case "https", "http", "wss", "ws":
		default:
			return ""
		}
		return ctNormalize(u.Hostname())
	}
	if strings.Contains(raw, "/") {
		return ""
	}
	host, _, _ := strings.Cut(raw, ":")
	return ctNormalize(host)
}

type corporateObservations struct {
	Seed [][3]string `json:"seed"`
	Page [][3]string `json:"page"`
}

func corporateExtract(seed, origin string, sans []string, headers map[string]string, body []byte) corporateObservations {
	out := corporateObservations{Seed: [][3]string{}, Page: [][3]string{}}
	if ctOversized(sans) {
		sans = nil
	}
	for i, raw := range sans {
		if i == 100 {
			break
		}
		if name := corporateCandidate(raw); name != "" {
			out.Seed = append(out.Seed, [3]string{name, "TLS_SAN", "TLS SAN of " + seed})
		}
	}
	for _, entry := range [][2]string{{"content-security-policy", "CSP"}, {"content-security-policy-report-only", "CSP_REPORT_ONLY"}} {
		for _, policy := range strings.Split(headers[entry[0]], "\n") {
			for _, directive := range strings.Split(policy, ";") {
				parts := strings.Fields(directive)
				if len(parts) == 0 {
					continue
				}
				kind := strings.ToLower(parts[0])
				switch kind {
				case "img-src", "script-src", "style-src", "connect-src", "media-src", "font-src", "worker-src":
				default:
					continue
				}
				for _, token := range parts[1:] {
					if name := corporateCandidate(token); name != "" {
						out.Page = append(out.Page, [3]string{name, entry[1], kind + " header of " + origin})
					}
				}
			}
		}
	}
	if len(body) == 0 {
		return out
	}
	// Python previously ignored invalid UTF-8 bytes. Preserve that behavior.
	z := html.NewTokenizer(strings.NewReader(strings.ToValidUTF8(string(body), "")))
	preconnect, canonical := map[string]bool{}, map[string]bool{}
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		tok := z.Token()
		if tok.Data != "link" {
			continue
		}
		var rel, href string
		for _, attr := range tok.Attr {
			switch attr.Key {
			case "rel":
				rel = attr.Val
			case "href":
				href = attr.Val
			}
		}
		for _, r := range strings.Fields(strings.ToLower(rel)) {
			switch r {
			case "preconnect":
				if name := corporateCandidate(href); name != "" {
					preconnect[name] = true
				}
			case "canonical":
				if href != "" {
					canonical[href] = true
				}
			}
		}
	}
	for _, name := range ctSorted(preconnect) {
		out.Page = append(out.Page, [3]string{name, "HTML_PRECONNECT", "preconnect from " + origin})
	}
	base := headers["x-geosite-final-url"]
	if base == "" {
		base = "https://" + origin + "/"
	}
	for i, href := range ctSorted(canonical) {
		if i == 32 {
			break
		}
		if u, err := corporateResolveURL(base, href); err == nil {
			out.Page = append(out.Page, [3]string{corporateHost(u), "HTML_CANONICAL", "canonical from " + origin})
		}
	}
	return out
}

var corporateDNSKinds = [...]string{"CNAME", "HTTPS", "SVCB"}

func corporateDNSAnswers(raw, owner, kind string) []string {
	found := map[string]bool{}
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[2] != "IN" || fields[3] != kind || ctNormalize(fields[0]) != owner {
			continue
		}
		target := fields[4]
		if kind != "CNAME" {
			if (kind != "HTTPS" && kind != "SVCB") || len(fields) < 6 || !corporateNumeric.MatchString(target) {
				continue
			}
			target = fields[5]
		}
		if name := ctNormalize(target); name != "" && name != owner {
			found[name] = true
		}
	}
	out := ctSorted(found)
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

type corporateDNSQuery func(context.Context, string, string) (string, error)

type corporateDNSDependencies struct {
	Items    [][2]string `json:"items"`
	Warnings []string    `json:"warnings"`
}

// Keep the installed system dig for HTTPS/SVCB RR types (not supported by
// net.Resolver). No shell, alternate DNS server, or additional dependency.
type corporateDNSBuffer struct{ buf bytes.Buffer }

func (b *corporateDNSBuffer) Write(p []byte) (int, error) {
	if len(p) > corporateDocumentLimit-b.buf.Len() {
		return 0, fmt.Errorf("DNS response too large")
	}
	return b.buf.Write(p)
}
func corporateDig(ctx context.Context, host, kind string) (string, error) {
	cmd := exec.CommandContext(ctx, "dig", "+noall", "+answer", "+time=1", "+tries=1", host+".", kind)
	var stdout corporateDNSBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return stdout.buf.String(), nil
}
func corporateDependencies(ctx context.Context, host string, query corporateDNSQuery) corporateDNSDependencies {
	out := corporateDNSDependencies{Items: [][2]string{}, Warnings: []string{}}
	for _, kind := range corporateDNSKinds {
		q, cancel := context.WithTimeout(ctx, 2*time.Second)
		raw, err := query(q, host, kind)
		cancel()
		if err != nil || len(raw) > corporateDocumentLimit || !utf8.ValidString(raw) {
			out.Warnings = append(out.Warnings, "DNS_"+kind+" unavailable")
			continue
		}
		for _, target := range corporateDNSAnswers(raw, host, kind) {
			out.Items = append(out.Items, [2]string{target, "DNS_" + kind})
		}
	}
	sort.Slice(out.Items, func(i, j int) bool {
		a, b := out.Items[i], out.Items[j]
		if a[0] != b[0] {
			return a[0] < b[0]
		}
		return a[1] < b[1]
	})
	return out
}

// Inventory DNS is diagnostic only. Unlike HTTPS transport, a mixed answer
// contributes its public members; it does not initiate a TCP/TLS connection.
func corporateInventoryIPs(ips []netip.Addr) []string {
	found := map[string]bool{}
	for _, raw := range ips {
		if raw.Zone() != "" {
			continue
		}
		if ip := raw.Unmap(); publicASNIP(ip) {
			found[ip.String()] = true
		}
	}
	out := ctSorted(found)
	sort.Slice(out, func(i, j int) bool {
		a, b := netip.MustParseAddr(out[i]), netip.MustParseAddr(out[j])
		if a.Is4() != b.Is4() {
			return a.Is4()
		}
		return out[i] < out[j]
	})
	return out
}
func corporateResolveInventory(ctx context.Context, hosts []string, workers int, timeout time.Duration, lookup corporateLookup) map[string][]string {
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	out := make(map[string][]string, len(hosts))
	jobs := make(chan string)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for host := range jobs {
				q, cancel := context.WithTimeout(ctx, timeout)
				ips, err := lookup(q, "ip", host+".")
				cancel()
				if err != nil {
					ips = nil
				}
				mu.Lock()
				out[host] = corporateInventoryIPs(ips)
				mu.Unlock()
			}
		}()
	}
	for _, host := range hosts {
		jobs <- host
	}
	close(jobs)
	wg.Wait()
	return out
}

func corporateObservationCommand(operation string) error {
	var in struct {
		Host    string            `json:"host"`
		Origin  string            `json:"origin"`
		SAN     []string          `json:"sans"`
		Headers map[string]string `json:"headers"`
		Body    []byte            `json:"body"`
		Hosts   []string          `json:"hosts"`
		Workers int               `json:"workers"`
		Timeout float64           `json:"timeout"`
	}
	if err := decodeStrictJSONReader(io.LimitReader(os.Stdin, 2*1024*1024+1), &in); err != nil {
		return err
	}
	out := map[string]any{}
	counts := newCorporateCounts()
	switch operation {
	case "observe":
		if !corporateSeedHost(in.Host) || !corporateSeedHost(in.Origin) || len(in.Body) > corporatePageLimit {
			return fmt.Errorf("invalid corporate observation request")
		}
		out["result"] = corporateExtract(in.Host, in.Origin, in.SAN, in.Headers, in.Body)
	case "dependencies":
		if !corporateSeedHost(in.Host) {
			return fmt.Errorf("invalid dependency seed")
		}
		counts["dns"] = len(corporateDNSKinds)
		out["result"] = corporateDependencies(context.Background(), in.Host, corporateDig)
	case "resolve":
		if len(in.Hosts) > 200 || in.Workers < 1 || in.Workers > 4 || in.Timeout < 1 || in.Timeout > 10 {
			return fmt.Errorf("invalid inventory DNS request")
		}
		seen := map[string]bool{}
		for _, host := range in.Hosts {
			if !corporateSeedHost(host) || seen[host] {
				return fmt.Errorf("invalid or duplicate inventory DNS host")
			}
			seen[host] = true
		}
		counts["dns"] = len(in.Hosts)
		out["result"] = corporateResolveInventory(context.Background(), in.Hosts, in.Workers, time.Duration(in.Timeout*float64(time.Second)), net.DefaultResolver.LookupNetIP)
	default:
		return fmt.Errorf("unknown corporate observation operation")
	}
	out["counts"] = counts.snapshot()
	return json.NewEncoder(os.Stdout).Encode(out)
}
