package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

const parkingAuditTestHost = "xn--90aifd0az.shop"
const parkingAuditTestNS = ";; status: NOERROR\n" + parkingAuditTestHost + ". 60 IN NS ns1.expired.reg.ru.\n" + parkingAuditTestHost + ". 60 IN NS ns2.expired.reg.ru.\n"

func parkingAuditFixture(t *testing.T, raws []parkingAuditDNSRow) (parkingAuditDigFunc, *[]parkingAuditQuery) {
	t.Helper()
	calls := []parkingAuditQuery{}
	return func(_ context.Context, q parkingAuditQuery) parkingAuditDNSRow {
		i := len(calls)
		calls = append(calls, q)
		if i >= len(raws) {
			t.Fatalf("unexpected dig query %+v", q)
		}
		row := parkingAuditDNSRow{"type": q.Kind}
		if q.Resolver != "" {
			row["resolver"] = q.Resolver
			row["transport"] = "tcp"
		}
		for k, v := range raws[i] {
			row[k] = v
		}
		return row
	}, &calls
}
func parkingAuditFixtureRow(code int, output string) parkingAuditDNSRow {
	return parkingAuditDNSRow{"exit": code, "output": output}
}
func parkingAuditNoDoH(t *testing.T) parkingAuditDoHFunc {
	return func(_ context.Context, host, kind string, i int) parkingAuditDNSRow {
		t.Fatalf("unexpected DoH %s %s %d", host, kind, i)
		return nil
	}
}
func TestParkingAuditDNSFallback(t *testing.T) {
	failure := parkingAuditFixtureRow(9, "")
	success := parkingAuditFixtureRow(0, "")
	negative := parkingAuditFixtureRow(0, ";; status: NXDOMAIN\n")
	t.Run("IPv4 preference", func(t *testing.T) {
		dig, calls := parkingAuditFixture(t, []parkingAuditDNSRow{success, parkingAuditFixtureRow(0, "example.com. 60 IN AAAA 2606:4700::1"), success, success, parkingAuditFixtureRow(0, "example.com. 60 IN A 1.1.1.1")})
		got := parkingAuditResolve(context.Background(), "example.com", true, dig, parkingAuditNoDoH(t))
		if !reflect.DeepEqual(got.IPs, []string{"1.1.1.1", "2606:4700::1"}) || len(*calls) != 5 || (*calls)[4].Resolver != "1.1.1.1" || (*calls)[4].Kind != "A" {
			t.Fatalf("%+v %+v", got, *calls)
		}
	})
	t.Run("failed NS retries exact type", func(t *testing.T) {
		dig, calls := parkingAuditFixture(t, []parkingAuditDNSRow{failure, failure, failure, failure, parkingAuditFixtureRow(0, parkingAuditTestHost+". 60 IN A 1.1.1.1"), parkingAuditFixtureRow(0, parkingAuditTestNS)})
		got := parkingAuditResolve(context.Background(), parkingAuditTestHost, true, dig, parkingAuditNoDoH(t))
		if !reflect.DeepEqual(got.IPs, []string{"1.1.1.1"}) || len(*calls) != 6 || (*calls)[5].Kind != "NS" || (*calls)[5].Resolver != "1.1.1.1" {
			t.Fatalf("%+v %+v", got, *calls)
		}
		r, err := readParkingRegistry("../../data/parking-fingerprints.json")
		if err != nil {
			t.Fatal(err)
		}
		signals := r.parkingAuditDNSSignals(got.IPs, got.Evidence, parkingAuditTestHost)
		if len(signals) != 2 || signals[0].ID != "registrar_parking_dns" || signals[1].ID != "registrar_parking_dns" || len(r.parkingAuditDNSSignals(got.IPs, got.Evidence, "other.example.net")) != 0 {
			t.Fatalf("%+v", signals)
		}
	})
	t.Run("reviewed DoH after both TCP failures", func(t *testing.T) {
		dig, calls := parkingAuditFixture(t, []parkingAuditDNSRow{failure, failure, failure, failure, failure, failure, failure, failure})
		var dohcalls []string
		doh := func(_ context.Context, host, kind string, i int) parkingAuditDNSRow {
			dohcalls = append(dohcalls, fmt.Sprintf("%s/%d", kind, i))
			row := parkingAuditDNSRow{"type": kind, "transport": "https", "resolver": parkingAuditResolvers[i]}
			if kind == "A" && i == 0 {
				row["exit"] = 9
				return row
			}
			row["exit"] = 0
			if kind == "A" {
				row["output"] = ";; status: NOERROR\n" + host + ". 120 IN A 8.8.8.8\n"
			} else {
				row["output"] = parkingAuditTestNS
			}
			return row
		}
		got := parkingAuditResolve(context.Background(), parkingAuditTestHost, true, dig, doh)
		if !reflect.DeepEqual(got.IPs, []string{"8.8.8.8"}) || len(*calls) != 8 || !reflect.DeepEqual(dohcalls, []string{"A/0", "A/1", "NS/0"}) || len(got.Evidence) != 11 {
			t.Fatalf("%+v %v %v", got, *calls, dohcalls)
		}
	})
	t.Run("negative and scope never overridden", func(t *testing.T) {
		dig, calls := parkingAuditFixture(t, []parkingAuditDNSRow{negative, negative, negative, negative, negative, negative})
		got := parkingAuditResolve(context.Background(), parkingAuditTestHost, true, dig, parkingAuditNoDoH(t))
		if len(got.IPs) != 0 || len(*calls) != 6 {
			t.Fatalf("%+v %v", got, *calls)
		}
		dig, calls = parkingAuditFixture(t, []parkingAuditDNSRow{failure, failure, failure, failure, failure, failure, failure, failure})
		got = parkingAuditResolve(context.Background(), "not-reviewed.example.net", true, dig, parkingAuditNoDoH(t))
		if len(got.IPs) != 0 || len(*calls) != 8 {
			t.Fatalf("%+v %v", got, *calls)
		}
		for _, h := range []string{"mail." + parkingAuditTestHost, "evil." + parkingAuditTestHost, parkingAuditTestHost + ".example.net"} {
			if parkingAuditExpiryHost(h) {
				t.Fatal("expanded scope", h)
			}
		}
	})
}

func TestParkingAuditDoHAnswer(t *testing.T) {
	host := parkingAuditTestHost
	base := fmt.Sprintf(`{"Status":0,"TC":false,"Question":[{"name":%q,"type":1}],"Answer":[{"name":%q,"type":1,"data":"8.8.8.8","TTL":120}]}`, host+".", host+".")
	got, e := parkingAuditDoHAnswer([]byte(base), host, "A")
	if e != nil || got != ";; status: NOERROR\n"+host+". 120 IN A 8.8.8.8\n" {
		t.Fatalf("%q %v", got, e)
	}
	for _, change := range [][2]string{{`"Status":0`, `"Status":2`}, {`"TC":false`, `"TC":true`}, {`"Question":[{"name":"` + host + `."`, `"Question":[{"name":"other.example.net."`}, {`"data":"8.8.8.8"`, `"data":"127.0.0.1"`}, {`"data":"8.8.8.8"`, `"data":"::ffff:8.8.8.8"`}, {`"TTL":120`, `"TTL":-1`}, {`"TTL":120`, `"TTL":2147483648`}, {`"type":1`, `"type":28`}, {`"Status":0`, `"Status":3`}} {
		if _, err := parkingAuditDoHAnswer([]byte(strings.Replace(base, change[0], change[1], 1)), host, "A"); err == nil {
			t.Fatal("accepted", change)
		}
	}
	negative := fmt.Sprintf(`{"Status":3,"TC":false,"Question":[{"name":%q,"type":1}],"Answer":[]}`, host+".")
	if got, e := parkingAuditDoHAnswer([]byte(negative), host, "A"); e != nil || got != ";; status: NXDOMAIN\n" {
		t.Fatalf("%q %v", got, e)
	}
	unrelated := strings.Replace(base, `"Answer":[{"name":"`+host+`."`, `"Answer":[{"name":"alias.example.net."`, 1)
	if got, e := parkingAuditDoHAnswer([]byte(unrelated), host, "A"); e != nil || got != ";; status: NOERROR\n" {
		t.Fatalf("%q %v", got, e)
	}
	alias := strings.TrimSuffix(unrelated, "]}") + fmt.Sprintf(`,{"name":%q,"type":5,"data":"alias.example.net.","TTL":60}]}`, host+".")
	if got, e := parkingAuditDoHAnswer([]byte(alias), host, "A"); e != nil || !strings.Contains(got, "alias.example.net. 120 IN A 8.8.8.8") {
		t.Fatalf("%q %v", got, e)
	}
	if _, e := parkingAuditDoHAnswer(append([]byte(base), bytes.Repeat([]byte(" "), 65537)...), host, "A"); e == nil {
		t.Fatal("oversized answer")
	}
	records := strings.Repeat(`{"name":"alias.example.net.","type":1,"data":"8.8.8.8","TTL":60},`, 128) + `{"name":"alias.example.net.","type":1,"data":"8.8.8.8","TTL":60}`
	if _, e := parkingAuditDoHAnswer([]byte(fmt.Sprintf(`{"Status":0,"TC":false,"Question":[{"name":%q,"type":1}],"Answer":[%s]}`, host+".", records)), host, "A"); e == nil {
		t.Fatal("unbounded records")
	}
}

func TestParkingAuditDoHHTTP(t *testing.T) {
	called := 0
	mode := "ok"
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called++
		if r.URL.Query().Get("name") != parkingAuditTestHost || r.URL.Query().Get("type") != "A" || r.Header.Get("Accept") != "application/dns-json" {
			t.Error("wrong request")
		}
		switch mode {
		case "redirect":
			http.Redirect(w, r, "/redirect-target", 302)
		case "large":
			io.WriteString(w, strings.Repeat("x", 65537))
		default:
			fmt.Fprintf(w, `{"Status":0,"TC":false,"Question":[{"name":%q,"type":1}]}`, parkingAuditTestHost+".")
		}
	}))
	defer s.Close()
	client := s.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, m := range []string{"ok", "redirect", "large"} {
		mode = m
		got, err := parkingAuditDoHRequest(context.Background(), client, s.URL, parkingAuditTestHost, "A")
		if (m == "ok") != (err == nil) {
			t.Fatalf("%s %q %v", m, got, err)
		}
	}
	if called != 3 {
		t.Fatalf("redirect followed: %d", called)
	}
	if _, err := parkingAuditDoHRequest(context.Background(), http.DefaultClient, s.URL, parkingAuditTestHost, "A"); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	b := &parkingAuditBuffer{limit: 8}
	if _, err := io.Copy(b, bytes.NewBufferString("0123456789")); err == nil || !b.overflow || b.buf.Len() > 8 {
		t.Fatalf("unbounded DNS buffer %+v", b)
	}
}

func TestParkingAuditInventory(t *testing.T) {
	var calls []parkingAuditQuery
	dig := func(_ context.Context, q parkingAuditQuery) parkingAuditDNSRow {
		calls = append(calls, q)
		if q.Inventory && q.Host == parkingAuditTestHost && q.Kind == "NS" {
			return parkingAuditDNSRow{"type": "NS", "error": "dns_timeout"}
		}
		out := parkingAuditDNSRow{"type": q.Kind, "exit": 0, "output": ";; status: NOERROR\n"}
		if q.Kind == "NS" && !q.Inventory {
			out["output"] = parkingAuditTestNS
		}
		return out
	}
	got := parkingAuditInventory(context.Background(), parkingAuditTestHost, dig, parkingAuditNoDoH(t))
	inventory := got["dns"].(map[string]parkingAuditDNSRow)
	if len(inventory) != 18 || len(calls) != 24 || len(got["ns_retry"].([]parkingAuditDNSRow)) != 1 || inventory[parkingAuditTestHost+" NS"]["error"] != "timeout" {
		t.Fatalf("%+v %+v", got, calls)
	}
	for _, q := range calls[:18] {
		if !q.Inventory || (q.Host != parkingAuditTestHost && q.Host != "www."+parkingAuditTestHost && q.Host != "mail."+parkingAuditTestHost) {
			t.Fatalf("invalid inventory %+v", q)
		}
	}
}

func TestParkingAuditReuseAndExpiryReview(t *testing.T) {
	r, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	host := parkingAuditTestHost
	now := time.Now().UTC()
	prev := parkingAuditDNSRow{"domain": host, "status": "TRANSFER_ERROR", "checked_at": now.Add(-15 * time.Second).Format(time.RFC3339Nano), "hops": []any{parkingAuditDNSRow{"url": "https://" + host + "/", "dns": []any{parkingAuditDNSRow{"type": "A", "exit": 0, "output": ";; status: NOERROR\n" + host + ". 60 IN A 1.1.1.1"}}}}}
	failed := []parkingAuditDNSRow{{"type": "A", "exit": 9, "output": "timeout"}}
	if got := parkingAuditReuse(host, prev, failed, now); !reflect.DeepEqual(got.IPs, []string{"1.1.1.1"}) || len(got.Evidence) != 1 {
		t.Fatalf("%+v", got)
	}
	for _, cur := range []string{"NXDOMAIN", "NOERROR"} {
		if got := parkingAuditReuse(host, prev, []parkingAuditDNSRow{{"type": "A", "exit": 0, "output": ";; status: " + cur}}, now); len(got.IPs) != 0 {
			t.Fatal("negative/empty overridden")
		}
	}
	if got := parkingAuditReuse(host, prev, failed, now.Add(130*time.Second)); len(got.IPs) != 0 {
		t.Fatal("stale reused")
	}
	row := parkingAuditDNSRow{"host": host, "https": parkingAuditDNSRow{"status": "TRANSFER_ERROR"}, "www_https": parkingAuditDNSRow{"status": "TRANSFER_ERROR"}, "http_diagnostic": parkingAuditDNSRow{"status": "EXPIRED_SIGNAL"}, "dns": parkingAuditDNSRow{host + " NS": parkingAuditDNSRow{"exit": 0, "answer": parkingAuditTestNS}}, "independent_rdap": parkingAuditDNSRow{"status": "inconclusive"}, "parent_expiry_delegation": parkingAuditDNSRow{"status": "expired_delegation", "matches": json.Number("2")}}
	if got := r.parkingAuditExpiryReview(row); got != "authoritative_delegation_and_notice" {
		t.Fatal(got)
	}
	row["independent_rdap"] = parkingAuditDNSRow{"status": "registered"}
	if got := r.parkingAuditExpiryReview(row); got != "rdap_confirmed" {
		t.Fatal(got)
	}
	row["ns_retry"] = []any{parkingAuditDNSRow{"exit": 0, "output": ";; status: NOERROR\n" + host + ". 60 IN NS other.example.net."}}
	if got := r.parkingAuditExpiryReview(row); got != "delegation_unconfirmed" {
		t.Fatal(got)
	}
	row["www_https"] = parkingAuditDNSRow{"status": "RESPONDED"}
	if got := r.parkingAuditExpiryReview(row); got != "live_response" {
		t.Fatal(got)
	}
}

func TestParkingAuditReviewedIDNNXDOMAINExpiryReview(t *testing.T) {
	r, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"xn--h1ao.site", "xn--90aifd0az.shop"} {
		row := parkingAuditDNSRow{
			"host":             host,
			"https":            parkingAuditDNSRow{"status": "TRANSFER_ERROR"},
			"www_https":        parkingAuditDNSRow{"status": "TRANSFER_ERROR"},
			"independent_rdap": parkingAuditDNSRow{"status": "registered"},
			"dns":              parkingAuditDNSRow{},
		}
		dns := vpnAdmissionMap(row["dns"])
		for _, kind := range []string{"A", "AAAA", "NS"} {
			dns[host+" "+kind] = parkingAuditDNSRow{"exit": json.Number("0"), "answer": ";; status: NXDOMAIN\n"}
		}
		if got := r.parkingAuditExpiryReview(row); got != "dns_nxdomain_confirmed" {
			t.Errorf("%s: got %q", host, got)
		}
	}
}

func TestParkingAuditLiveReviewedIDNWithoutExpiryDelegation(t *testing.T) {
	r, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	host := "xn--h1ao.site"
	row := parkingAuditDNSRow{
		"host":             host,
		"https":            parkingAuditDNSRow{"status": "TRANSFER_ERROR"},
		"www_https":        parkingAuditDNSRow{"status": "TRANSFER_ERROR"},
		"independent_rdap": parkingAuditDNSRow{"status": "registered"},
		"dns": parkingAuditDNSRow{
			host + " A":    parkingAuditDNSRow{"exit": json.Number("0"), "answer": ";; status: NOERROR\n" + host + ". 60 IN A 8.8.8.8\n"},
			host + " AAAA": parkingAuditDNSRow{"exit": json.Number("0"), "answer": ";; status: NOERROR\n"},
			host + " NS":   parkingAuditDNSRow{"exit": json.Number("0"), "answer": ";; status: NOERROR\n"},
		},
	}
	if got := r.parkingAuditExpiryReview(row); got != "delegation_unconfirmed" {
		t.Fatalf("got %q", got)
	}
}
