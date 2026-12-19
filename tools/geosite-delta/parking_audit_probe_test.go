package main

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/text/encoding/charmap"
)

func TestParkingAuditPage(t *testing.T) {
	r, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		body, ctype, url string
		code             int
		want             string
	}{
		{"<title>Домен</title><p>Срок регистрации домена истек</p>", "", "https://example.com/", 200, "EXPIRED_SIGNAL"},
		{"<p>Сервис завершил работу. Продолжайте общаться в VK Мессенджере</p>", "", "https://example.com/", 200, "SERVICE_CLOSED_SIGNAL"},
		{"<p>This domain is for sale</p>", "", "https://example.com/", 200, "PARKING_SIGNAL"},
		{"<script>this domain is for sale</script><p>Live</p>", "", "https://example.com/", 200, "RESPONDED"},
		{"<template><p>This domain is for sale</p></template><p>Live</p>", "", "https://example.com/", 200, "RESPONDED"},
		{"<title>Just a moment</title>this domain is for sale", "", "https://example.com/", 200, "WAF_OR_RESTRICTED"},
		{"this domain is for sale", "", "https://example.com/", 403, "WAF_OR_RESTRICTED"},
		{"Live", "", "https://example.com/lander", 200, "WEAK_SIGNAL"},
		{"", "", "https://example.com/", 200, "EMPTY_OR_NON_HTML"},
		{"<title>A&amp;B</title><p>Live</p>", "", "https://example.com/", 404, "HTTP_NON_SUCCESS"},
	} {
		got := r.parkingAuditPage([]byte(tc.body), parkingAuditDNSRow{"content-type": tc.ctype}, tc.url, tc.code)
		if got.Status != tc.want {
			t.Errorf("%q: %+v want %s", tc.body, got, tc.want)
		}
	}
	for name, charset := range map[string]*charmap.Charmap{"windows-1251": charmap.Windows1251, "koi8-r": charmap.KOI8R, "iso-8859-5": charmap.ISO8859_5} {
		body, err := charset.NewEncoder().Bytes([]byte("<h1>Срок регистрации домена истек.</h1>"))
		if err != nil {
			t.Fatal(err)
		}
		got := r.parkingAuditPage(body, parkingAuditDNSRow{"content-type": "text/html; charset=" + name}, "https://example.com/", 200)
		if got.Status != "EXPIRED_SIGNAL" {
			t.Fatalf("%s %+v", charset, got)
		}
	}
	if title, visible := parkingAuditText("<title>A &amp; B</title><p>visible</p>"); title != "A & B" || visible != "A & B visible" {
		t.Fatalf("%q %q", title, visible)
	}
}

func TestParkingAuditURLAndHeaders(t *testing.T) {
	for _, raw := range []string{"http://example.com", "https://localhost", "https://test.ru", "https://user@example.com", "https://example.com:8443", "https://127.0.0.1", "https://example.com\\@localhost/", "https://.example.com/", "https://example.com/\n"} {
		if _, _, err := parkingAuditURL(raw, "https"); err == nil {
			t.Fatal("accepted", raw)
		}
	}
	for _, raw := range []string{"127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1", "::ffff:8.8.8.8", "100.64.1.1"} {
		if parkingAuditPublic(raw) {
			t.Fatal("accepted", raw)
		}
	}
	if !parkingAuditPublic("1.1.1.1") {
		t.Fatal("public address rejected")
	}
	u, host, err := parkingAuditURL("https://BÜCHER.example.:443/a%20b", "https")
	if err != nil || host != "xn--bcher-kva.example" || u.String() != "https://xn--bcher-kva.example:443/a%20b" {
		t.Fatalf("%v %s %v", u, host, err)
	}
	headers := parkingAuditHeaders([]byte("HTTP/1.1 100 Continue\r\nLocation: stale\r\nHTTP/2 200\r\nContent-Type: text/html\r\nServer: x\r\nSet-Cookie: private\r\n"))
	if !reflect.DeepEqual(headers, parkingAuditDNSRow{"content-type": "text/html", "server": "x"}) {
		t.Fatal(headers)
	}
}

func TestParkingAuditProbeTraversal(t *testing.T) {
	r, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	now := func() time.Time { return time.Date(2026, 12, 17, 15, 0, 0, 123000000, time.UTC) }
	ctx := context.Background()
	host := parkingAuditTestHost
	type reply struct {
		code, exit     int
		location, body string
	}
	for _, tc := range []struct {
		name    string
		diag    bool
		replies []reply
		want    string
		calls   int
	}{
		{"live", false, []reply{{200, 0, "", "Live"}}, "RESPONDED", 1},
		{"tls error", false, []reply{{0, 60, "", ""}, {0, 60, "", ""}}, "TLS_ERROR", 2},
		{"alternative", false, []reply{{0, 7, "", ""}, {200, 0, "", "Live"}}, "RESPONDED", 2},
		{"http code with failure", false, []reply{{200, 18, "", ""}}, "TRANSFER_ERROR", 1},
		{"verified redirect", false, []reply{{302, 0, "https://other.example.net/", ""}, {200, 0, "", "Live"}}, "RESPONDED", 2},
		{"downgrade", false, []reply{{302, 0, "http://other.example.net/", ""}}, "UNCONFIRMED", 1},
		{"compact redirect", false, []reply{{302, 0, "https://other.ru/", ""}}, "UNCONFIRMED", 1},
		{"loop", false, []reply{{302, 0, "/", ""}}, "REDIRECT_LOOP", 1},
		{"diagnostic no redirect", true, []reply{{302, 0, "http://other.example.net/", ""}}, "HTTP_REDIRECT", 1},
		{"diagnostic notice", true, []reply{{200, 0, "", "Срок регистрации домена истёк"}}, "EXPIRED_SIGNAL", 1},
		{"limit", false, []reply{{302, 0, "/1", ""}, {302, 0, "/2", ""}, {302, 0, "/3", ""}, {302, 0, "/4", ""}, {302, 0, "/5", ""}}, "REDIRECT_LIMIT", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			resolve := func(_ context.Context, h string, _ bool) parkingAuditDNSResult {
				return parkingAuditDNSResult{[]string{"1.1.1.1", "8.8.8.8"}, []parkingAuditDNSRow{{"type": "NS", "exit": 0, "output": fmt.Sprintf("%s. 60 IN NS ns1.expired.reg.ru.", h)}}}
			}
			fetch := func(_ context.Context, raw, target, ip string) (parkingAuditDNSRow, []byte, error) {
				if calls >= len(tc.replies) {
					t.Fatal("unexpected request", raw)
				}
				v := tc.replies[calls]
				calls++
				return parkingAuditDNSRow{"url": raw, "http": v.code, "curl_exit": v.exit, "headers": parkingAuditDNSRow{"location": v.location}}, []byte(v.body), nil
			}
			row := r.parkingAuditProbe(ctx, host, true, tc.diag, nil, resolve, fetch, now)
			if row["status"] != tc.want || calls != tc.calls {
				t.Fatalf("%+v calls=%d", row, calls)
			}
			if tc.diag && (row["confirmed_parked"] != false || row["authenticated_transport"] != false || row["diagnostic_only"] != true) {
				t.Fatal("diagnostic authorized", row)
			}
			if row["checked_at"] != "2026-12-17T15:00:00.123000+00:00" {
				t.Fatal(row["checked_at"])
			}
		})
	}
	previous := parkingAuditDNSRow{"domain": host, "status": "TRANSFER_ERROR", "checked_at": parkingAuditStamp(now().Add(-15 * time.Second)), "hops": []parkingAuditDNSRow{{"url": "https://" + host + "/", "dns": []parkingAuditDNSRow{{"type": "A", "exit": 0, "output": ";; status: NOERROR\n" + host + ". 60 IN A 1.1.1.1"}}}}}
	resolve := func(context.Context, string, bool) parkingAuditDNSResult {
		return parkingAuditDNSResult{[]string{}, []parkingAuditDNSRow{{"type": "A", "exit": 9, "output": "timeout"}}}
	}
	fetch := func(_ context.Context, raw, target, ip string) (parkingAuditDNSRow, []byte, error) {
		if ip != "1.1.1.1" || !strings.HasPrefix(raw, "http://") {
			t.Fatalf("unexpected reuse %s %s", raw, ip)
		}
		return parkingAuditDNSRow{"url": raw, "http": 200, "curl_exit": 0, "headers": parkingAuditDNSRow{}}, []byte("Срок регистрации домена истёк"), nil
	}
	row := r.parkingAuditProbe(ctx, host, true, true, previous, resolve, fetch, now)
	if row["status"] != "EXPIRED_SIGNAL" || row["confirmed_parked"] != false || row["reused_same_pass_dns"] == nil {
		t.Fatal(row)
	}
	row = r.parkingAuditProbe(ctx, host, true, false, previous, resolve, fetch, now)
	if row["status"] != "DNS_UNCONFIRMED" {
		t.Fatal(row)
	}
}

func TestParkingAuditExamine(t *testing.T) {
	host := parkingAuditTestHost
	for _, signal := range []bool{false, true} {
		calls := []string{}
		var prior parkingAuditDNSRow
		probe := func(_ context.Context, target string, retry, diagnostic bool, previous parkingAuditDNSRow) parkingAuditDNSRow {
			if !retry {
				t.Fatal("missing retry policy")
			}
			calls = append(calls, fmt.Sprintf("%s/%t", target, diagnostic))
			if diagnostic {
				if !reflect.DeepEqual(previous, prior) || target != host {
					t.Fatal("wrong diagnostic binding")
				}
				return parkingAuditDNSRow{"status": "EXPIRED_SIGNAL"}
			}
			if target == host {
				prior = parkingAuditDNSRow{"status": "TLS_ERROR"}
				if signal {
					prior["dns_parking_signals"] = []parkingSignal{{ID: "registrar_parking_dns"}}
				}
				return prior
			}
			return parkingAuditDNSRow{"status": "RESPONDED"}
		}
		inventory := func(_ context.Context, target string) parkingAuditDNSRow {
			if target != host {
				t.Fatal(target)
			}
			calls = append(calls, "inventory")
			return parkingAuditDNSRow{"dns": parkingAuditDNSRow{}}
		}
		row := parkingAuditExamine(context.Background(), host, probe, inventory)
		want := []string{host + "/false", "www." + host + "/false"}
		if signal {
			want = append(want, host+"/true")
		}
		want = append(want, "inventory")
		if !reflect.DeepEqual(calls, want) || (row["http_diagnostic"] != nil) != signal || row["www_http_diagnostic"] != nil || row["dns"] == nil {
			t.Fatalf("%v %+v", calls, row)
		}
	}
}

func TestParkingAuditNestedIgnoredTags(t *testing.T) {
	_, visible := parkingAuditText("<template><template>hidden</template>still hidden</template><p>visible</p>")
	if visible != "visible" {
		t.Fatalf("unexpected text %q", visible)
	}
}

func TestParkingAuditNormalizedRedirectLoop(t *testing.T) {
	r, err := readParkingRegistry("../../data/parking-fingerprints.json")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	resolve := func(context.Context, string, bool) parkingAuditDNSResult {
		return parkingAuditDNSResult{IPs: []string{"1.1.1.1"}}
	}
	fetch := func(_ context.Context, raw, target, ip string) (parkingAuditDNSRow, []byte, error) {
		calls++
		if calls > 1 {
			t.Fatal("duplicate request")
		}
		return parkingAuditDNSRow{"url": raw, "http": 302, "curl_exit": 0, "headers": parkingAuditDNSRow{"location": "https://EXAMPLE.COM:443/"}}, nil, nil
	}
	row := r.parkingAuditProbe(context.Background(), "example.com", true, false, nil, resolve, fetch, time.Now)
	if row["status"] != "REDIRECT_LOOP" || calls != 1 {
		t.Fatalf("%+v calls=%d", row, calls)
	}
}
