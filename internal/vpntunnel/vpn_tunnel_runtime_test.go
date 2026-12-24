package vpntunnel

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestVpnCatalogIndices(t *testing.T) {
	rows := []vpnCatalogIdentity{
		{IP: "8.8.8.8", Host: "VPN123."},
		{IP: "1.1.1.1", Host: "vpn123.opengw.net"},
		{IP: "8.8.8.8", Host: "other"},
		{IP: "127.0.0.1", Host: "local"},
		{IP: "9.9.9.9", Host: "vpn456"},
	}
	got, err := vpnCatalogIndices(rows)
	if err != nil || !reflect.DeepEqual(got, []int{0, 4}) {
		t.Fatalf("indices %v, error %v", got, err)
	}
	for _, ip := range []string{"bad", "::1", "008.8.8.8"} {
		if _, err := vpnCatalogIndices([]vpnCatalogIdentity{{IP: ip}}); err == nil {
			t.Fatalf("accepted invalid IPv4 %q", ip)
		}
	}
	if got, err = vpnCatalogIndices(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty catalog: %v %v", got, err)
	}
}

func TestVpnTunnelDiagnostics(t *testing.T) {
	raw := []byte("secret AUTH_FAILED TLS Error: private VERIFY ERROR SIGTERM")
	want := []string{"AUTH_REJECTED", "CERTIFICATE_REJECTED", "TERMINATED", "TLS_ERROR"}
	if got := vpnTunnelDiagnostics(raw); !reflect.DeepEqual(got, want) {
		t.Fatalf("diagnostics %v", got)
	}
	if got := vpnTunnelDiagnostics([]byte("AUTH_FAILED" + strings.Repeat("x", 65536))); len(got) != 0 {
		t.Fatalf("read beyond bounded tail: %v", got)
	}
}

func TestVpnExitAdmission(t *testing.T) {
	base := vpnExitAdmissionRequest{ASN: 12389, IP: "8.8.8.8"}
	for _, tc := range []struct {
		name string
		req  vpnExitAdmissionRequest
		want string
	}{
		{"new", base, "measure"},
		{"excluded", vpnExitAdmissionRequest{ASN: 12389, IP: base.IP, Excluded: []int64{12389}}, "already_used_asn"},
		{"accepted", vpnExitAdmissionRequest{ASN: 12389, IP: base.IP, Accepted: []int64{12389}}, "already_used_asn"},
		{"same IP", vpnExitAdmissionRequest{ASN: 12714, IP: base.IP, IPs: []string{base.IP}}, "already_used_asn"},
		{"degraded first", vpnExitAdmissionRequest{ASN: 12389, IP: base.IP, Excluded: []int64{12389}, Degraded: []int64{12389}}, "degraded_asn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := vpnExitAdmission(tc.req)
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
	for _, req := range []vpnExitAdmissionRequest{{ASN: 0, IP: base.IP}, {ASN: 1, IP: "127.0.0.1"}, {ASN: 1, IP: "::1"}} {
		if _, err := vpnExitAdmission(req); err == nil {
			t.Fatalf("accepted invalid exit: %+v", req)
		}
	}
}

func TestVpnCompletion(t *testing.T) {
	var req vpnCompletionRequest
	if err := json.Unmarshal([]byte(`{"state":"COMPLETE","measurements":12,"attempted":6,
		"exits_wanted":2,"urls_wanted":6,"exits":[
		{"asn":12389,"ip":"8.8.8.8","urls":6},{"asn":12714,"ip":"1.1.1.1","urls":6}]}`), &req); err != nil {
		t.Fatal(err)
	}
	if !vpnComplete(req) {
		t.Fatal("complete negative measurement rejected")
	}
	for _, mutate := range []func(*vpnCompletionRequest){
		func(r *vpnCompletionRequest) { r.State = "PARTIAL" },
		func(r *vpnCompletionRequest) { r.Measurements-- },
		func(r *vpnCompletionRequest) { r.Attempted-- },
		func(r *vpnCompletionRequest) { r.Exits[1].ASN = r.Exits[0].ASN },
		func(r *vpnCompletionRequest) { r.Exits[1].IP = r.Exits[0].IP },
		func(r *vpnCompletionRequest) { r.Exits[1].IP = "127.0.0.1" },
		func(r *vpnCompletionRequest) { r.Exits[1].URLs-- },
	} {
		candidate := req
		candidate.Exits = append(candidate.Exits[:0:0], req.Exits...)
		mutate(&candidate)
		if vpnComplete(candidate) {
			t.Fatalf("accepted incomplete measurement: %+v", candidate)
		}
	}
}
