package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestIPLeakBlockUpdate(t *testing.T) {
	block := "# BLOCK header\ndomain:ipify.org\n# Firebase Crashlytics report upload. Do not block the googleapis.com suffix.\nfull:crashlyticsreports-pa.googleapis.com\ndomain:example.com"
	line := func(host string) string {
		return `{"domain":"` + host + `","source":"discover-ip-leaks","confirmed_ip_echo":true}` + "\n"
	}
	input := line("api.tbank.com") + line("service.xn--p1ai") + line("ip.example.com") +
		line("ip.examplexcom.net") + line("z.crashlyticsreports-pa.googleapis.com") +
		line("ip.examplexcom.net") + line("ipify.org") + line("x.denied.net") +
		line("prefix.x.examplexcom.net") + line("bad[.host") + line("api.ifconfig.me") +
		line("sub.examplexcom.net")
	dir := t.TempDir()
	var args []string
	for _, row := range [][2]string{
		{"input.jsonl", input}, {"block.txt", block}, {"ru.txt", "DOMAIN-SUFFIX,example.net # example"},
		{"deny.txt", "denied.net\n"}, {"assertions.yaml", `{"must_match_ru":["api.tbank.com"]}`}, {"result", ""},
	} {
		path := filepath.Join(dir, row[0])
		args = append(args, path)
		if err := os.WriteFile(path, []byte(row[1]), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := ipLeakBlockCommand(args); err != nil {
		t.Fatal(err)
	}
	want := block + "\nfull:api.ifconfig.me\nfull:ip.examplexcom.net\nfull:prefix.x.examplexcom.net\nfull:sub.examplexcom.net\nfull:z.crashlyticsreports-pa.googleapis.com\n"
	got, err := os.ReadFile(args[1])
	if err != nil || string(got) != want {
		t.Fatalf("block = %q, err = %v", got, err)
	}
	result, err := os.ReadFile(args[5])
	if err != nil || string(result) != "auto_merge=false\n" {
		t.Fatalf("result = %q, err = %v", result, err)
	}

	var warnings bytes.Buffer
	tail, auto, err := ipLeakBlockRules(strings.NewReader(line("api.tbank.com")+line("host.xn--p1ai")+line("a.examplexcom")+line("api.ifconfig.me")),
		[]byte(block+"\ndomain:example.com"), nil, "", []string{"api.tbank.com"}, &warnings)
	if err != nil || !reflect.DeepEqual(tail, []string{"full:a.examplexcom", "full:api.ifconfig.me"}) || auto {
		t.Fatalf("tail=%v auto=%t err=%v", tail, auto, err)
	}
	for _, host := range []string{"api.tbank.com", "host.xn--p1ai"} {
		if !strings.Contains(warnings.String(), "::warning::Skipping protected IP-echo candidate "+host) {
			t.Fatalf("missing skip warning for %s: %q", host, warnings.String())
		}
	}
	tail, auto, err = ipLeakBlockRules(strings.NewReader(line("api.ifconfig.me")), nil, nil, "", nil, &warnings)
	if err != nil || !reflect.DeepEqual(tail, []string{"full:api.ifconfig.me"}) || !auto {
		t.Fatalf("dedicated host: tail=%v auto=%t err=%v", tail, auto, err)
	}
}
