package main

import "google.golang.org/protobuf/encoding/protowire"

func wireBytes(n protowire.Number, b []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, n, protowire.BytesType), b)
}
func wireNumber(n protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, n, protowire.VarintType), v)
}
func typedRule(kind uint64, host string) []byte {
	return append(wireNumber(1, kind), wireBytes(2, []byte(host))...)
}
func candidateSite(name string, items ...[]byte) []byte {
	raw := wireBytes(1, []byte(name))
	for _, item := range items {
		raw = append(raw, wireBytes(2, item)...)
	}
	return wireBytes(1, raw)
}
