package main

import (
	"regexp"

	"github.com/SpeedeMiner/Geosite-ru-light/internal/formats"
	router "github.com/v2fly/v2ray-core/v5/app/router/routercommon"
	"google.golang.org/protobuf/encoding/protowire"
)

type rules struct {
	roots, full, opaque map[string]bool
}

func fromFormatRules(r formats.Rules) rules { return rules{r.Roots, r.Full, r.Opaque} }
func toFormatRules(r rules) formats.Rules {
	return formats.Rules{Roots: r.roots, Full: r.full, Opaque: r.opaque}
}
func fromFormatMap(src map[string]formats.Rules) map[string]rules {
	out := make(map[string]rules, len(src))
	for k, r := range src {
		out[k] = fromFormatRules(r)
	}
	return out
}
func toFormatMap(src map[string]rules) map[string]formats.Rules {
	out := make(map[string]formats.Rules, len(src))
	for k, r := range src {
		out[k] = toFormatRules(r)
	}
	return out
}

func decodeWithProto(path string) (map[string]rules, *router.GeoSiteList, error) {
	m, db, err := formats.DecodeWithProto(path)
	return fromFormatMap(m), db, err
}
func decode(path string) (map[string]rules, error) {
	m, err := formats.Decode(path)
	return fromFormatMap(m), err
}
func covered(r rules, domain string, isRoot bool) bool {
	return formats.Covered(toFormatRules(r), domain, isRoot)
}
func differences(from, to rules) []string {
	return formats.Differences(toFormatRules(from), toFormatRules(to))
}
func rejectedSubtreeConflict(r rules, zone string) string {
	return formats.RejectedSubtreeConflict(toFormatRules(r), zone)
}
func formatCategories(path string) (map[string]rules, error) {
	m, err := formats.FormatCategories(path)
	return fromFormatMap(m), err
}

var formatLineBreaks = formats.FormatLineBreaks

func checkPublishedCategories(m map[string]rules) error {
	return formats.CheckPublishedCategories(toFormatMap(m))
}
func decodeCandidate(path string) (map[string]rules, error) {
	m, err := formats.DecodeCandidate(path)
	return fromFormatMap(m), err
}
func decodeTypedData(data []byte, canonical bool) (map[string]rules, error) {
	m, err := formats.DecodeTypedData(data, canonical)
	return fromFormatMap(m), err
}
func candidateBytes(data []byte, field protowire.Number) ([]byte, []byte, error) {
	return formats.CandidateBytes(data, field)
}

var candidateCategory *regexp.Regexp = formats.CandidateCategory

func srsCommand(args []string) error           { return formats.SRSCommand(args) }
func mrsCommand(args []string) error           { return formats.MRSCommand(args) }
func verifyFormatsCommand(args []string) error { return formats.VerifyFormatsCommand(args) }
func formatVerifyCommand(args []string) error  { return formats.FormatVerifyCommand(args) }
func datAssertionsCommand(args []string) error { return formats.DatAssertionsCommand(args) }
func datInventoryCommand(args []string) error  { return formats.DatInventoryCommand(args) }
func categoryGraphCommand(args []string) error { return formats.CategoryGraphCommand(args) }

var publishedCategoryNames = formats.PublishedCategoryNames

const srsChecksum = "geosite_srs.sha256sum"
const mrsChecksum = "geosite_mrs.sha256sum"

func verifyFormatAssets(dat, folder, format string) ([]string, error) {
	return formats.VerifyFormatAssets(dat, folder, format)
}
func formatBinary(path string) ([]byte, error) { return formats.FormatBinary(path) }
func checkFormatAssertions(path string, r rules, label string) error {
	return formats.CheckFormatAssertions(path, toFormatRules(r), label)
}
