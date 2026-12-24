package formats

import (
	"flag"
	"fmt"
	"strings"
)

// Enforce the full published category contract, not just the RU/BLOCK pair
// required by the format exporters. Golden matching remains independent of
// the semantic gate's coverage index.
func datAssertions(dat, assertions string) error {
	categories, err := formatCategories(dat)
	if err != nil {
		return err
	}
	if err := checkPublishedCategories(categories); err != nil {
		return err
	}
	return checkFormatAssertions(assertions, categories["RU"], "DAT")
}

var publishedCategoryNames = strings.Fields("RU BLOCK APPLE EPICGAMES ESCAPEFROMTARKOV FACEIT GITHUB GOOGLE-DEEPMIND GOOGLE-PLAY MICROSOFT PINTEREST RIOT STEAM TELEGRAM TWITCH TWITCH-ADS WIN-SPY YOUTUBE")

func checkPublishedCategories(categories map[string]rules) error {
	expected := publishedCategoryNames
	if len(categories) != len(expected) {
		return fmt.Errorf("published category contract changed")
	}
	for _, name := range expected {
		if _, ok := categories[name]; !ok {
			return fmt.Errorf("published category contract changed")
		}
	}
	return nil
}

func datAssertionsCommand(args []string) error {
	flags := flag.NewFlagSet("dat-assertions", flag.ContinueOnError)
	dat := flags.String("dat", "", "validated DAT")
	assertions := flags.String("assertions", "tests/routing_assertions.yaml", "golden assertions")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if *dat == "" || flags.NArg() != 0 {
		return fmt.Errorf("dat-assertions requires --dat")
	}
	return datAssertions(*dat, *assertions)
}

func CheckPublishedCategories(categories map[string]Rules) error {
	return checkPublishedCategories(categories)
}
func DatAssertionsCommand(args []string) error { return datAssertionsCommand(args) }

var PublishedCategoryNames = publishedCategoryNames
