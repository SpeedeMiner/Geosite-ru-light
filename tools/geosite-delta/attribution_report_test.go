package main

import "testing"

func TestAttributionPercent(t *testing.T) {
	for _, c := range []struct {
		lost, total int
		want        string
	}{
		{0, 3, "0.0"}, {3, 3, "100.0"}, {1, 3, "33.3333"},
		{1, 32, "3.125"}, {1, 128, "0.7812"}, {3, 128, "2.3438"},
		{1, 2000000, "0.0001"}, {3, 2000000, "0.0001"}, {5, 2000000, "0.0003"},
	} {
		if got := string(attributionPercent(c.lost, c.total)); got != c.want {
			t.Errorf("%d/%d: got %s, want %s", c.lost, c.total, got, c.want)
		}
	}
}

func TestAttributionReportBytes(t *testing.T) {
	result := map[string]any{"ru_rules": 3, "rows": []map[string]any{{
		"ru_lost": 1, "lost": []string{"full:пример.example", "full:<&😀.example"}, "added": []string{},
	}}}
	got, err := attributionReport(result, "abc")
	if err != nil {
		t.Fatal(err)
	}
	want := `{
  "rows": [
    {
      "added": [],
      "lost": [
        "full:\u043f\u0440\u0438\u043c\u0435\u0440.example",
        "full:<&\ud83d\ude00.example"
      ],
      "ru_lost": 1,
      "unique_loss_pct": 33.3333
    }
  ],
  "ru_rules": 3,
  "v2fly_revision": "abc"
}
`
	if string(got) != want {
		t.Fatalf("report bytes differ:\n%s\nwant:\n%s", got, want)
	}
}
