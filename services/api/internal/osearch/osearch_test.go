package osearch

import "testing"

func TestBuildQuery(t *testing.T) {
	q := BuildQuery("mimikatz", 5)
	mm := q["query"].(map[string]any)["multi_match"].(map[string]any)
	if mm["query"] != "mimikatz" {
		t.Fatal("query not preserved")
	}
	if q["size"] != 5 {
		t.Fatal("size not preserved")
	}
}

func TestUnavailableWhenEmpty(t *testing.T) {
	c := New("")
	if c.Available() {
		t.Fatal("empty base should be unavailable")
	}
}
