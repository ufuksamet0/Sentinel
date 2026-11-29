package sigma

import "testing"

func TestEqContains(t *testing.T) {
	fn, err := Compile(map[string]any{"EventID": float64(4688)})
	if err != nil {
		t.Fatal(err)
	}
	if h, _ := fn(map[string]any{"EventID": "4688"}); !h {
		t.Fatal("eq miss")
	}
	fn2, _ := Compile(map[string]any{"Image": map[string]any{"contains": "mimikatz"}})
	if h, _ := fn2(map[string]any{"Image": `C:\mimikatz.exe`}); !h {
		t.Fatal("contains miss")
	}
	if h, _ := fn2(map[string]any{"Image": "notepad.exe"}); h {
		t.Fatal("false positive")
	}
}

func TestRejectUnsupported(t *testing.T) {
	if _, err := Compile(map[string]any{}); err == nil {
		t.Fatal("empty should fail")
	}
	if _, err := Compile(map[string]any{"x": map[string]any{"near": 1}}); err == nil {
		t.Fatal("near should be rejected, not emulated")
	}
}

func TestRedact(t *testing.T) {
	if got := Redact("api_key=SECRET123 hi"); got == "api_key=SECRET123 hi" || len(got) == 0 {
		t.Fatalf("not redacted: %s", got)
	}
	m := RedactMap(map[string]any{"a": "token=abc", "b": 1, "api_key": "SECRET", "Password": "x"})
	if m["a"] == "token=abc" {
		t.Fatal("map not redacted")
	}
	if m["b"] != 1 {
		t.Fatal("non-string changed")
	}
	if m["api_key"] != "[REDACTED]" || m["Password"] != "[REDACTED]" {
		t.Fatalf("secret keys not redacted: %+v", m)
	}
}
