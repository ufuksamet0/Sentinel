package sigma

import (
	"fmt"
	"regexp"
	"strings"
)

// Supported Sigma-subset: selection map field -> value | {contains|startswith|endswith: x} | list (OR).
// Unsupported constructs (aggregations, near, wildcards beyond contains) are REJECTED, not emulated.

var secretRe = regexp.MustCompile(`(?i)(api[_-]?key|secret|passwd|password|token)\s*[:=]\s*\S+`)
var secretKeyRe = regexp.MustCompile(`(?i)^(api[_-]?key|secret|passwd|password|token)$`)

func Redact(s string) string {
	return secretRe.ReplaceAllString(s, "$1=[REDACTED]")
}

func RedactMap(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		if secretKeyRe.MatchString(k) {
			out[k] = "[REDACTED]"
			continue
		}
		if str, ok := v.(string); ok {
			out[k] = Redact(str)
		} else {
			out[k] = v
		}
	}
	return out
}

func Compile(sel map[string]any) (func(map[string]any) (bool, string), error) {
	if len(sel) == 0 {
		return nil, fmt.Errorf("empty selection")
	}
	type cond struct {
		field, op, want string
		anyOf           []string
	}
	var conds []cond
	for field, v := range sel {
		switch t := v.(type) {
		case string:
			conds = append(conds, cond{field, "eq", t, nil})
		case float64:
			conds = append(conds, cond{field, "eq", fmt.Sprintf("%v", t), nil})
		case []any:
			var opts []string
			for _, e := range t {
				opts = append(opts, fmt.Sprintf("%v", e))
			}
			conds = append(conds, cond{field, "or", "", opts})
		case map[string]any:
			if len(t) != 1 {
				return nil, fmt.Errorf("unsupported operator block for %s", field)
			}
			for op, w := range t {
				if op != "contains" && op != "startswith" && op != "endswith" {
					return nil, fmt.Errorf("unsupported operator %s (supported: contains|startswith|endswith)", op)
				}
				conds = append(conds, cond{field, op, fmt.Sprintf("%v", w), nil})
			}
		default:
			conds = append(conds, cond{field, "eq", fmt.Sprintf("%v", v), nil})
		}
	}
	return func(ev map[string]any) (bool, string) {
		for _, c := range conds {
			got := fmt.Sprintf("%v", ev[c.field])
			switch c.op {
			case "eq":
				if got != c.want {
					return false, ""
				}
			case "contains":
				if !strings.Contains(got, c.want) {
					return false, ""
				}
			case "startswith":
				if !strings.HasPrefix(got, c.want) {
					return false, ""
				}
			case "endswith":
				if !strings.HasSuffix(got, c.want) {
					return false, ""
				}
			case "or":
				hit := false
				for _, o := range c.anyOf {
					if got == o {
						hit = true
						break
					}
				}
				if !hit {
					return false, ""
				}
			}
		}
		return true, fmt.Sprintf("matched %d conditions", len(conds))
	}, nil
}
