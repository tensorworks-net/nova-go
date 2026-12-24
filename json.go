package nova

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
)

// writeJSON writes compact JSON as the reference does. Search splits it into words.
func writeJSON(out *bytes.Buffer, v any) {
	switch v := v.(type) {
	case map[string]any:
		out.WriteByte('{')
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for i, k := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			writeJSON(out, k)
			out.WriteByte(':')
			writeJSON(out, v[k])
		}
		out.WriteByte('}')
	case []any:
		out.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				out.WriteByte(',')
			}
			writeJSON(out, item)
		}
		out.WriteByte(']')
	default:
		var one bytes.Buffer
		e := json.NewEncoder(&one)
		e.SetEscapeHTML(false)
		_ = e.Encode(v)
		text := strings.TrimSuffix(one.String(), "\n")
		if _, float := v.(float64); float && !strings.ContainsAny(text, ".e") {
			text += ".0"
		}
		out.WriteString(text)
	}
}
