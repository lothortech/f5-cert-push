package web

import (
	"encoding/json"
	"strings"
)

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

func joinMax(s []string, n int) string {
	if len(s) > n {
		s = append(s[:n:n], "...")
	}
	return strings.Join(s, "; ")
}
