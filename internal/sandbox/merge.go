// SPDX-FileCopyrightText: 2026 Anthony Green
// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// keptHostKeys says a saved file was merged, but the host's value was kept for keys
// both it and the sandbox changed.
type keptHostKeys struct{ keys []string }

func (kept *keptHostKeys) Error() string {
	return fmt.Sprintf("saved the sandbox's changes, but kept this machine's %s, which changed outside the sandbox too",
		strings.Join(kept.keys, ", "))
}

// mergeJSON merges JSON objects three ways: what the sandbox changed from original
// goes over real, key by key and into nested objects, and where real changed the same
// key differently, real's stays and the key is named. ok is false unless all three
// are JSON objects (podster-0ii.9).
func mergeJSON(original, sandbox, real []byte) (merged []byte, conflicts []string, ok bool) {
	var o, s, r map[string]json.RawMessage
	if json.Unmarshal(original, &o) != nil || json.Unmarshal(sandbox, &s) != nil || json.Unmarshal(real, &r) != nil ||
		o == nil || s == nil || r == nil {
		return nil, nil, false
	}
	result := mergeObjects(o, s, r, "", &conflicts)
	merged, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		return nil, nil, false
	}
	sort.Strings(conflicts)
	return append(merged, '\n'), conflicts, true
}

func mergeObjects(o, s, r map[string]json.RawMessage, prefix string, conflicts *[]string) map[string]json.RawMessage {
	result := map[string]json.RawMessage{}
	keys := map[string]bool{}
	for _, object := range []map[string]json.RawMessage{o, s, r} {
		for key := range object {
			keys[key] = true
		}
	}
	for key := range keys {
		ov, inO := o[key]
		sv, inS := s[key]
		rv, inR := r[key]
		take := func(value json.RawMessage, present bool) {
			if present {
				result[key] = value
			}
		}
		switch {
		case sameJSON(ov, inO, sv, inS): // the sandbox left it: the host's stands
			take(rv, inR)
		case sameJSON(ov, inO, rv, inR), sameJSON(sv, inS, rv, inR): // only the sandbox changed it
			take(sv, inS)
		default:
			var oo, so, ro map[string]json.RawMessage
			if json.Unmarshal(ov, &oo) == nil && json.Unmarshal(sv, &so) == nil && json.Unmarshal(rv, &ro) == nil &&
				oo != nil && so != nil && ro != nil {
				nested, err := json.Marshal(mergeObjects(oo, so, ro, prefix+key+".", conflicts))
				if err == nil {
					result[key] = nested
					continue
				}
			}
			*conflicts = append(*conflicts, prefix+key)
			take(rv, inR)
		}
	}
	return result
}

// sameJSON says whether two optional JSON values are the same value, whatever their
// formatting.
func sameJSON(a json.RawMessage, inA bool, b json.RawMessage, inB bool) bool {
	if !inA || !inB {
		return inA == inB
	}
	return bytes.Equal(canonicalJSON(a), canonicalJSON(b))
}

func canonicalJSON(raw json.RawMessage) []byte {
	var value any
	if json.Unmarshal(raw, &value) != nil {
		return raw
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return raw
	}
	return canonical
}
