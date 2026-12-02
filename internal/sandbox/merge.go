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
type keptHostKeys struct{ keys, withheld []string }

func (kept *keptHostKeys) Error() string {
	var parts []string
	if len(kept.keys) > 0 {
		parts = append(parts, fmt.Sprintf("kept this machine's %s, which changed outside the sandbox too",
			strings.Join(kept.keys, ", ")))
	}
	if len(kept.withheld) > 0 {
		parts = append(parts, fmt.Sprintf("didn't save its changes to %s, which would run commands outside it",
			strings.Join(kept.withheld, ", ")))
	}
	return "saved the sandbox's changes, but " + strings.Join(parts, "; and ")
}

// orNil is kept as an error, nil when nothing was kept or withheld.
func (kept *keptHostKeys) orNil() error {
	if len(kept.keys) == 0 && len(kept.withheld) == 0 {
		return nil
	}
	return kept
}

// commandKeys are, by a saved file's name, the keys in it that have a command later
// run commands outside the sandbox, as patterns where * is any key: Claude Code's MCP
// servers, which it starts, and per project its servers, the tools it runs unasked
// and whether the project is trusted (podster-3hqo).
var commandKeys = map[string][]string{
	".claude.json": {"mcpServers", "projects.*.mcpServers", "projects.*.enabledMcpjsonServers",
		"projects.*.enableAllProjectMcpServers", "projects.*.allowedTools", "projects.*.hasTrustDialogAccepted"},
}

// withholdCommandKeys is sandbox, a saved file called name, with its changes at the
// file's commandKeys undone to original's, and the keys it undid.
func withholdCommandKeys(name string, original, sandbox []byte) ([]byte, []string) {
	patterns := commandKeys[name]
	var o, s map[string]json.RawMessage
	if len(patterns) == 0 || json.Unmarshal(sandbox, &s) != nil || s == nil {
		return sandbox, nil
	}
	_ = json.Unmarshal(original, &o) // none, or not an object: every such key is new
	var withheld []string
	for _, pattern := range patterns {
		undoChanges(o, s, strings.Split(pattern, "."), "", &withheld)
	}
	if len(withheld) == 0 {
		return sandbox, nil
	}
	out, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return sandbox, nil
	}
	sort.Strings(withheld)
	return append(out, '\n'), withheld
}

// undoChanges sets the keys path names in s back to their value in o, or removes
// them where o has none, naming each it changed; it reports whether s changed.
func undoChanges(o, s map[string]json.RawMessage, path []string, prefix string, withheld *[]string) bool {
	keys := []string{path[0]}
	if path[0] == "*" {
		keys = nil
		for key := range s {
			keys = append(keys, key)
		}
	}
	changed := false
	for _, key := range keys {
		ov, inO := o[key]
		sv, inS := s[key]
		if len(path) == 1 {
			if !sameJSON(ov, inO, sv, inS) {
				if inO {
					s[key] = ov
				} else {
					delete(s, key)
				}
				*withheld = append(*withheld, prefix+key)
				changed = true
			}
			continue
		}
		var oo, so map[string]json.RawMessage
		if !inS || json.Unmarshal(sv, &so) != nil || so == nil {
			continue
		}
		_ = json.Unmarshal(ov, &oo)
		if undoChanges(oo, so, path[1:], prefix+key+".", withheld) {
			if nested, err := json.Marshal(so); err == nil {
				s[key] = nested
				changed = true
			}
		}
	}
	return changed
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
