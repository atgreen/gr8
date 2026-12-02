package client

import (
	"os"
	"strings"
	"testing"
)

// The release gr8 checks for is the one its packages depend on and carry.
func TestRequiredGr8sIsTheReleaseGr8Carries(t *testing.T) {
	carried, err := os.ReadFile("../../releng/gr8s-release")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(carried)); got != RequiredGr8s {
		t.Errorf("releng/gr8s-release is %s, but gr8 checks for %s", got, RequiredGr8s)
	}
}

func TestGr8sReleaseOrder(t *testing.T) {
	for _, c := range []struct {
		version string
		known   bool
		older   bool // than v1.37.2-gr8s.24
	}{
		{"v1.37.2-gr8s.24", true, false},
		{"v1.37.2-gr8s.26", true, false},
		{"v1.37.2-gr8s.9", true, true},
		{"v1.37.2-gr8s.23", true, true},
		{"v1.37.3-gr8s.1", true, false},
		{"v1.38.0-gr8s.1", true, false},
		{"v1.36.9-gr8s.40", true, true},
		{"v1.37.2-gr8s.25+abc", true, false},
		// Builds that aren't releases say nothing gr8 can compare.
		{"v1.37.2-g501d067+dirty", false, false},
		{"v0.0.0-unknown", false, false},
		{"", false, false},
	} {
		release, known := parseGr8sRelease(c.version)
		if known != c.known {
			t.Errorf("%q: known %v, want %v", c.version, known, c.known)
			continue
		}
		if known {
			required, _ := parseGr8sRelease(RequiredGr8s)
			if older := release.olderThan(required); older != c.older {
				t.Errorf("%q older than %s: %v, want %v", c.version, RequiredGr8s, older, c.older)
			}
		}
	}
}

// An old server or node is named, with the release gr8 needs; a build that isn't a
// release passes, since gr8 can't tell (podster-5c2b.2, podster-v11u).
func TestTooOldGr8sIsSaidPlainly(t *testing.T) {
	if err := gr8sTooOld("v1.37.2-gr8s.25", "gr8s-local", "v1.37.2-gr8s.24"); err != nil {
		t.Errorf("current releases: %v", err)
	}
	if err := gr8sTooOld("v1.37.2-g501d067+dirty", "gr8s-local", "v1.37.2-g501d067+dirty"); err != nil {
		t.Errorf("development builds: %v", err)
	}
	err := gr8sTooOld("v1.37.2-gr8s.9", "gr8s-local", "v1.37.2-gr8s.25")
	if err == nil || !strings.Contains(err.Error(), "the gr8s server runs v1.37.2-gr8s.9") ||
		!strings.Contains(err.Error(), "gr8 needs gr8s "+RequiredGr8s+" or later") {
		t.Errorf("an old server: %v", err)
	}
	err = gr8sTooOld("v1.37.2-gr8s.25", "gr8s-local", "v1.37.2-gr8s.22")
	if err == nil || !strings.Contains(err.Error(), "this machine's node, gr8s-local, runs v1.37.2-gr8s.22") {
		t.Errorf("an old node: %v", err)
	}
}
