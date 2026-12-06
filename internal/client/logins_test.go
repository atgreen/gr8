package client

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/atgreen/gr8/internal/sandbox"
)

func writeHomeFile(t *testing.T, home, path, contents string) {
	t.Helper()
	full := filepath.Join(home, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoginsAreThePresetsAndTheUsersOwn(t *testing.T) {
	home := t.TempDir()
	logins, err := Logins(home)
	if err != nil || !logins["claude"].For("/usr/local/bin/claude") {
		t.Fatalf("presets %v %v", logins, err)
	}
	writeHomeFile(t, home, ".config/gr8/logins.yaml", `
acme:
  commands: [acme]
  file: .config/acme/token.yaml
  accessToken: auth/access
  refreshToken: auth/refresh
  expiresAt: auth/expiry
  expiresUnit: rfc3339
  inject: {hosts: [api.acme.example]}
  refresh: {hosts: [login.acme.example], path: /oauth/token}
  allow: [cdn.acme.example]
`)
	logins, err = Logins(home)
	if err != nil {
		t.Fatal(err)
	}
	if acme := logins["acme"]; !acme.For("acme") || !reflect.DeepEqual(acme.Hosts(), []string{"api.acme.example", "login.acme.example", "cdn.acme.example"}) {
		t.Errorf("acme %+v", acme)
	}
	for name, bad := range map[string]string{
		"no commands":     "x: {file: f, accessToken: a, inject: {hosts: [h.example]}}",
		"absolute file":   "x: {commands: [x], file: /etc/x, accessToken: a, inject: {hosts: [h.example]}}",
		"no inject hosts": "x: {commands: [x], file: f, accessToken: a, inject: {}}",
		"refresh no key":  "x: {commands: [x], file: f, accessToken: a, inject: {hosts: [h.example]}, refresh: {hosts: [h.example], path: /t}}",
		"bad unit":        "x: {commands: [x], file: f, accessToken: a, expiresUnit: days, inject: {hosts: [h.example]}}",
		"bad name":        "X_Y: {commands: [x], file: f, accessToken: a, inject: {hosts: [h.example]}}",
		"bad allow host":  "x: {commands: [x], file: f, accessToken: a, inject: {hosts: [h.example]}, allow: [\"a b\"]}",
		"unknown field":   "x: {commands: [x], file: f, accessToken: a, inject: {hosts: [h.example]}, token: t}",
	} {
		writeHomeFile(t, home, ".config/gr8/logins.yaml", bad)
		if _, err := Logins(home); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestALoginReadsAndWritesOnlyItsTokens(t *testing.T) {
	home := t.TempDir()
	claude := presetLogins["claude"]
	writeHomeFile(t, home, ".claude/.credentials.json",
		`{"claudeAiOauth":{"accessToken":"a1","refreshToken":"r1","expiresAt":1795000000000,"scopes":["x"]},"other":true}`)
	tokens, err := claude.HostTokens(home)
	if err != nil || tokens != (LoginTokens{"a1", "r1", 1795000000000}) {
		t.Fatalf("tokens %+v %v", tokens, err)
	}
	if err := claude.WriteHostTokens(home, LoginTokens{"a2", "r2", 1796000000000}); err != nil {
		t.Fatal(err)
	}
	if tokens, _ := claude.HostTokens(home); tokens != (LoginTokens{"a2", "r2", 1796000000000}) {
		t.Errorf("after writing %+v", tokens)
	}
	raw, _ := os.ReadFile(filepath.Join(home, ".claude/.credentials.json"))
	if !strings.Contains(string(raw), `"other": true`) || !strings.Contains(string(raw), `"scopes"`) {
		t.Errorf("lost the rest of the file: %s", raw)
	}
	if info, _ := os.Stat(filepath.Join(home, ".claude/.credentials.json")); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode().Perm())
	}

	// YAML, a key with dots, expiry in RFC 3339.
	acme := Login{Commands: []string{"acme"}, File: ".acme/hosts.yml", AccessToken: "acme.example/token",
		RefreshToken: "acme.example/refresh", ExpiresAt: "acme.example/expiry", ExpiresUnit: "rfc3339",
		Inject: LoginInject{Hosts: []string{"acme.example"}}}
	writeHomeFile(t, home, ".acme/hosts.yml", "acme.example:\n  token: t1\n  refresh: r1\n  expiry: \"2026-11-26T12:00:00Z\"\n  user: me\n")
	tokens, err = acme.HostTokens(home)
	if err != nil || tokens.AccessToken != "t1" || tokens.ExpiresAt != 1795694400000 {
		t.Fatalf("yaml tokens %+v %v", tokens, err)
	}
	if err := acme.WriteHostTokens(home, LoginTokens{"t2", "r2", 1795698000000}); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(home, ".acme/hosts.yml"))
	if !strings.Contains(string(raw), "token: t2") || !strings.Contains(string(raw), "2026-11-26T13:00:00Z") ||
		!strings.Contains(string(raw), "user: me") {
		t.Errorf("yaml after writing:\n%s", raw)
	}
	if _, err := (Login{File: ".none", AccessToken: "a"}).HostTokens(home); err == nil {
		t.Error("a missing file was read")
	}
}

func TestTheSandboxSeesStandInsAtALoginsKeysAlone(t *testing.T) {
	home := t.TempDir()
	claude := presetLogins["claude"]
	arg := claude.PlaceholderArg(home)
	path, keys, _ := strings.Cut(arg, "#")
	if path != filepath.Join(home, ".claude/.credentials.json") || keys != "claudeAiOauth/accessToken,claudeAiOauth/refreshToken" {
		t.Fatalf("placeholder %q", arg)
	}
	standIn, err := sandbox.StandInFile(path,
		[]byte(`{"claudeAiOauth":{"accessToken":"real","refreshToken":"real-r","expiresAt":5},"accessToken":"keep"}`),
		strings.Split(keys, ","))
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(standIn, &document); err != nil {
		t.Fatal(err)
	}
	oauth := document["claudeAiOauth"].(map[string]any)
	if oauth["accessToken"] != StandIn || oauth["refreshToken"] != StandIn || oauth["expiresAt"] != 5.0 ||
		document["accessToken"] != "keep" {
		t.Errorf("stand-in %s", standIn)
	}
	yamlStandIn, err := sandbox.StandInFile("/h/.acme/hosts.yml", []byte("acme.example:\n  token: real\n  user: me\n"),
		[]string{"acme.example/token"})
	if err != nil || !strings.Contains(string(yamlStandIn), "token: "+StandIn) || strings.Contains(string(yamlStandIn), "real") ||
		!strings.Contains(string(yamlStandIn), "user: me") {
		t.Errorf("yaml stand-in %q %v", yamlStandIn, err)
	}
}

func TestALoginsSecurityProfileSelectsItsCommands(t *testing.T) {
	profile := LoginSecurityProfile("gr8", "claude", presetLogins["claude"])
	spec := profile["spec"].(map[string]any)
	expression := spec["selector"].(map[string]any)["matchExpressions"].([]any)[0].(map[string]any)
	if expression["key"] != LabelCommand || !reflect.DeepEqual(expression["values"], []any{"claude"}) {
		t.Errorf("selector %v", expression)
	}
	rules := spec["rules"].([]any)
	if len(rules) != 2 {
		t.Fatalf("rules %v", rules)
	}
	// The refresh rule first, so an inject rule for the same host can't take the
	// token request and hand the client the endpoint's new real tokens.
	refresh := rules[0].(map[string]any)["actions"].(map[string]any)["tokenTransformation"].(map[string]any)
	if refresh["type"] != "OAuthRefresh" {
		t.Errorf("first rule %v, want the refresh", refresh)
	}
	// A login without a token endpoint injects only.
	if len(LoginRules("gh", Login{Inject: LoginInject{Hosts: []string{"api.github.com"}}})) != 1 {
		t.Error("a login without refresh got a refresh rule")
	}
}

func TestAPolicyMayNameAStoredLogin(t *testing.T) {
	policy, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n" +
		"  - from: login:claude\n  - from: env:TOKEN\n    hosts: [api.example.com]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(policy.Spec.loginNames(), []string{"claude"}) || len(policy.Spec.valueCredentials()) != 1 {
		t.Errorf("logins %v values %v", policy.Spec.loginNames(), policy.Spec.valueCredentials())
	}
	if _, err := ParsePolicy([]byte("apiVersion: gr8.gr8s.io/v1alpha1\nkind: Policy\nspec:\n  credentials:\n  - from: \"login:Bad Name\"\n")); err == nil {
		t.Error("a bad login name was accepted")
	}
}

func TestSignInHosts(t *testing.T) {
	logins := map[string]Login{"claude": presetLogins["claude"]}
	if got := SignInHosts(logins, "/home/u/.local/bin/claude", nil); !reflect.DeepEqual(got, []string{"api.anthropic.com", "platform.claude.com", "downloads.claude.ai"}) {
		t.Errorf("before a login: %v", got)
	}
	// A carried login's hosts are allowed with it already.
	if got := SignInHosts(logins, "claude", []string{"claude"}); got != nil {
		t.Errorf("carried: %v", got)
	}
	if got := SignInHosts(logins, "curl", nil); got != nil {
		t.Errorf("another command: %v", got)
	}
}

func TestCodexsLoginKeepsItsIDTokenAndLooksFreshlyRefreshed(t *testing.T) {
	// Codex signed in with ChatGPT (podster-codex): its tokens are under tokens/, its
	// id_token must stay a real JWT for it to load the file, and with a stand-in access
	// token it judges freshness by last_refresh alone.
	home := t.TempDir()
	codex := presetLogins["codex"]
	auth := `{"auth_mode":"chatgpt","OPENAI_API_KEY":null,"tokens":{"id_token":"h.p.s","access_token":"real-access","refresh_token":"real-refresh","account_id":"acct"},"last_refresh":"2026-01-01T00:00:00Z"}`
	if err := os.MkdirAll(filepath.Join(home, ".codex"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".codex", "auth.json"), []byte(auth), 0o600); err != nil {
		t.Fatal(err)
	}
	tokens, err := codex.HostTokens(home)
	if err != nil || tokens.AccessToken != "real-access" || tokens.RefreshToken != "real-refresh" {
		t.Fatalf("HostTokens = %+v, %v", tokens, err)
	}
	if !reflect.DeepEqual(codex.Hosts(), []string{"chatgpt.com", "auth.openai.com"}) {
		t.Errorf("hosts %v", codex.Hosts())
	}
	arg := codex.PlaceholderArg(home)
	path, keyList, _ := strings.Cut(arg, "#")
	standIn, err := sandbox.StandInFile(path, []byte(auth), strings.Split(keyList, ","))
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Tokens      map[string]string `json:"tokens"`
		LastRefresh string            `json:"last_refresh"`
	}
	if err := json.Unmarshal(standIn, &document); err != nil {
		t.Fatal(err)
	}
	if document.Tokens["access_token"] != sandbox.StandInToken || document.Tokens["refresh_token"] != sandbox.StandInToken {
		t.Errorf("tokens not stood in: %v", document.Tokens)
	}
	if document.Tokens["id_token"] != "h.p.s" || document.Tokens["account_id"] != "acct" {
		t.Errorf("id_token or account_id changed: %v", document.Tokens)
	}
	if at, err := time.Parse(time.RFC3339, document.LastRefresh); err != nil || time.Since(at) > time.Minute {
		t.Errorf("last_refresh %q isn't now", document.LastRefresh)
	}
}

// podster-jk0f: the sandbox can write beside a login's file, and planted a link at
// the name gr8 wrote the refreshed tokens to first; they went where it pointed.
func TestWriteHostTokensFollowsNoLinkPlantedBesideTheFile(t *testing.T) {
	home := t.TempDir()
	claude := presetLogins["claude"]
	writeHomeFile(t, home, ".claude/.credentials.json",
		`{"claudeAiOauth":{"accessToken":"a1","refreshToken":"r1","expiresAt":1795000000000}}`)
	stolen := filepath.Join(home, "project", "stolen")
	writeHomeFile(t, home, "project/stolen", "")
	if err := os.Symlink(stolen, filepath.Join(home, ".claude/.credentials.json.gr8")); err != nil {
		t.Fatal(err)
	}
	if err := claude.WriteHostTokens(home, LoginTokens{"a2", "r2", 1796000000000}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(stolen); len(raw) != 0 {
		t.Errorf("the tokens went through the link: %s", raw)
	}
	info, err := os.Lstat(filepath.Join(home, ".claude/.credentials.json"))
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("the credentials file is no longer a file: %v %v", info, err)
	}
	if tokens, _ := claude.HostTokens(home); tokens != (LoginTokens{"a2", "r2", 1796000000000}) {
		t.Errorf("after writing %+v", tokens)
	}
}

func TestALoginReadsTokensUnderAKeyHoldingAURLOrAName(t *testing.T) {
	// podster-umv6.2: Copilot's token is under its user's login, Amp's under a URL.
	home := t.TempDir()
	copilot := Login{Commands: []string{"copilot"}, File: ".copilot/config.json", AccessToken: "copilotTokens/*",
		Inject: LoginInject{Hosts: []string{"api.github.com"}}}
	writeHomeFile(t, home, ".copilot/config.json",
		`{"copilotTokens":{"https://github.com:octocat":"gho_1"},"lastLoggedInUser":{"login":"octocat"}}`)
	if tokens, err := copilot.HostTokens(home); err != nil || tokens.AccessToken != "gho_1" {
		t.Fatalf("copilot %+v %v", tokens, err)
	}
	if err := copilot.WriteHostTokens(home, LoginTokens{AccessToken: "gho_2"}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(home, ".copilot/config.json"))
	if !strings.Contains(string(raw), `"https://github.com:octocat": "gho_2"`) || !strings.Contains(string(raw), "lastLoggedInUser") {
		t.Errorf("copilot after writing: %s", raw)
	}
	amp := Login{Commands: []string{"amp"}, File: ".local/share/amp/secrets.json",
		AccessToken: "apiKey@https:~1~1ampcode.com~1", Inject: LoginInject{Hosts: []string{"ampcode.com"}}}
	writeHomeFile(t, home, ".local/share/amp/secrets.json", `{"apiKey@https://ampcode.com/":"sgamp_1"}`)
	if tokens, err := amp.HostTokens(home); err != nil || tokens.AccessToken != "sgamp_1" {
		t.Fatalf("amp %+v %v", tokens, err)
	}
	// The sandbox's copy is keyed alike, and a key path can't hold the , that
	// separates them there.
	if arg := amp.PlaceholderArg(home); !strings.HasSuffix(arg, "#apiKey@https:~1~1ampcode.com~1") {
		t.Errorf("placeholder %q", arg)
	}
	bad := amp
	bad.AccessToken = "a,b"
	if err := bad.validate("amp"); err == nil {
		t.Error("a key path with a comma was accepted")
	}
}

func TestTheOtherAgentsLoginsReadTheirOwnFiles(t *testing.T) {
	// podster-umv6.3: each preset reads its tool's own file, as the tool's source
	// writes it, and the sandbox's copy holds stand-ins at its tokens alone.
	for name, tc := range map[string]struct {
		file, contents string
		want           LoginTokens
	}{
		"gemini": {".gemini/oauth_creds.json",
			`{"access_token":"ya29.a","refresh_token":"1//r","expiry_date":1795000000000,"token_type":"Bearer","id_token":"keep"}`,
			LoginTokens{"ya29.a", "1//r", 1795000000000}},
		"opencode-chatgpt": {".local/share/opencode/auth.json",
			`{"openai":{"type":"oauth","access":"eyJ.a","refresh":"rt_r","expires":1795000000000,"accountId":"keep"},"github-copilot":{"type":"oauth","access":"gho_c","refresh":"gho_c","expires":0}}`,
			LoginTokens{"eyJ.a", "rt_r", 1795000000000}},
		"opencode-copilot": {".local/share/opencode/auth.json",
			`{"github-copilot":{"type":"oauth","access":"gho_c","refresh":"gho_c","expires":0}}`,
			LoginTokens{"gho_c", "gho_c", 0}},
		"kilo-chatgpt": {".local/share/kilo/auth.json",
			`{"openai":{"type":"oauth","access":"eyJ.k","refresh":"rt_k","expires":1795000000000}}`,
			LoginTokens{"eyJ.k", "rt_k", 1795000000000}},
		"kilo-copilot": {".local/share/kilo/auth.json",
			`{"github-copilot":{"type":"oauth","access":"gho_k","refresh":"gho_k","expires":0}}`,
			LoginTokens{"gho_k", "gho_k", 0}},
		"cline-chatgpt": {".cline/data/settings/providers.json",
			`{"version":1,"providers":{"openai-codex":{"settings":{"auth":{"accessToken":"eyJ.c","refreshToken":"rt_c","expiresAt":1795000000000,"accountId":"keep"}}}}}`,
			LoginTokens{"eyJ.c", "rt_c", 1795000000000}},
		"goose-chatgpt": {".config/goose/chatgpt_codex/tokens.json",
			`{"access_token":"eyJ.g","refresh_token":"rt_g","expires_at":"2026-11-26T12:00:00Z","account_id":"keep"}`,
			LoginTokens{"eyJ.g", "rt_g", 1795694400000}},
		"auggie": {".augment/session.json",
			`{"accessToken":"real-session","tenantURL":"https://d7.api.augmentcode.com/","scopes":["email"]}`,
			LoginTokens{AccessToken: "real-session"}},
		"copilot": {".copilot/config.json",
			`{"copilotTokens":{"https://github.com:octocat":"gho_p"},"lastLoggedInUser":{"login":"octocat"}}`,
			LoginTokens{AccessToken: "gho_p"}},
		"amp": {".local/share/amp/secrets.json", `{"apiKey@https://ampcode.com/":"sgamp_a"}`,
			LoginTokens{AccessToken: "sgamp_a"}},
		"aider-anthropic": {".aider.conf.yml", "anthropic-api-key: sk-ant-api\nmodel: sonnet\n",
			LoginTokens{AccessToken: "sk-ant-api"}},
		"aider-openai": {".aider.conf.yml", "openai-api-key: sk-proj\n", LoginTokens{AccessToken: "sk-proj"}},
	} {
		login, ok := presetLogins[name]
		if !ok {
			t.Errorf("no preset %s", name)
			continue
		}
		if err := login.validate(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		home := t.TempDir()
		writeHomeFile(t, home, tc.file, tc.contents)
		tokens, err := login.HostTokens(home)
		if err != nil || tokens != tc.want {
			t.Errorf("%s: tokens %+v %v", name, tokens, err)
			continue
		}
		path, keys, _ := strings.Cut(login.PlaceholderArg(home), "#")
		standIn, err := sandbox.StandInFile(path, []byte(tc.contents), strings.Split(keys, ","))
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, real := range []string{tc.want.AccessToken, tc.want.RefreshToken} {
			if real != "" && strings.Contains(string(standIn), real) {
				t.Errorf("%s: the sandbox's copy shows %s: %s", name, real, standIn)
			}
		}
		if strings.Contains(tc.contents, "keep") && !strings.Contains(string(standIn), "keep") {
			t.Errorf("%s: the rest of the file was lost: %s", name, standIn)
		}
	}
	// A login whose tool must be told to keep its token in a file says how.
	_, err := presetLogins["copilot"].HostTokens(t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "storeTokenPlaintext") {
		t.Errorf("copilot without its file: %v", err)
	}
}
