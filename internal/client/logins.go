package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"sigs.k8s.io/yaml"

	"github.com/atgreen/gr8/internal/sandbox"
)

// A login (podster-wv1w.20) is how a command-line tool keeps an OAuth login, and
// where its access token goes. `gr8 --login NAME` copies the tokens from the tool's
// own file into the Secret login-NAME, and applies a SecurityProfile through which
// the node egress proxy injects the access token into requests to the login's
// hosts and, when the login refreshes, performs the refresh itself, keeping the new
// tokens and writing them back to the Secret. A sandboxed run of one of the login's
// commands sees the tool's file with stand-ins at exactly the token keys, and gr8
// keeps that file on the host and the Secret in step, the later expiry winning, so
// the tool outside the sandbox goes on working after a refresh inside it retires
// its old refresh token.

// Login describes one tool's OAuth login.
type Login struct {
	// Commands are the commands (base names) the login is for.
	Commands []string `json:"commands"`
	// File is where the tool keeps its login, relative to $HOME: JSON, or YAML when
	// it ends in .yaml or .yml.
	File string `json:"file"`
	// AccessToken, RefreshToken and ExpiresAt are key paths into File, split on /
	// (a key may hold dots); within a key ~1 is / and ~0 is ~, as in a JSON Pointer,
	// and * is a map's only entry. RefreshToken and ExpiresAt are optional.
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken,omitempty"`
	ExpiresAt    string `json:"expiresAt,omitempty"`
	// ExpiresUnit is ExpiresAt's form: milliseconds (the default), seconds or rfc3339.
	ExpiresUnit string `json:"expiresUnit,omitempty"`
	// RefreshedAt is a key path to when the tool last refreshed, set to the run's
	// start (RFC 3339) in the sandbox's copy: a tool that judges a token it can't read
	// by its age would otherwise try a refresh on every request, which it can't save.
	RefreshedAt string      `json:"refreshedAt,omitempty"`
	Inject      LoginInject `json:"inject"`
	// Refresh is the token endpoint; without it the token is used as it stands.
	Refresh *LoginRefresh `json:"refresh,omitempty"`
	// Allow are other hosts the tool reaches, which get no token. Claude Code's first
	// start fetches from downloads.claude.ai, and gr8's prompt for it took the keys
	// typed next.
	Allow []string `json:"allow,omitempty"`
	// SignIn says how to sign in so the tool keeps its login in File, when its
	// default is elsewhere, such as the system keyring.
	SignIn string `json:"signIn,omitempty"`
}

// LoginInject says where the access token goes, and how.
type LoginInject struct {
	Hosts    []string `json:"hosts"`
	Header   string   `json:"header,omitempty"`   // default authorization
	Template string   `json:"template,omitempty"` // default "Bearer {{ .Token }}"
}

// LoginRefresh names a login's OAuth token endpoint.
type LoginRefresh struct {
	Hosts []string `json:"hosts"`
	Path  string   `json:"path"`
}

// presetLogins are the logins gr8 knows; ~/.config/gr8/logins.yaml adds others or
// replaces these.
var presetLogins = map[string]Login{
	"claude": {
		Commands:     []string{"claude"},
		File:         ".claude/.credentials.json",
		AccessToken:  "claudeAiOauth/accessToken",
		RefreshToken: "claudeAiOauth/refreshToken",
		ExpiresAt:    "claudeAiOauth/expiresAt",
		Inject:       LoginInject{Hosts: []string{"api.anthropic.com"}},
		Refresh:      &LoginRefresh{Hosts: []string{"platform.claude.com"}, Path: "/v1/oauth/token"},
		Allow:        []string{"downloads.claude.ai"},
	},
	// Codex signed in with ChatGPT: its requests go to chatgpt.com/backend-api with
	// the access token, and it refreshes at auth.openai.com. auth.json records no
	// expiry (Codex reads the token's exp and last_refresh), so a refresh at the proxy
	// wins a tie with the host's copy, as it should: it retired the host's token.
	"codex": {
		Commands:     []string{"codex"},
		File:         ".codex/auth.json",
		AccessToken:  "tokens/access_token",
		RefreshToken: "tokens/refresh_token",
		// A stand-in access token has no exp for Codex to read, so it goes by
		// last_refresh, and a refresh it can't save (auth.json is bound over in the
		// sandbox) it drops.
		RefreshedAt: "last_refresh",
		Inject:      LoginInject{Hosts: []string{"chatgpt.com"}},
		Refresh:     &LoginRefresh{Hosts: []string{"auth.openai.com"}, Path: "/oauth/token"},
	},
	// The other agents' logins that fit (podster-umv6.3), each as the agent's own
	// source writes it. Gemini CLI signed in with Google keeps a Google OAuth token,
	// which goes to Code Assist and the userinfo endpoint and is refreshed at Google's
	// token endpoint.
	"gemini": {
		Commands:     []string{"gemini"},
		File:         ".gemini/oauth_creds.json",
		AccessToken:  "access_token",
		RefreshToken: "refresh_token",
		ExpiresAt:    "expiry_date",
		Inject:       LoginInject{Hosts: []string{"cloudcode-pa.googleapis.com", "www.googleapis.com"}},
		Refresh:      &LoginRefresh{Hosts: []string{"oauth2.googleapis.com"}, Path: "/token"},
		Allow:        []string{"accounts.google.com", "codeassist.google.com", "play.googleapis.com"},
		SignIn: "start gemini and choose Login with Google; GEMINI_FORCE_ENCRYPTED_FILE_STORAGE " +
			"keeps it in the keyring instead",
	},
	"opencode-chatgpt": chatGPTLogin([]string{"opencode"}, ".local/share/opencode/auth.json", "openai/",
		"opencode auth login, choosing OpenAI and ChatGPT"),
	"opencode-copilot": copilotLogin([]string{"opencode"}, ".local/share/opencode/auth.json",
		"opencode auth login, choosing GitHub Copilot"),
	// Kilo is OpenCode's fork, with its file; its own Kilo account isn't a login gr8
	// can carry: it signs each refresh with a key of its own and checks the token's
	// claims.
	"kilo-chatgpt": chatGPTLogin([]string{"kilo", "kilocode"}, ".local/share/kilo/auth.json", "openai/",
		"kilo auth login, choosing OpenAI and ChatGPT"),
	"kilo-copilot": copilotLogin([]string{"kilo", "kilocode"}, ".local/share/kilo/auth.json",
		"kilo auth login, choosing GitHub Copilot"),
	"cline-chatgpt": func() Login {
		login := chatGPTLogin([]string{"cline"}, ".cline/data/settings/providers.json", "",
			"sign in to the OpenAI Codex provider in cline")
		const auth = "providers/openai-codex/settings/auth/"
		login.AccessToken, login.RefreshToken, login.ExpiresAt = auth+"accessToken", auth+"refreshToken", auth+"expiresAt"
		return login
	}(),
	"goose-chatgpt": func() Login {
		login := chatGPTLogin([]string{"goose"}, ".config/goose/chatgpt_codex/tokens.json", "",
			"goose configure, choosing ChatGPT")
		login.AccessToken, login.RefreshToken, login.ExpiresAt = "access_token", "refresh_token", "expires_at"
		login.ExpiresUnit = "rfc3339"
		return login
	}(),
	// Auggie's token goes to the user's own tenant, and never expires.
	"auggie": {
		Commands:    []string{"auggie"},
		File:        ".augment/session.json",
		AccessToken: "accessToken",
		Inject:      LoginInject{Hosts: []string{"*.api.augmentcode.com"}},
		Allow:       []string{"auth.augmentcode.com", "app.augmentcode.com"},
		SignIn:      "auggie login",
	},
	// Copilot CLI keeps its GitHub token in the keyring unless told otherwise, under
	// its user's login, and uses it as it stands for GitHub and Copilot.
	"copilot": {
		Commands:    []string{"copilot"},
		File:        ".copilot/config.json",
		AccessToken: "copilotTokens/*",
		Inject:      LoginInject{Hosts: []string{"api.github.com", "*.githubcopilot.com"}},
		Allow:       []string{"github.com", "copilot-telemetry.githubusercontent.com"},
		SignIn:      "turn on Copilot CLI's storeTokenPlaintext setting, then /login",
	},
	"amp": {
		Commands:    []string{"amp"},
		File:        ".local/share/amp/secrets.json",
		AccessToken: "apiKey@https:~1~1ampcode.com~1",
		Inject:      LoginInject{Hosts: []string{"ampcode.com"}},
		SignIn:      "amp login",
	},
	// Aider has no login of its own: these are the API keys in its configuration.
	"aider-anthropic": {
		Commands:    []string{"aider"},
		File:        ".aider.conf.yml",
		AccessToken: "anthropic-api-key",
		Inject:      LoginInject{Hosts: []string{"api.anthropic.com"}, Header: "x-api-key", Template: "{{ .Token }}"},
		SignIn:      "put anthropic-api-key in ~/.aider.conf.yml",
	},
	"aider-openai": {
		Commands:    []string{"aider"},
		File:        ".aider.conf.yml",
		AccessToken: "openai-api-key",
		Inject:      LoginInject{Hosts: []string{"api.openai.com"}},
		SignIn:      "put openai-api-key in ~/.aider.conf.yml",
	},
}

// chatGPTLogin is an agent's ChatGPT login under prefix in file, as OpenCode keeps
// it: the token goes to chatgpt.com and is refreshed at auth.openai.com, as Codex's
// is.
func chatGPTLogin(commands []string, file, prefix, signIn string) Login {
	return Login{
		Commands:     commands,
		File:         file,
		AccessToken:  prefix + "access",
		RefreshToken: prefix + "refresh",
		ExpiresAt:    prefix + "expires",
		Inject:       LoginInject{Hosts: []string{"chatgpt.com"}},
		Refresh:      &LoginRefresh{Hosts: []string{"auth.openai.com"}, Path: "/oauth/token"},
		SignIn:       signIn,
	}
}

// copilotLogin is OpenCode's GitHub Copilot login: one GitHub token, kept as both
// its access and refresh token and sent as it stands to Copilot, so both need the
// stand-in and nothing refreshes it.
func copilotLogin(commands []string, file, signIn string) Login {
	return Login{
		Commands:     commands,
		File:         file,
		AccessToken:  "github-copilot/access",
		RefreshToken: "github-copilot/refresh",
		Inject:       LoginInject{Hosts: []string{"api.githubcopilot.com"}},
		SignIn:       signIn,
	}
}

// Logins returns the logins gr8 knows: its presets, and those in
// ~/.config/gr8/logins.yaml (a map of name to Login), which win.
func Logins(home string) (map[string]Login, error) {
	logins := map[string]Login{}
	for name, login := range presetLogins {
		logins[name] = login
	}
	raw, err := os.ReadFile(filepath.Join(home, ".config", "gr8", "logins.yaml"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err == nil {
		var defined map[string]Login
		if err := yaml.UnmarshalStrict(raw, &defined); err != nil {
			return nil, fmt.Errorf("~/.config/gr8/logins.yaml: %w", err)
		}
		for name, login := range defined {
			logins[name] = login
		}
	}
	for name, login := range logins {
		if err := login.validate(name); err != nil {
			return nil, err
		}
	}
	return logins, nil
}

var loginName = policyEnv

func (login Login) validate(name string) error {
	switch {
	case !loginNameOK(name):
		return fmt.Errorf("login %q: a name is letters, digits and -", name)
	case len(login.Commands) == 0:
		return fmt.Errorf("login %s names no commands", name)
	case login.File == "" || filepath.IsAbs(login.File) || strings.Contains("/"+login.File+"/", "/../"):
		return fmt.Errorf("login %s: file must be relative to $HOME, without ..", name)
	case login.AccessToken == "":
		return fmt.Errorf("login %s names no accessToken key", name)
	case slices.ContainsFunc([]string{login.AccessToken, login.RefreshToken, login.ExpiresAt, login.RefreshedAt},
		func(path string) bool { return strings.ContainsAny(path, ",#") }):
		// The sandbox is handed a login's key paths after a # and separated by commas.
		return fmt.Errorf("login %s: a key path can't hold , or #", name)
	case len(login.Inject.Hosts) == 0:
		return fmt.Errorf("login %s names no hosts to inject into", name)
	case login.Refresh != nil && (login.RefreshToken == "" || len(login.Refresh.Hosts) == 0 ||
		!strings.HasPrefix(login.Refresh.Path, "/")):
		return fmt.Errorf("login %s: refresh needs refreshToken, hosts and a path", name)
	}
	switch login.ExpiresUnit {
	case "", "milliseconds", "seconds", "rfc3339":
	default:
		return fmt.Errorf("login %s: expiresUnit is milliseconds, seconds or rfc3339", name)
	}
	for _, host := range login.Hosts() {
		if !policyHost.MatchString(host) {
			return fmt.Errorf("login %s: %q is not a hostname", name, host)
		}
	}
	return nil
}

func loginNameOK(name string) bool {
	if name == "" || len(name) > 40 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return false
		}
	}
	return true
}

func (login Login) refreshHosts() []string {
	if login.Refresh == nil {
		return nil
	}
	return login.Refresh.Hosts
}

// Hosts are every host the login's token goes to or is refreshed at.
func (login Login) Hosts() []string {
	return slices.Concat(login.Inject.Hosts, login.refreshHosts(), login.Allow)
}

// SignInHosts are the hosts of command's logins that it doesn't carry: allowed before
// it has a login, so it can sign in. A new user's first gr8 claude couldn't reach
// api.anthropic.com to start.
func SignInHosts(logins map[string]Login, command string, carried []string) []string {
	var names []string
	for name, login := range logins {
		if login.For(command) && !slices.Contains(carried, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var hosts []string
	for _, name := range names {
		hosts = append(hosts, logins[name].Hosts()...)
	}
	return hosts
}

// For says whether the login is for command.
func (login Login) For(command string) bool {
	return slices.Contains(login.Commands, filepath.Base(command))
}

// LoginSecretName names the Secret a login's tokens are kept in.
func LoginSecretName(name string) string { return "login-" + name }

// LoginTokens are a login's real tokens and the access token's expiry in
// milliseconds since the epoch, 0 when unknown; the later expiry is the newer copy.
type LoginTokens struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    int64
}

// fingerprint names tokens without holding them.
func (tokens LoginTokens) fingerprint() string {
	sum := sha256.Sum256([]byte(tokens.AccessToken + "\x00" + tokens.RefreshToken + "\x00" +
		strconv.FormatInt(tokens.ExpiresAt, 10)))
	return hex.EncodeToString(sum[:])
}

// syncedLogin is where gr8 records the fingerprint of the copy of login name that
// this host's file and the Secret last agreed on, so a run's sync knows which side
// changed since: between runs only the host's tool refreshes.
func syncedLogin(home, name string) string {
	return filepath.Join(home, ".config", "gr8", "logins", name+".synced")
}

func lastSynced(home, name string) string {
	raw, _ := os.ReadFile(syncedLogin(home, name))
	return strings.TrimSpace(string(raw))
}

func recordSynced(home, name string, tokens LoginTokens) error {
	path := syncedLogin(home, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(tokens.fingerprint()+"\n"), 0o600)
}

// SyncedCopy is the copy host and cluster last agreed on, by the recorded
// fingerprint synced; with none matching, it is unknown and the later expiry wins.
func SyncedCopy(host, cluster LoginTokens, synced string) LoginTokens {
	switch synced {
	case "":
		return LoginTokens{}
	case host.fingerprint():
		return host
	case cluster.fingerprint():
		return cluster
	}
	return LoginTokens{}
}

func (login Login) path(home string) string { return filepath.Join(home, login.File) }

func (login Login) yamlFile() bool {
	extension := strings.ToLower(filepath.Ext(login.File))
	return extension == ".yaml" || extension == ".yml"
}

func (login Login) readFile(home string) (map[string]any, error) {
	raw, err := os.ReadFile(login.path(home))
	if err != nil {
		return nil, err
	}
	var document map[string]any
	if login.yamlFile() {
		err = yaml.Unmarshal(raw, &document)
	} else {
		err = json.Unmarshal(raw, &document)
	}
	if err != nil {
		return nil, fmt.Errorf("~/%s: %w", login.File, err)
	}
	return document, nil
}

// signIn says how to sign in so the login's file holds it.
func (login Login) signIn() string {
	if login.SignIn != "" {
		return "sign in first: " + login.SignIn
	}
	return "log in with the tool first"
}

// HostTokens reads the login's tokens from the tool's own file.
func (login Login) HostTokens(home string) (LoginTokens, error) {
	document, err := login.readFile(home)
	if errors.Is(err, os.ErrNotExist) {
		return LoginTokens{}, fmt.Errorf("there is no ~/%s; %s", login.File, login.signIn())
	}
	if err != nil {
		return LoginTokens{}, err
	}
	var tokens LoginTokens
	if value, ok := sandbox.LookupKey(document, login.AccessToken); ok {
		tokens.AccessToken, _ = value.(string)
	}
	if tokens.AccessToken == "" {
		return LoginTokens{}, fmt.Errorf("~/%s holds no %s; %s", login.File, login.AccessToken, login.signIn())
	}
	if login.RefreshToken != "" {
		if value, ok := sandbox.LookupKey(document, login.RefreshToken); ok {
			tokens.RefreshToken, _ = value.(string)
		}
	}
	if login.ExpiresAt != "" {
		if value, ok := sandbox.LookupKey(document, login.ExpiresAt); ok {
			tokens.ExpiresAt = login.expiryMillis(value)
		}
	}
	return tokens, nil
}

func (login Login) expiryMillis(value any) int64 {
	switch login.ExpiresUnit {
	case "rfc3339":
		text, _ := value.(string)
		if at, err := time.Parse(time.RFC3339, text); err == nil {
			return at.UnixMilli()
		}
		return 0
	case "seconds":
		return numberValue(value) * 1000
	default:
		return numberValue(value)
	}
}

func (login Login) expiryValue(millis int64) any {
	switch login.ExpiresUnit {
	case "rfc3339":
		return time.UnixMilli(millis).UTC().Format(time.RFC3339)
	case "seconds":
		return millis / 1000
	default:
		return millis
	}
}

func numberValue(value any) int64 {
	switch typed := value.(type) {
	case float64:
		return int64(typed)
	case int64:
		return typed
	case string:
		number, _ := strconv.ParseInt(typed, 10, 64)
		return number
	}
	return 0
}

// WriteHostTokens puts tokens into the tool's own file at the login's keys,
// keeping everything else and the file's mode.
func (login Login) WriteHostTokens(home string, tokens LoginTokens) error {
	document, err := login.readFile(home)
	if err != nil {
		return err
	}
	sandbox.SetKey(document, login.AccessToken, tokens.AccessToken)
	if login.RefreshToken != "" && tokens.RefreshToken != "" {
		sandbox.SetKey(document, login.RefreshToken, tokens.RefreshToken)
	}
	if login.ExpiresAt != "" && tokens.ExpiresAt != 0 {
		sandbox.SetKey(document, login.ExpiresAt, login.expiryValue(tokens.ExpiresAt))
	}
	var out []byte
	if login.yamlFile() {
		out, err = yaml.Marshal(document)
	} else {
		out, err = json.MarshalIndent(document, "", "  ")
	}
	if err != nil {
		return err
	}
	if _, err := os.Stat(login.path(home)); err != nil {
		return err
	}
	// The sandbox can write beside the file, so the tokens go to a temporary file
	// that must be new, never through a name it could have planted (podster-jk0f).
	// The directory may be a link: in the sandbox it is a mount, which it can't swap.
	return replaceFile(filepath.Dir(login.path(home)), filepath.Base(login.path(home)), out, true)
}

// PlaceholderArg is what the launcher is given to show the sandbox the login's file
// with stand-ins at its token keys: PATH#key,key.
func (login Login) PlaceholderArg(home string) string {
	keys := []string{login.AccessToken}
	if login.RefreshToken != "" {
		keys = append(keys, login.RefreshToken)
	}
	if login.RefreshedAt != "" {
		keys = append(keys, "@now:"+login.RefreshedAt)
	}
	return login.path(home) + "#" + strings.Join(keys, ",")
}

// LoginRules are the SecurityProfile rules injecting a login's access token from
// its Secret and, with a token endpoint, handling its refresh.
func LoginRules(name string, login Login) []any {
	hosts := func(list []string) []any {
		out := make([]any, len(list))
		for i, host := range list {
			out[i] = host
		}
		return out
	}
	header, template := login.Inject.Header, login.Inject.Template
	if header == "" {
		header = "authorization"
	}
	if template == "" {
		template = "Bearer {{ .Token }}"
	}
	secret := LoginSecretName(name)
	// The refresh rule comes first: rules match in order, and an inject rule for the
	// same host would otherwise take the token request, so the endpoint's new real
	// tokens would reach the client.
	var rules []any
	if login.Refresh != nil {
		rules = append(rules, map[string]any{
			"name": name + "-refresh",
			"match": []any{map[string]any{
				"domains": hosts(login.Refresh.Hosts), "schemes": []any{"https"}, "methods": []any{"POST"},
				"paths": []any{map[string]any{"type": "Prefix", "value": login.Refresh.Path}},
			}},
			"actions": map[string]any{"tokenTransformation": map[string]any{
				"type": "OAuthRefresh", "failStrategy": "Block",
				"credentialRef": map[string]any{"secret": map[string]any{"name": secret}},
			}},
		})
	}
	rules = append(rules, map[string]any{
		"name":  name,
		"match": []any{map[string]any{"domains": hosts(login.Inject.Hosts), "schemes": []any{"https"}}},
		"actions": map[string]any{"tokenTransformation": map[string]any{
			"type": "ApiKey", "failStrategy": "Block",
			"credentialRef": map[string]any{"secret": map[string]any{"name": secret, "key": "accessToken"}},
			"apiKey": map[string]any{
				"targetHeaders": map[string]any{"names": []any{header}},
				"value":         map[string]any{"template": template},
			},
		}},
	})
	return rules
}

// LoginSecurityProfile is the SecurityProfile applying a login to its commands'
// gr8 Pods in namespace.
func LoginSecurityProfile(namespace, name string, login Login) map[string]any {
	commands := make([]any, len(login.Commands))
	for i, command := range login.Commands {
		commands[i] = LabelValue(command)
	}
	return map[string]any{
		"apiVersion": "agents.kruise.io/v1alpha1", "kind": "SecurityProfile",
		"metadata": map[string]any{"name": LoginSecretName(name), "namespace": namespace,
			"labels": map[string]any{LabelManagedBy: "gr8"}},
		"spec": map[string]any{
			"selector": map[string]any{"matchExpressions": []any{map[string]any{
				"key": LabelCommand, "operator": "In", "values": commands}}},
			"rules": LoginRules(name, login),
		},
	}
}

func loginSecret(namespace, name string, tokens LoginTokens) *corev1.Secret {
	data := map[string]string{"accessToken": tokens.AccessToken}
	if tokens.RefreshToken != "" {
		data["refreshToken"] = tokens.RefreshToken
	}
	if tokens.ExpiresAt != 0 {
		data["expiresAt"] = strconv.FormatInt(tokens.ExpiresAt, 10)
	}
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: LoginSecretName(name), Namespace: namespace,
			Labels: map[string]string{LabelManagedBy: "gr8", LabelLogin: name}},
		Type:       corev1.SecretTypeOpaque,
		StringData: data,
	}
}

// LabelLogin marks a login's Secret with the login's name.
const LabelLogin = "gr8s.io/gr8-login"

// clusterTokens reads the tokens a login's Secret holds; found is false without it.
func clusterTokens(ctx context.Context, clientset kubernetes.Interface, namespace, name string) (LoginTokens, *corev1.Secret, bool, error) {
	secret, err := clientset.CoreV1().Secrets(namespace).Get(ctx, LoginSecretName(name), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return LoginTokens{}, nil, false, nil
	}
	if err != nil {
		return LoginTokens{}, nil, false, err
	}
	expires, _ := strconv.ParseInt(string(secret.Data["expiresAt"]), 10, 64)
	return LoginTokens{AccessToken: string(secret.Data["accessToken"]),
		RefreshToken: string(secret.Data["refreshToken"]), ExpiresAt: expires}, secret, true, nil
}

func storeTokens(ctx context.Context, clientset kubernetes.Interface, namespace, name string, tokens LoginTokens) error {
	current, existing, found, err := clusterTokens(ctx, clientset, namespace, name)
	if err != nil {
		return err
	}
	secret := loginSecret(namespace, name, tokens)
	if !found {
		_, err = clientset.CoreV1().Secrets(namespace).Create(ctx, secret, metav1.CreateOptions{})
		return err
	}
	if current == tokens {
		return nil
	}
	// Keep the Secret's metadata (the node's rotation annotation among it).
	existing.Data, existing.StringData = nil, secret.StringData
	_, err = clientset.CoreV1().Secrets(namespace).Update(ctx, existing, metav1.UpdateOptions{})
	return err
}

// legacyClaudeLogin names what `gr8 login claude` used to apply, which a login of
// claude replaces.
var legacyClaudeLogin = struct{ secret, securityProfile, sandboxProfile string }{
	"claude-oauth", "claude-oauth", "claude"}

// StoreLogin copies the login name's tokens into the cluster and applies its
// SecurityProfile: `gr8 --login NAME`.
func StoreLogin(kubeconfig, namespace, name string) error {
	ctx := context.Background()
	_, clientset, err := clients(kubeconfig)
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	logins, err := Logins(home)
	if err != nil {
		return err
	}
	login, ok := logins[name]
	if !ok {
		return fmt.Errorf("no login %q; gr8 knows %s (define others in ~/.config/gr8/logins.yaml)",
			name, strings.Join(LoginNames(logins), ", "))
	}
	tokens, err := login.HostTokens(home)
	if err != nil {
		return err
	}
	if err := ensureNamespace(ctx, clientset, namespace); err != nil {
		return err
	}
	if err := storeTokens(ctx, clientset, namespace, name, tokens); err != nil {
		return fmt.Errorf("storing the login: %w", err)
	}
	if err := recordSynced(home, name, tokens); err != nil {
		return err
	}
	if err := applyObject(ctx, clientset, fmt.Sprintf(securityProfiles, namespace),
		LoginSecretName(name), LoginSecurityProfile(namespace, name, login)); err != nil {
		return fmt.Errorf("the SecurityProfile: %w", err)
	}
	if name == "claude" {
		removeLegacyClaudeLogin(ctx, clientset, namespace)
	}
	return nil
}

// RemoveLogin deletes a login's Secret and SecurityProfile: `gr8 --logout NAME`.
// The tool's own file on the host is left as it is.
func RemoveLogin(kubeconfig, namespace, name string) error {
	ctx := context.Background()
	_, clientset, err := clients(kubeconfig)
	if err != nil {
		return err
	}
	rest := clientset.Discovery().RESTClient()
	err = clientset.CoreV1().Secrets(namespace).Delete(ctx, LoginSecretName(name), metav1.DeleteOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	err = rest.Delete().AbsPath(fmt.Sprintf(securityProfiles, namespace), LoginSecretName(name)).Do(ctx).Error()
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	if name == "claude" {
		removeLegacyClaudeLogin(ctx, clientset, namespace)
	}
	return nil
}

func removeLegacyClaudeLogin(ctx context.Context, clientset kubernetes.Interface, namespace string) {
	rest := clientset.Discovery().RESTClient()
	_ = clientset.CoreV1().Secrets(namespace).Delete(ctx, legacyClaudeLogin.secret, metav1.DeleteOptions{})
	_ = rest.Delete().AbsPath(fmt.Sprintf(securityProfiles, namespace), legacyClaudeLogin.securityProfile).Do(ctx).Error()
	_ = rest.Delete().AbsPath(sandboxProfiles, legacyClaudeLogin.sandboxProfile).Do(ctx).Error()
}

// LoginNames are logins' names, sorted.
func LoginNames(logins map[string]Login) []string {
	names := make([]string, 0, len(logins))
	for name := range logins {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// ListLogins reports each login gr8 knows and whether it is stored: `gr8 --logins`.
func ListLogins(kubeconfig, namespace string) ([]string, error) {
	ctx := context.Background()
	_, clientset, err := clients(kubeconfig)
	if err != nil {
		return nil, err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	logins, err := Logins(home)
	if err != nil {
		return nil, err
	}
	var lines []string
	for _, name := range LoginNames(logins) {
		_, err := clientset.CoreV1().Secrets(namespace).Get(ctx, LoginSecretName(name), metav1.GetOptions{})
		state := "not stored"
		if err == nil {
			state = "stored"
		}
		lines = append(lines, fmt.Sprintf("%-12s %-11s for %s, injected into %s", name, state,
			strings.Join(logins[name].Commands, ", "), strings.Join(logins[name].Inject.Hosts, ", ")))
	}
	return lines, nil
}

// storedLogins are the logins for command whose Secret is in namespace.
func storedLogins(ctx context.Context, clientset kubernetes.Interface, namespace, command string,
	logins map[string]Login) []string {
	var names []string
	for _, name := range LoginNames(logins) {
		if !logins[name].For(command) {
			continue
		}
		if _, err := clientset.CoreV1().Secrets(namespace).Get(ctx, LoginSecretName(name), metav1.GetOptions{}); err == nil {
			names = append(names, name)
		}
	}
	return names
}

// NewerTokens returns the copy the other side should take, else nil: whichever of
// host and cluster changed since last, the copy both last held; when both did, the
// later expiry, the cluster's on a tie (a refresh at the proxy, which retires the
// host's refresh token). Nil when they agree or either is unknown.
func NewerTokens(last, host LoginTokens, hostOK bool, cluster LoginTokens, clusterOK bool) *LoginTokens {
	switch {
	case !hostOK || !clusterOK || host == cluster:
		return nil
	case cluster == last:
		return &host
	case host == last, cluster.ExpiresAt >= host.ExpiresAt:
		return &cluster
	default:
		return &host
	}
}

// syncLogin keeps a login's Secret and the host's file in step until ctx ends, the
// later expiry winning: the host's own tool may refresh the file, and a refresh in
// the sandbox goes through the proxy into the Secret, which retires the file's
// refresh token. It starts from the copy recorded as last agreed on, not from the
// host's file: taking the file as that copy would treat a refresh by the host's tool
// since the last run as no change, and put the Secret's retired tokens over it.
// Best-effort; only a login that refreshes needs it.
func syncLogin(ctx context.Context, clientset kubernetes.Interface, namespace, name string, login Login, home string) {
	if login.Refresh == nil {
		return
	}
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	var last LoginTokens
	if host, err := login.HostTokens(home); err == nil {
		if cluster, _, found, err := clusterTokens(ctx, clientset, namespace, name); err == nil && found {
			last = SyncedCopy(host, cluster, lastSynced(home, name))
		}
	}
	agreed := func(tokens LoginTokens) {
		if tokens != last {
			_ = recordSynced(home, name, tokens)
		}
		last = tokens
	}
	for {
		host, hostErr := login.HostTokens(home)
		cluster, _, found, clusterErr := clusterTokens(ctx, clientset, namespace, name)
		switch next := NewerTokens(last, host, hostErr == nil, cluster, found && clusterErr == nil); {
		case next == nil:
			if hostErr == nil && host == cluster {
				agreed(host)
			}
		case *next == host:
			if storeTokens(ctx, clientset, namespace, name, host) == nil {
				agreed(host)
			}
		default:
			if login.WriteHostTokens(home, *next) == nil {
				agreed(*next)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
