package sandbox

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/sys/unix"
)

// view is the command's view of the host, kept by Enter until the command
// exits so it can copy saved files back.
type view struct {
	saved []savedFile
}

// savedFile is a --rw file in a private $HOME. The command gets a copy, so
// it can save it the usual way, beside it and renaming over it; the copy
// goes back to the real file when the command exits.
type savedFile struct {
	path     string // where the command sees it
	dirFD    int    // the real file's directory, held before $HOME is covered
	name     string // the real file's name in it
	original []byte // what it held at start; nil when it didn't exist
	mode     os.FileMode
}

// buildView covers the parts of the host's tree the command must not see
// with the Pod's own: its /proc (not the host's processes), /dev and /sys,
// fresh /run and /tmp (no host sockets), a private $HOME holding only what
// --ro and --rw name, and the Pod's resolv.conf, hosts and hostname, so names
// resolve through the cluster's DNS under policy.
func buildView(hostRoot string, config Config) (*view, error) {
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return nil, fmt.Errorf("making mounts private: %w", err)
	}
	result := &view{}
	// Read each placeholder's real file now: the private $HOME below hides it unless
	// granted, and a login's file needn't be (podster-wv1w.20).
	placeholders := readPlaceholders(hostRoot, config.Placeholders)
	// Hold what the covering mounts below may hide, to bind it back.
	binds, err := holdBinds(hostRoot, config)
	if err != nil {
		return nil, err
	}
	defer func() {
		for _, bind := range binds {
			unix.Close(bind.fd)
		}
	}()
	var caches []heldBind
	if config.PrivateHome() {
		if result.saved, err = holdSavedFiles(hostRoot, config); err != nil {
			result.close()
			return nil, err
		}
		caches = holdCaches(hostRoot, config.Home)
		defer func() {
			for _, cache := range caches {
				unix.Close(cache.fd)
			}
		}()
	}

	for _, path := range []string{"/proc", "/dev", "/sys"} {
		if err := bindOver(path, filepath.Join(hostRoot, path), false); err != nil {
			return nil, err
		}
	}
	tmpfses := []struct{ path, mode string }{{"/run", "0755"}, {"/tmp", "1777"}, {"/var/tmp", "1777"}}
	if config.PrivateHome() {
		tmpfses = append(tmpfses, struct{ path, mode string }{config.Home, "0700"})
	}
	for _, tmpfs := range tmpfses {
		target := filepath.Join(hostRoot, tmpfs.path)
		if !isDir(target) {
			continue
		}
		if err := unix.Mount("tmpfs", target, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "mode="+tmpfs.mode); err != nil {
			return nil, fmt.Errorf("mounting a tmpfs on %s: %w", tmpfs.path, err)
		}
	}
	for _, bind := range binds {
		source := fmt.Sprintf("/proc/self/fd/%d", bind.fd)
		if err := bindOver(source, filepath.Join(hostRoot, bind.path), bind.readOnly); err != nil {
			return nil, err
		}
	}
	for index, cache := range caches {
		if err := overlayCache(hostRoot, index, cache); err != nil {
			fmt.Fprintf(os.Stderr, "gr8: %s starts empty: %v\n", cache.path, err)
		}
	}
	// The runtime directory the sockets were bound into is the caller's alone, as
	// on the host.
	for _, path := range config.Sockets {
		_ = os.Chmod(filepath.Join(hostRoot, filepath.Dir(path)), 0o700)
	}
	for _, file := range result.saved {
		if err := copyIn(filepath.Join(hostRoot, file.path), file); err != nil {
			return nil, err
		}
	}
	if err := trustEgressCA(hostRoot, config.Trust); err != nil {
		return nil, err
	}
	if err := trustEgressSSH(hostRoot, config.Trust); err != nil {
		return nil, err
	}
	// After the binds above: a placeholder file usually lives inside a directory the
	// command may write (~/.claude). It covers the real one in this view only.
	for index, placeholder := range placeholders {
		path := placeholder.path
		standIn, err := StandInFile(path, placeholder.real, placeholder.keys)
		if err != nil {
			return nil, fmt.Errorf("%s is not a credentials file gr8 can read: %w", path, err)
		}
		standInPath := filepath.Join(hostRoot, trustDirectory, fmt.Sprintf("placeholder-%d", index))
		if err := os.MkdirAll(filepath.Dir(standInPath), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(standInPath, standIn, 0o600); err != nil {
			return nil, err
		}
		if err := bindOver(standInPath, filepath.Join(hostRoot, path), false); err != nil {
			return nil, err
		}
	}
	// Last, so a hidden file inside a grant or the working directory stays hidden.
	for _, path := range config.Hide {
		if err := hide(hostRoot, filepath.Join(hostRoot, path)); err != nil {
			return nil, fmt.Errorf("hiding %s: %w", path, err)
		}
	}
	for _, name := range []string{"/etc/resolv.conf", "/etc/hosts", "/etc/hostname"} {
		if _, err := os.Stat(name); err != nil {
			continue
		}
		target, err := ResolveIn(hostRoot, name)
		if err != nil {
			return nil, err
		}
		if err := bindOver(name, target, false); err != nil {
			return nil, err
		}
	}
	return result, nil
}

// hide covers target, a file or a directory, with an empty read-only one, so the
// command reads nothing and a write fails rather than going anywhere.
func hide(hostRoot, target string) error {
	info, err := os.Lstat(target)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if info.IsDir() {
		return unix.Mount("tmpfs", target, "tmpfs", unix.MS_RDONLY|unix.MS_NOSUID|unix.MS_NODEV|unix.MS_NOEXEC, "mode=0555")
	}
	empty := filepath.Join(hostRoot, trustDirectory, "hidden")
	if _, err := os.Stat(empty); err != nil {
		if err := os.MkdirAll(filepath.Dir(empty), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(empty, nil, 0o444); err != nil {
			return err
		}
	}
	return bindOver(empty, target, true)
}

// homeCacheOverlays are the caches in a private home that start from the host's:
// an overlay with the host's cache below, read-only, and a tmpfs above, so a build
// reuses what was downloaded before without writing the host's (podster-xikv).
// What the command adds goes with it.
var homeCacheOverlays = []string{
	".npm", ".cargo/registry", ".cargo/git", "go/pkg/mod", ".cache/go-build", ".cache/pip",
	".cache/uv", ".local/share/pnpm/store", ".m2/repository", ".gradle/caches", ".cache/yarn",
}

// holdCaches opens each of home's caches the host has, before the private home
// covers them.
func holdCaches(hostRoot, home string) []heldBind {
	var held []heldBind
	for _, name := range homeCacheOverlays {
		path := filepath.Join(home, name)
		if !isDir(filepath.Join(hostRoot, path)) {
			continue
		}
		// A real open, not O_PATH: overlayfs won't take a lower layer through an
		// O_PATH descriptor's /proc/self/fd link.
		fd, err := unix.Open(filepath.Join(hostRoot, path), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err == nil {
			held = append(held, heldBind{path, fd, true})
		}
	}
	return held
}

// overlayCache mounts cache over its place in the private home: the host's below,
// a directory in the sandbox's /run above.
func overlayCache(hostRoot string, index int, cache heldBind) error {
	target := filepath.Join(hostRoot, cache.path)
	if err := os.MkdirAll(target, 0o755); err != nil {
		return err
	}
	layer := filepath.Join(hostRoot, trustDirectory, "caches", fmt.Sprint(index))
	upper, work := filepath.Join(layer, "upper"), filepath.Join(layer, "work")
	for _, directory := range []string{upper, work} {
		if err := os.MkdirAll(directory, 0o700); err != nil {
			return err
		}
	}
	options := fmt.Sprintf("lowerdir=/proc/self/fd/%d,upperdir=%s,workdir=%s,userxattr", cache.fd, upper, work)
	return unix.Mount("overlay", target, "overlay", unix.MS_NOSUID|unix.MS_NODEV, options)
}

type heldBind struct {
	path     string
	fd       int
	readOnly bool
}

// holdBinds opens what must be bound back after the covering mounts: the
// working directory, and in a private $HOME the --ro paths and --rw
// directories there. Parents come first, so a child binds over its parent.
type placeholderFile struct {
	path string
	keys []string
	real []byte
}

// readPlaceholders reads the real files config's placeholders (PATH or PATH#keys)
// name; one that can't be read is left out, as there is nothing to stand in for.
// Placeholders for one file become one, standing in for all their keys: each is made
// from the real file, so a second bound over the first would show the first's real
// tokens (podster-umv6.3). A placeholder without keys stands in for every token.
func readPlaceholders(hostRoot string, placeholders []string) []placeholderFile {
	var files []placeholderFile
	seen := map[string]int{}
	for _, placeholder := range placeholders {
		path, keyList, _ := strings.Cut(placeholder, "#")
		var keys []string
		if keyList != "" {
			keys = strings.Split(keyList, ",")
		}
		if index, ok := seen[path]; ok {
			if files[index].keys != nil && keys != nil {
				files[index].keys = append(files[index].keys, keys...)
			} else {
				files[index].keys = nil
			}
			continue
		}
		real, err := os.ReadFile(filepath.Join(hostRoot, path))
		if err != nil {
			continue
		}
		seen[path] = len(files)
		files = append(files, placeholderFile{path: path, real: real, keys: keys})
	}
	return files
}

type protection struct {
	path     string
	readOnly bool
}

// protectedPaths are the binds that keep ProtectedInWorkspace read-only in the
// working directory and each writable grant, including a worktree's shared git
// directory, whose hooks and config it uses (podster-si8g). Paths that don't exist
// are left alone.
func protectedPaths(hostRoot string, config Config) []protection {
	var protections []protection
	roots := append([]string{config.Cwd}, config.ReadWrite...)
	for _, root := range roots {
		if !isDir(filepath.Join(hostRoot, root)) {
			continue
		}
		for _, name := range pinnedInWorkspace {
			if isDir(filepath.Join(hostRoot, root, name)) {
				protections = append(protections, protection{filepath.Join(root, name), false})
			}
		}
		for _, name := range ProtectedInWorkspace {
			protections = append(protections, protection{filepath.Join(root, name), true})
		}
		// A git directory itself, as a worktree's shared one is granted.
		if isFile(filepath.Join(hostRoot, root, "HEAD")) && isDir(filepath.Join(hostRoot, root, "objects")) {
			protections = append(protections, protection{filepath.Join(root, "hooks"), true},
				protection{filepath.Join(root, "config"), true})
		}
		// A worktree's or submodule's .git is a file naming its repository: rewritten,
		// it would name another (podster-1gmg.2).
		if isFile(filepath.Join(hostRoot, root, ".git")) {
			protections = append(protections, protection{filepath.Join(root, ".git"), true})
		}
		// Submodules' repositories, at any depth, run their own hooks and config. Each
		// directory down to them is pinned first, as .git is, so none can be renamed
		// aside and made again without the protection (podster-q9fk).
		for _, git := range []string{filepath.Join(root, ".git"), root} {
			modules := filepath.Join(git, "modules")
			repositories := submoduleRepositories(hostRoot, modules)
			pinned := map[string]bool{}
			for _, module := range repositories {
				for _, directory := range directoriesDown(modules, module) {
					if !pinned[directory] {
						pinned[directory] = true
						protections = append(protections, protection{directory, false})
					}
				}
			}
			for _, module := range repositories {
				protections = append(protections, protection{filepath.Join(module, "hooks"), true},
					protection{filepath.Join(module, "config"), true})
			}
		}
	}
	if !config.PrivateHome() && config.Home != "" && config.Home != "/" {
		for _, name := range protectedInSharedHome {
			protections = append(protections, protection{filepath.Join(config.Home, name), true})
		}
	}
	return protections
}

// directoriesDown are top and each directory below it on the way to path, which is
// under top, parents first.
func directoriesDown(top, path string) []string {
	directories := []string{top}
	relative, err := filepath.Rel(top, path)
	if err != nil || relative == "." {
		return directories
	}
	for _, name := range strings.Split(relative, string(filepath.Separator)) {
		top = filepath.Join(top, name)
		directories = append(directories, top)
	}
	return directories
}

// submoduleRepositories are the git directories under modules, a .git/modules,
// and those nested in their own modules directories. A submodule's name may hold
// slashes, so a directory that isn't a repository is searched too; a repository's
// objects and refs aren't.
func submoduleRepositories(hostRoot, modules string) []string {
	entries, err := os.ReadDir(filepath.Join(hostRoot, modules))
	if err != nil {
		return nil
	}
	var found []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		path := filepath.Join(modules, entry.Name())
		if isFile(filepath.Join(hostRoot, path, "HEAD")) && isDir(filepath.Join(hostRoot, path, "objects")) {
			found = append(found, path)
			found = append(found, submoduleRepositories(hostRoot, filepath.Join(path, "modules"))...)
		} else {
			found = append(found, submoduleRepositories(hostRoot, path)...)
		}
	}
	return found
}

func holdBinds(hostRoot string, config Config) ([]heldBind, error) {
	type wanted struct {
		path     string
		readOnly bool
		required bool
	}
	wants := []wanted{{config.Cwd, false, true}}
	if config.PrivateHome() {
		for _, path := range config.ReadOnly {
			if within(path, config.Home) {
				wants = append(wants, wanted{path, true, false})
			}
		}
		for _, path := range config.ReadWrite {
			if within(path, config.Home) && isDir(filepath.Join(hostRoot, path)) {
				wants = append(wants, wanted{path, false, false})
			}
		}
	}
	for _, protect := range protectedPaths(hostRoot, config) {
		wants = append(wants, wanted{protect.path, protect.readOnly, false})
	}
	// The display and audio sockets live in /run, which the sandbox gets fresh.
	for _, path := range config.Sockets {
		wants = append(wants, wanted{path, false, false})
	}
	// So does the node's signing agent; without it, nothing signs.
	if config.Agent != "" {
		wants = append(wants, wanted{config.Agent, false, false})
	}
	sort.SliceStable(wants, func(i, j int) bool { return len(wants[i].path) < len(wants[j].path) })
	var binds []heldBind
	for _, want := range wants {
		fd, err := unix.Open(filepath.Join(hostRoot, want.path), unix.O_PATH|unix.O_CLOEXEC, 0)
		// ENOTDIR is missing too: a .codex/rules where .codex is a file, or .git/hooks
		// where a worktree's .git is.
		if err != nil && !want.required && (errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR)) {
			continue
		}
		if err != nil {
			for _, bind := range binds {
				unix.Close(bind.fd)
			}
			return nil, fmt.Errorf("%s: %w", want.path, err)
		}
		binds = append(binds, heldBind{want.path, fd, want.readOnly})
	}
	return binds, nil
}

// holdSavedFiles reads the --rw files in $HOME and holds their real
// directories, following a symbolic link to where the file really lives.
func holdSavedFiles(hostRoot string, config Config) ([]savedFile, error) {
	var saved []savedFile
	for _, path := range config.ReadWrite {
		real := filepath.Join(hostRoot, path)
		if !within(path, config.Home) || isDir(real) {
			continue
		}
		resolved, err := ResolveIn(hostRoot, path)
		if err != nil {
			return saved, err
		}
		dirFD, err := unix.Open(filepath.Dir(resolved), unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			return saved, fmt.Errorf("the directory of %s: %w", path, err)
		}
		file := savedFile{path: path, dirFD: dirFD, name: filepath.Base(resolved), mode: 0o600}
		file.original, file.mode, err = readAt(dirFD, file.name)
		if err != nil && !errors.Is(err, unix.ENOENT) {
			unix.Close(dirFD)
			return saved, fmt.Errorf("%s: %w", path, err)
		}
		if file.mode == 0 {
			file.mode = 0o600
		}
		saved = append(saved, file)
	}
	return saved, nil
}

// copyIn writes file's starting contents where the command will see it.
func copyIn(target string, file savedFile) error {
	if file.original == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	return os.WriteFile(target, file.original, file.mode)
}

// saveBack copies each saved file the command changed to the real file,
// unless the real file changed meanwhile too: then the command's version is
// not saved, rather than lose the other change.
func (v *view) saveBack() []error {
	var problems []error
	for _, file := range v.saved {
		current, err := readRegular(file.path)
		if errors.Is(err, unix.ENOENT) {
			continue // removed in the sandbox: leave the real file alone
		} else if err != nil {
			problems = append(problems, fmt.Errorf("not saving %s: %w", file.path, err))
			continue
		}
		var kept *keptHostKeys
		if err := saveFile(file.dirFD, file.name, file.original, current, file.mode); errors.As(err, &kept) {
			problems = append(problems, fmt.Errorf("%s: %w", file.path, err))
		} else if err != nil {
			problems = append(problems, fmt.Errorf("not saving %s: %w", file.path, err))
		}
	}
	return problems
}

func (v *view) close() {
	for _, file := range v.saved {
		unix.Close(file.dirFD)
	}
	v.saved = nil
}

// errChangedMeanwhile says the real file changed while the command ran.
var errChangedMeanwhile = errors.New("it changed outside the sandbox meanwhile")

// saveFile replaces name in dirFD with current, atomically, if current
// differs from original and the real file still holds original. When the real
// file changed too, a JSON object is merged (mergeJSON); anything else is left.
func saveFile(dirFD int, name string, original, current []byte, mode os.FileMode) error {
	current, withheld := withholdCommandKeys(name, original, current)
	kept := &keptHostKeys{withheld: withheld}
	if original != nil && bytes.Equal(original, current) {
		return kept.orNil()
	}
	real, _, err := readAt(dirFD, name)
	if err != nil && !errors.Is(err, unix.ENOENT) {
		return err
	}
	if !bytes.Equal(real, original) || (real == nil) != (original == nil) {
		merged, conflicts, ok := mergeJSON(original, current, real)
		if !ok {
			return errChangedMeanwhile
		}
		current = merged
		kept.keys = conflicts
	}
	temporary := fmt.Sprintf(".%s.gr8-%d", name, os.Getpid())
	fd, err := unix.Openat(dirFD, temporary,
		unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode.Perm()))
	if err != nil {
		return err
	}
	out := os.NewFile(uintptr(fd), temporary)
	_, err = out.Write(current)
	if err == nil {
		err = out.Sync()
	}
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = unix.Renameat(dirFD, temporary, dirFD, name)
	}
	if err != nil {
		_ = unix.Unlinkat(dirFD, temporary, 0)
		return err
	}
	return kept.orNil()
}

// readAt reads name in dirFD, not following a symbolic link, and returns
// its contents (never nil for an existing file) and permissions.
func readAt(dirFD int, name string) ([]byte, os.FileMode, error) {
	fd, err := unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, err
	}
	return readOpen(os.NewFile(uintptr(fd), name))
}

// readRegular reads path if it is a regular file, not following a symbolic
// link: the command may have replaced a saved file with a link to a secret.
func readRegular(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	contents, _, err := readOpen(os.NewFile(uintptr(fd), path))
	return contents, err
}

func readOpen(file *os.File) ([]byte, os.FileMode, error) {
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, 0, err
	}
	if !info.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("%s is not a regular file", file.Name())
	}
	contents, err := io.ReadAll(file)
	if contents == nil {
		contents = []byte{}
	}
	return contents, info.Mode().Perm(), err
}

// bindOver bind-mounts source over target, creating target (as a directory
// or an empty file, like source) when it is missing.
func bindOver(source, target string, readOnly bool) error {
	info, err := os.Stat(source)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(target); os.IsNotExist(err) {
		if info.IsDir() {
			err = os.MkdirAll(target, 0o755)
		} else if err = os.MkdirAll(filepath.Dir(target), 0o755); err == nil {
			err = os.WriteFile(target, nil, 0o644)
		}
		if err != nil {
			return fmt.Errorf("creating %s to mount over: %w", target, err)
		}
	}
	if err := unix.Mount(source, target, "", unix.MS_BIND|unix.MS_REC, ""); err != nil {
		return fmt.Errorf("mounting %s over %s: %w", source, target, err)
	}
	if readOnly {
		return remountReadOnly(target)
	}
	return nil
}

// remountReadOnly makes the bind at target read-only. In a user namespace a
// remount must keep the flags the mount came with, so they are read first.
func remountReadOnly(target string) error {
	var stat unix.Statfs_t
	if err := unix.Statfs(target, &stat); err != nil {
		return err
	}
	flags := uintptr(unix.MS_REMOUNT | unix.MS_BIND | unix.MS_RDONLY)
	for _, kept := range []struct{ statfs, mount uintptr }{
		{unix.ST_NOSUID, unix.MS_NOSUID}, {unix.ST_NODEV, unix.MS_NODEV},
		{unix.ST_NOEXEC, unix.MS_NOEXEC}, {unix.ST_NOATIME, unix.MS_NOATIME},
		{unix.ST_NODIRATIME, unix.MS_NODIRATIME}, {unix.ST_RELATIME, unix.MS_RELATIME},
	} {
		if uintptr(stat.Flags)&kept.statfs != 0 {
			flags |= kept.mount
		}
	}
	if err := unix.Mount("", target, "", flags, ""); err != nil {
		return fmt.Errorf("making %s read-only: %w", target, err)
	}
	return nil
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func isFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

// The sandbox's CA bundles, in its private /run.
const (
	trustDirectory = "/run/gr8"
	trustBundle    = trustDirectory + "/ca-bundle.pem"
	trustEgress    = trustDirectory + "/egress-ca.pem"
)

// EgressCA is the egress CA's certificate as the sandbox sees it.
const EgressCA = trustEgress

// systemCABundles are where distributions keep the PEM bundle TLS clients read by default.
var systemCABundles = []string{
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

// trustEgressCA makes the sandbox trust the node egress proxy's certificates
// (podster-wv1w.5): the host's system roots plus the egress CA at TRUST become the
// sandbox's bundle, mounted over the host's default bundle paths so a client that
// reads the defaults trusts it too. Without a CA (no injection on this cluster) it
// does nothing.
func trustEgressCA(hostRoot, trust string) error {
	targets, err := writeTrustBundle(hostRoot, trust)
	if err != nil {
		return err
	}
	for _, target := range targets {
		if err := bindOver(filepath.Join(hostRoot, trustBundle), target, false); err != nil {
			return err
		}
	}
	if len(targets) > 0 {
		return trustEgressAnchor(hostRoot)
	}
	return nil
}

// p11-kit's trust module, which on Fedora and its kin is NSS's built-in roots
// (Firefox, Chrome, anything using NSS), reads anchor certificates from this
// directory, not the bundles above.
const p11KitAnchors = "/etc/pki/ca-trust/source/anchors"

// trustEgressAnchor shows the sandbox p11KitAnchors with the egress CA among the
// host's own anchors, so NSS clients trust the proxy too. A host without the
// directory is left as it is.
func trustEgressAnchor(hostRoot string) error {
	anchors, err := ResolveIn(hostRoot, p11KitAnchors)
	if err != nil || !isDir(anchors) {
		return nil
	}
	directory := filepath.Join(hostRoot, trustDirectory, "anchors")
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	entries, _ := os.ReadDir(anchors)
	for _, entry := range entries {
		if contents, err := os.ReadFile(filepath.Join(anchors, entry.Name())); err == nil {
			_ = os.WriteFile(filepath.Join(directory, entry.Name()), contents, 0o644)
		}
	}
	egress, err := os.ReadFile(filepath.Join(hostRoot, trustEgress))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(directory, "gr8s-egress-ca.pem"), egress, 0o644); err != nil {
		return err
	}
	return bindOver(directory, anchors, true)
}

// writeTrustBundle writes the sandbox's bundles under hostRoot's /run and returns the
// host's default bundle paths (resolved under hostRoot) to cover with them.
func writeTrustBundle(hostRoot, trust string) ([]string, error) {
	if trust == "" {
		return nil, nil
	}
	egress, err := os.ReadFile(trust)
	if err != nil || len(bytes.TrimSpace(egress)) == 0 {
		return nil, nil
	}
	var system []byte
	var targets []string
	for _, path := range systemCABundles {
		target, err := ResolveIn(hostRoot, path)
		if err != nil {
			continue
		}
		if contents, err := os.ReadFile(target); err == nil {
			if system == nil {
				system = contents
			}
			if !containsString(targets, target) {
				targets = append(targets, target)
			}
		}
	}
	directory := filepath.Join(hostRoot, trustDirectory)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return nil, err
	}
	combined := append(append(append([]byte{}, system...), '\n'), egress...)
	if err := os.WriteFile(filepath.Join(hostRoot, trustBundle), combined, 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(hostRoot, trustEgress), egress, 0o644); err != nil {
		return nil, err
	}
	return targets, nil
}

// The sandbox's ssh trust, in its private /run (podster-wv1w.31).
const (
	sshKnownHosts = trustDirectory + "/ssh_known_hosts"
	sshConfigDir  = "/etc/ssh/ssh_config.d"
)

// trustEgressSSH makes the sandbox's ssh trust the node egress proxy's SSH bastion,
// whose host certificates the egress CA at TRUST signs: a known_hosts naming the CA
// as an @cert-authority for every host, added to ssh's global known_hosts files by a
// 00-gr8.conf in a copy of the host's ssh_config.d, which covers the real one. The
// copy holds the host's own .conf files too, and the defaults stay in the list, so
// nothing else changes. A host without ssh_config.d, or without a CA, is left as it
// is.
func trustEgressSSH(hostRoot, trust string) error {
	if trust == "" {
		return nil
	}
	pemBytes, err := os.ReadFile(trust)
	if err != nil {
		return nil
	}
	line, err := sshCertAuthorityLine(pemBytes)
	if err != nil {
		return nil
	}
	configDir, err := ResolveIn(hostRoot, sshConfigDir)
	if err != nil || !isDir(configDir) {
		return nil
	}
	if err := os.WriteFile(filepath.Join(hostRoot, sshKnownHosts), []byte(line+"\n"), 0o644); err != nil {
		return err
	}
	directory := filepath.Join(hostRoot, trustDirectory, "ssh_config.d")
	included, err := copySSHConfig(hostRoot, configDir, directory)
	if err != nil {
		return err
	}
	// First, so it is the value ssh takes; the defaults stay in the list.
	conf := "# gr8: trust the egress proxy's SSH bastion (podster-wv1w.31)\n" +
		"GlobalKnownHostsFile /etc/ssh/ssh_known_hosts /etc/ssh/ssh_known_hosts2 " + sshKnownHosts + "\n"
	if err := os.WriteFile(filepath.Join(directory, "00-gr8.conf"), []byte(conf), 0o644); err != nil {
		return err
	}
	if err := bindOver(directory, configDir, true); err != nil {
		return err
	}
	for _, file := range included {
		if err := bindOver(file.copy, file.target, true); err != nil {
			return err
		}
	}
	return nil
}

// An sshInclude is a copy of a file the ssh config Includes, to bind over it.
type sshInclude struct{ copy, target string }

// copySSHConfig copies configDir's .conf files into directory, following their links
// as if hostRoot were /, and copies beside it every file they Include, and those
// Include, that configDir doesn't hold. The copies are the caller's: in the sandbox's
// user namespace the host's root owns nothing, and ssh refuses an Included file root
// doesn't own (podster-wv1w.26). It returns the Included copies, each with the file it
// is to cover.
func copySSHConfig(hostRoot, configDir, directory string) ([]sshInclude, error) {
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return nil, err
	}
	var pending [][]byte
	entries, _ := os.ReadDir(configDir)
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".conf") {
			continue
		}
		path, err := ResolveIn(hostRoot, strings.TrimPrefix(filepath.Join(configDir, entry.Name()), hostRoot))
		if err != nil || !isFile(path) {
			continue
		}
		if contents, err := os.ReadFile(path); err == nil {
			_ = os.WriteFile(filepath.Join(directory, entry.Name()), contents, 0o644)
			pending = append(pending, contents)
		}
	}
	includes := filepath.Join(filepath.Dir(directory), "ssh_include")
	var included []sshInclude
	seen := map[string]bool{}
	for len(pending) > 0 {
		contents := pending[0]
		pending = pending[1:]
		for _, pattern := range sshIncludes(contents) {
			matches, _ := filepath.Glob(filepath.Join(hostRoot, pattern))
			for _, match := range matches {
				path, err := ResolveIn(hostRoot, strings.TrimPrefix(match, hostRoot))
				if err != nil || seen[path] || within(path, configDir) || !isFile(path) {
					continue
				}
				seen[path] = true
				contents, err := os.ReadFile(path)
				if err != nil {
					continue
				}
				if err := os.MkdirAll(includes, 0o755); err != nil {
					return nil, err
				}
				copied := filepath.Join(includes, fmt.Sprint(len(included)))
				if err := os.WriteFile(copied, contents, 0o644); err != nil {
					return nil, err
				}
				included = append(included, sshInclude{copy: copied, target: path})
				pending = append(pending, contents)
			}
		}
	}
	return included, nil
}

// sshIncludes is the paths and patterns the Include lines of an ssh config name, a
// relative one under /etc/ssh, as for the system's config.
func sshIncludes(contents []byte) []string {
	var paths []string
	for _, line := range strings.Split(string(contents), "\n") {
		// The keyword ends at whitespace or an =.
		line = strings.TrimSpace(line)
		end := strings.IndexAny(line, " \t=")
		if end < 0 || !strings.EqualFold(line[:end], "Include") {
			continue
		}
		for _, path := range strings.Fields(strings.TrimLeft(line[end:], " \t=")) {
			path = strings.Trim(path, `"`)
			if !filepath.IsAbs(path) {
				path = filepath.Join("/etc/ssh", path)
			}
			paths = append(paths, path)
		}
	}
	return paths
}

// sshCertAuthorityLine is the known_hosts line trusting the ECDSA P-256 CA whose
// certificate pemBytes holds to certify any host.
func sshCertAuthorityLine(pemBytes []byte) (string, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return "", errors.New("no PEM certificate")
	}
	certificate, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	key, ok := certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return "", errors.New("the CA's key is not ECDSA P-256")
	}
	point, err := key.ECDH()
	if err != nil {
		return "", err
	}
	var wire []byte
	for _, field := range [][]byte{[]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), point.Bytes()} {
		wire = binary.BigEndian.AppendUint32(wire, uint32(len(field)))
		wire = append(wire, field...)
	}
	return "@cert-authority * ecdsa-sha2-nistp256 " + base64.StdEncoding.EncodeToString(wire) + " gr8s egress CA", nil
}

// trustEnv is the environment telling TLS clients where the sandbox's bundle is, once
// trustEgressCA has written it.
func trustEnv() []string {
	if _, err := os.Stat(trustBundle); err != nil {
		return nil
	}
	return []string{
		"SSL_CERT_FILE=" + trustBundle, "REQUESTS_CA_BUNDLE=" + trustBundle,
		"CURL_CA_BUNDLE=" + trustBundle, "GIT_SSL_CAINFO=" + trustBundle,
		"NODE_EXTRA_CA_CERTS=" + trustEgress,
	}
}

func containsString(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}
