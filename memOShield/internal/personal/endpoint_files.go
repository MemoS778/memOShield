package personal

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// Open nonblocking and verify the opened descriptor so symlink replacement with
// a FIFO/device cannot hang a scan. No file contents leave this function.
func boundedFile(path string, limit int64) ([]byte, os.FileInfo, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("not a regular file: %s", path)
	}
	if before.Size() > limit {
		return nil, nil, fmt.Errorf("file exceeds scan limit: %s", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > limit {
		return nil, nil, fmt.Errorf("file exceeds scan limit: %s", path)
	}
	after, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, nil, fmt.Errorf("file changed during scan: %s", path)
	}
	return data, after, nil
}
func fileObservation(path string) (Observation, error) {
	item := Observation{ID: path, Label: path, Values: map[string]string{}, Reason: "İçerik özeti, izinler veya bağlantı hedefi değişikliği; dosya içeriği saklanmaz.", Severity: "low"}
	info, err := os.Lstat(path)
	if err != nil {
		return item, err
	}
	item.Values["mode"] = info.Mode().String()
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		item.Values["uid"] = strconv.FormatUint(uint64(stat.Uid), 10)
		item.Values["gid"] = strconv.FormatUint(uint64(stat.Gid), 10)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(path)
		if err != nil {
			return item, err
		}
		item.Values["link"] = target
		targetInfo, err := os.Stat(path)
		if os.IsNotExist(err) {
			item.Values["target"] = "missing"
			return item, nil
		}
		if err != nil {
			return item, err
		}
		if !targetInfo.Mode().IsRegular() {
			item.Values["target"] = targetInfo.Mode().Type().String() + " (not traversed/read)"
			return item, nil
		}
	}
	data, opened, err := boundedFile(path, 2<<20)
	if err != nil {
		return item, err
	}
	item.Values["sha256"] = fmt.Sprintf("%x", sha256.Sum256(data))
	item.Values["target_mode"] = opened.Mode().String()
	if stat, ok := opened.Sys().(*syscall.Stat_t); ok {
		item.Values["target_uid"] = strconv.FormatUint(uint64(stat.Uid), 10)
		item.Values["target_gid"] = strconv.FormatUint(uint64(stat.Gid), 10)
	}
	return item, nil
}

// scanPath returns the readable objects of a scope and, separately, the paths
// the current user is not permitted to read. Permission limits are expected for
// root-only files such as /etc/sudoers and are not scan failures; the caller
// keeps previous observations for them. Any other error fails the whole scope.
func scanPath(root string) (items []Observation, denied []string, err error) {
	items = []Observation{}
	if _, err := os.Lstat(root); os.IsNotExist(err) {
		return items, nil, nil
	} else if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return items, []string{root}, nil
		}
		return nil, nil, err
	}
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if errors.Is(walkErr, fs.ErrPermission) {
				denied = append(denied, path)
				if entry != nil && entry.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		if len(items) >= 10000 {
			return fmt.Errorf("scope exceeds 10000 files: %s", root)
		}
		item, err := fileObservation(path)
		if errors.Is(err, fs.ErrPermission) {
			denied = append(denied, path)
			return nil
		}
		if err != nil {
			return err
		}
		items = append(items, item)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return items, denied, nil
}
func endpointPaths() (startup, files []string) {
	home, _ := os.UserHomeDir()
	config := env("XDG_CONFIG_HOME", filepath.Join(home, ".config"))
	data := env("XDG_DATA_HOME", filepath.Join(home, ".local", "share"))
	startup = []string{"/etc/systemd/system", "/etc/systemd/user", "/usr/lib/systemd/system", "/usr/lib/systemd/user", filepath.Join(config, "systemd", "user"), filepath.Join(data, "systemd", "user"), filepath.Join(config, "autostart")}
	for _, dir := range strings.Split(env("XDG_CONFIG_DIRS", "/etc/xdg"), ":") {
		if filepath.IsAbs(dir) {
			startup = append(startup, filepath.Join(dir, "autostart"))
		}
	}
	files = []string{"/etc/passwd", "/etc/group", "/etc/hosts", "/etc/sudoers", "/etc/sudoers.d", "/etc/pam.d", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d"}
	// Deduplicate XDG paths so one scope is scanned only once per cycle.
	seen := map[string]bool{}
	out := []string{}
	for _, path := range startup {
		if !seen[path] {
			seen[path] = true
			out = append(out, path)
		}
	}
	return out, files
}
