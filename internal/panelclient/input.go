package panelclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
)

// ReadBodyFile applies the same local credential-file policy to CLI and TUI
// request files. Stdin and inline form input are handled by their callers.
func (a Action) ReadBodyFile(path string, limit int64) ([]byte, error) {
	private := a.ID == "setup.initialize" || a.ID == "passkeys.delete"
	return readInputFile(path, limit, private)
}

func readInputFile(path string, limit int64, private bool) ([]byte, error) {
	data, err := readRegularInput(path, limit, private)
	var pathErr *os.PathError
	if private && errors.As(err, &pathErr) {
		switch {
		case errors.Is(err, os.ErrNotExist):
			return nil, errors.New("password file does not exist")
		case errors.Is(err, os.ErrPermission):
			return nil, errors.New("permission denied reading password file")
		default:
			return nil, errors.New("cannot read password file")
		}
	}
	return data, err
}

func readRegularInput(path string, limit int64, private bool) ([]byte, error) {
	// Nonblocking open permits checking the opened descriptor even for a FIFO.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 G703 -- caller-selected local input; validate the opened descriptor.
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("input must be a regular file")
	}
	if private {
		stat, ok := info.Sys().(*syscall.Stat_t)
		mode := info.Mode().Perm()
		if !ok || uint64(stat.Uid) != uint64(os.Geteuid()) || (mode != 0400 && mode != 0600) { // #nosec G115 -- effective uid from the OS.
			return nil, errors.New("password file must belong to the current user and have mode 0400 or 0600")
		}
	}
	return readLimited(f, limit)
}

func applyMode(raw string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(raw)); mode {
	case "":
		return "save", nil
	case "save", "reload", "restart":
		return mode, nil
	default:
		return "", invalid("apply must be save, reload or restart")
	}
}

// The server historically treats an omitted or blank apply value as restart.
// Always send one canonical key, including for case-insensitive JSON aliases.
func configSaveBody(body json.RawMessage) (json.RawMessage, error) {
	var update map[string]json.RawMessage
	if err := json.Unmarshal(body, &update); err != nil || update == nil {
		return nil, invalid("expected a config update")
	}
	var mode string
	found := false
	for k, v := range update {
		if !strings.EqualFold(k, "apply") {
			continue
		}
		if found || string(v) == "null" || json.Unmarshal(v, &mode) != nil {
			return nil, invalid("expected one string apply mode")
		}
		found = true
		delete(update, k)
	}
	mode, err := applyMode(mode)
	if err != nil {
		return nil, err
	}
	update["apply"] = json.RawMessage(fmt.Sprintf("%q", mode))
	return json.Marshal(update)
}
