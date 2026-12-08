package mcp

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kontsevoye/boxctl/internal/panelclient"
)

var archiveID = regexp.MustCompile(`^[A-Z2-7]{26,64}$`)

func backupTool(ctx context.Context, client runner, action panelclient.Action, args map[string]json.RawMessage, dir string) *sdk.CallToolResult {
	root, err := openBackupDirectory(dir)
	if err != nil {
		return result(nil, err)
	}
	defer root.Close()
	if action.ID == "backups.import" {
		var id string
		if err := json.Unmarshal(args["archiveId"], &id); err != nil || !archiveID.MatchString(id) {
			return result(nil, errors.New("invalid archive ID"))
		}
		data, err := readArchive(root, id)
		if err != nil {
			return result(nil, err)
		}
		dataJSON, err := client.Run(ctx, action.ID, panelclient.Input{Confirm: string(args["confirm"]) == "true", Params: map[string]string{"filename": id + ".tar.gz"}, Binary: data})
		return result(dataJSON, err)
	}
	in, err := makeInput(action, args)
	if err != nil {
		return result(nil, err)
	}
	payload, err := client.Run(ctx, action.ID, in)
	if err != nil {
		return result(nil, err)
	}
	var data []byte
	if err := json.Unmarshal(payload, &data); err != nil || len(data) == 0 || len(data) > panelclient.MaxBackup {
		return result(nil, errors.New("panel returned an invalid backup archive"))
	}
	id := rand.Text()
	file, err := root.OpenFile(id+".tar.gz", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return result(nil, errors.New("cannot create private backup archive"))
	}
	_, writeErr := file.Write(data)
	if err := errors.Join(writeErr, file.Close()); err != nil {
		_ = root.Remove(id + ".tar.gz")
		return result(nil, errors.New("could not finish writing backup archive"))
	}
	meta, err := json.Marshal(struct {
		ID    string `json:"archiveId"`
		Bytes int    `json:"bytes"`
	}{id, len(data)})
	return result(meta, err)
}

func openBackupDirectory(dir string) (*os.Root, error) {
	if !filepath.IsAbs(dir) {
		return nil, errors.New("configure BOXCTL_BACKUP_DIR as an absolute private directory on the MCP host")
	}
	info, err := os.Lstat(dir) // #nosec G703 -- host-configured directory, independent of MCP arguments.
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("BOXCTL_BACKUP_DIR must be a private directory (0700)")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.New("cannot open private backup directory")
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) {
		_ = root.Close()
		return nil, errors.New("backup directory changed while opening")
	}
	return root, nil
}

func readArchive(root *os.Root, id string) ([]byte, error) {
	path := id + ".tar.gz"
	// os.Root resolves relative in-root symlinks itself. Inspect the named
	// entry first and verify its identity again on the opened descriptor.
	entry, err := root.Lstat(path)
	if err != nil || !entry.Mode().IsRegular() {
		return nil, errors.New("expected a regular backup archive")
	}
	f, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errors.New("cannot open private backup archive")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(entry, info) || info.Mode().Perm()&0077 != 0 || info.Size() == 0 || info.Size() > panelclient.MaxBackup {
		return nil, errors.New("expected a private nonempty regular backup file of at most 32 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, panelclient.MaxBackup+1))
	if err != nil || int64(len(data)) != info.Size() {
		return nil, errors.New("could not read complete backup archive")
	}
	return data, nil
}
