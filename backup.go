package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"filippo.io/age"
)

// An archive is named <prefix><UTC time in tsLayout>.tar.gz.age.
const (
	prefix   = "BCDR_1PW_"
	tsLayout = "20060102_150405"
)

// IDs go into op arguments and archive paths, so they must be plain.
var idRE = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)

// vaultStat is one vault in the manifest. ID and Name are read from op's vault JSON.
type vaultStat struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Items       int    `json:"items"`
	Documents   int    `json:"documents"`
	Attachments int    `json:"attachments"`
	Failures    int    `json:"failures"`
}

// manifest is manifest.json, the last entry of each archive.
type manifest struct {
	FormatVersion int         `json:"formatVersion"`
	Timestamp     string      `json:"timestamp"`
	OpVersion     string      `json:"opVersion"`
	Items         int         `json:"items"`
	Documents     int         `json:"documents"`
	Attachments   int         `json:"attachments"`
	Failures      int         `json:"failures"`
	Vaults        []vaultStat `json:"vaults"`
}

// item holds the fields this program needs from op's item JSON.
type item struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Files    []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"files"`
}

// op runs the 1Password CLI and returns its stdout.
func op(ctx context.Context, args ...string) ([]byte, error) {
	// One call that hangs must not hang the backup for ever.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "op", args...)
	// Archived items are still data: op leaves them out unless this is set.
	cmd.Env = append(os.Environ(), "OP_INCLUDE_ARCHIVE=true")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		// Only the command name: later arguments hold IDs and paths.
		return nil, fmt.Errorf("op %s: %w: %s", args[0], err, msg)
	}
	return out, nil
}

// add writes one file to the archive.
func add(tw *tar.Writer, name string, data []byte) error {
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), ModTime: time.Now()}); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// cleanName makes a title or file name safe as one path element.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r < 32 {
			return '_'
		}
		return r
	}, s)
	if s == "" || s == "." || s == ".." {
		return "file"
	}
	return s
}

// listVaults returns each vault the token can read, and op's JSON for each.
func listVaults(ctx context.Context) ([]vaultStat, []json.RawMessage, error) {
	out, err := op(ctx, "vault", "list", "--format", "json")
	if err != nil {
		return nil, nil, err
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(out, &raws); err != nil {
		return nil, nil, fmt.Errorf("vault list: %w", err)
	}
	if len(raws) == 0 {
		return nil, nil, errors.New("no vaults accessible: check the service account's vault access")
	}
	vaults := make([]vaultStat, len(raws))
	for i, raw := range raws {
		if err := json.Unmarshal(raw, &vaults[i]); err != nil || !idRE.MatchString(vaults[i].ID) {
			return nil, nil, errors.New("vault list: unexpected entry")
		}
	}
	return vaults, raws, nil
}

// check tests the configuration without a backup: the backup folder, the
// token and the vault access. It is the only place that logs vault names,
// so that the operator can compare them with the vaults of the account.
func check(ctx context.Context, cfg config) error {
	f, err := os.CreateTemp(cfg.Dir, ".check-*")
	if err != nil {
		return fmt.Errorf("backup folder is not writable: %w", err)
	}
	f.Close()
	os.Remove(f.Name())

	vaults, _, err := listVaults(ctx)
	if err != nil {
		return err
	}
	for _, v := range vaults {
		slog.Info("vault readable", "vault", v.ID, "name", v.Name)
	}
	slog.Info("check passed: a vault that is not in this list is NOT backed up", "vaults", len(vaults))
	return nil
}

// export writes every vault, item, document and attachment to tw.
// A returned error means no usable backup. A failed vault, item or file
// is counted in the manifest and the export continues.
func export(ctx context.Context, tw *tar.Writer) (manifest, error) {
	m := manifest{FormatVersion: 1, Timestamp: time.Now().UTC().Format(time.RFC3339)}
	if v, err := op(ctx, "--version"); err == nil {
		m.OpVersion = strings.TrimSpace(string(v))
	}

	vaults, raws, err := listVaults(ctx)
	if err != nil {
		return m, err
	}

	for i, st := range vaults {
		raw := raws[i]
		fail := func(what, itemID string, err error) {
			st.Failures++
			slog.Error(what, "vault", st.ID, "item", itemID, "error", err.Error())
		}
		dir := "vaults/" + st.ID + "/"

		if err := add(tw, dir+"vault.json", raw); err != nil {
			return m, err
		}
		out, err := op(ctx, "item", "list", "--vault", st.ID, "--format", "json")
		var items []item
		if err == nil {
			err = json.Unmarshal(out, &items)
		}
		if err != nil {
			fail("item list failed", "", err)
		}

		for _, it := range items {
			if err := ctx.Err(); err != nil {
				return m, err
			}
			if !idRE.MatchString(it.ID) {
				fail("item skipped", "", errors.New("unexpected item id"))
				continue
			}
			full, err := op(ctx, "item", "get", it.ID, "--vault", st.ID, "--format", "json")
			if err != nil {
				fail("item get failed", it.ID, err)
				continue
			}
			if err := add(tw, dir+"items/"+it.ID+".json", full); err != nil {
				return m, err
			}
			st.Items++

			// shortcut: each file is held in memory once, stream it if vaults hold very large files.
			if it.Category == "DOCUMENT" {
				// shortcut: extra files attached to a DOCUMENT item are not exported, add them if such items exist.
				data, err := op(ctx, "document", "get", it.ID, "--vault", st.ID)
				if err != nil {
					fail("document get failed", it.ID, err)
					continue
				}
				if err := add(tw, dir+"documents/"+it.ID+"/"+cleanName(it.Title), data); err != nil {
					return m, err
				}
				st.Documents++
				continue
			}

			var detail item
			if err := json.Unmarshal(full, &detail); err != nil {
				fail("item parse failed", it.ID, err)
				continue
			}
			for _, f := range detail.Files {
				if !idRE.MatchString(f.ID) {
					fail("attachment skipped", it.ID, errors.New("unexpected file id"))
					continue
				}
				data, err := op(ctx, "read", "--no-newline", "op://"+st.ID+"/"+it.ID+"/"+f.ID)
				if err != nil {
					fail("attachment read failed", it.ID, err)
					continue
				}
				// The file id in the path keeps two attachments with the same name apart.
				if err := add(tw, dir+"attachments/"+it.ID+"/"+f.ID+"/"+cleanName(f.Name), data); err != nil {
					return m, err
				}
				st.Attachments++
			}
		}

		slog.Info("vault exported", "vault", st.ID, "items", st.Items, "documents", st.Documents,
			"attachments", st.Attachments, "failures", st.Failures)
		m.Vaults = append(m.Vaults, st)
		m.Items += st.Items
		m.Documents += st.Documents
		m.Attachments += st.Attachments
		m.Failures += st.Failures
	}

	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return m, err
	}
	return m, add(tw, "manifest.json", b)
}

// run writes one archive to cfg.Dir and returns the number of export failures.
// The plaintext exists only in memory: export -> tar -> gzip -> age -> file.
func run(ctx context.Context, cfg config) (failures int, err error) {
	final := filepath.Join(cfg.Dir, prefix+time.Now().UTC().Format(tsLayout)+".tar.gz.age")
	partial := final + ".partial"

	// O_EXCL also stops a second run that starts in the same second.
	f, err := os.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	// A failed run leaves no file that looks like a backup. No-op after the rename.
	defer os.Remove(partial)
	defer f.Close()

	aw, err := age.Encrypt(f, cfg.Recipients...)
	if err != nil {
		return 0, err
	}
	gz := gzip.NewWriter(aw)
	tw := tar.NewWriter(gz)

	m, err := export(ctx, tw)
	if err != nil {
		return 0, err
	}
	for _, c := range []io.Closer{tw, gz, aw} {
		if err := c.Close(); err != nil {
			return 0, err
		}
	}
	if err := f.Sync(); err != nil {
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	if err := os.Rename(partial, final); err != nil {
		return 0, err
	}
	slog.Info("archive written", "file", final, "vaults", len(m.Vaults), "items", m.Items,
		"documents", m.Documents, "attachments", m.Attachments, "failures", m.Failures)

	// An incomplete run must not remove the last complete backup.
	if m.Failures == 0 {
		prune(cfg)
	}
	return m.Failures, nil
}

// prune removes archives, and leftover partial files, older than the retention window.
// The age comes from the timestamp in the file name, not from the file system.
func prune(cfg config) {
	cutoff := time.Now().UTC().AddDate(0, 0, -cfg.Retention)
	names, _ := filepath.Glob(filepath.Join(cfg.Dir, prefix+"*"))
	for _, n := range names {
		base := filepath.Base(n)
		if len(base) < len(prefix)+len(tsLayout) {
			continue
		}
		t, err := time.Parse(tsLayout, base[len(prefix):len(prefix)+len(tsLayout)])
		if err != nil || !t.Before(cutoff) {
			continue
		}
		if err := os.Remove(n); err != nil {
			slog.Warn("prune failed", "file", n, "error", err.Error())
			continue
		}
		slog.Info("pruned", "file", n)
	}
}
