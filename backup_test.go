package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"filippo.io/age"
)

const oldArchive = prefix + "20000101_000000.tar.gz.age"

// setup puts the fake op on PATH and returns a valid configuration and its key.
func setup(t *testing.T) (config, *age.HybridIdentity) {
	t.Helper()
	bin := t.TempDir()
	script, err := os.ReadFile("testdata/fake-op")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "op"), script, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("OP_INCLUDE_ARCHIVE", "") // run must set it for op, the fake op fails without it

	// The same key type that age-keygen makes by default, parsed the same way as AGE_RECIPIENT.
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("AGE_RECIPIENT", id.Recipient().String())
	t.Setenv("OP_SERVICE_ACCOUNT_TOKEN", "test")
	t.Setenv("BACKUP_DIR", "")
	t.Setenv("RETENTION_DAYS", "")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Dir = t.TempDir()
	return cfg, id
}

// backup runs one backup with the fake op and returns the decrypted archive entries.
func backup(t *testing.T) (dir string, failures int, entries map[string]string) {
	t.Helper()
	cfg, id := setup(t)
	dir = cfg.Dir
	if err := os.WriteFile(filepath.Join(dir, oldArchive), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	failures, err := run(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}

	names, _ := filepath.Glob(filepath.Join(dir, prefix+"*.tar.gz.age"))
	var archive string
	for _, n := range names {
		if filepath.Base(n) != oldArchive {
			archive = n
		}
	}
	if archive == "" {
		t.Fatal("no archive written")
	}
	if partial, _ := filepath.Glob(filepath.Join(dir, "*.partial")); len(partial) != 0 {
		t.Errorf("partial file left: %v", partial)
	}

	f, err := os.Open(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	ar, err := age.Decrypt(f, id)
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(ar)
	if err != nil {
		t.Fatal(err)
	}
	entries = map[string]string{}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		entries[h.Name] = string(b)
	}
	return dir, failures, entries
}

func exists(path string) bool { _, err := os.Stat(path); return err == nil }

func TestCompleteBackup(t *testing.T) {
	dir, failures, entries := backup(t)
	if failures != 0 {
		t.Errorf("failures = %d, want 0", failures)
	}
	for name, want := range map[string]string{
		"vaults/v1/vault.json":              `{"id":"v1","name":"Good"}`,
		"vaults/v1/items/i1.json":           "",
		"vaults/v1/items/i3.json":           "",
		"vaults/v1/items/i4.json":           "",
		"vaults/v1/documents/i3/My_Doc":     "doc-bytes", // the "/" in the title is replaced
		"vaults/v1/attachments/i4/f1/a.txt": "att-bytes",
		"manifest.json":                     "",
	} {
		got, ok := entries[name]
		if !ok {
			t.Errorf("archive entry %q is missing", name)
		} else if want != "" && got != want {
			t.Errorf("entry %q = %q, want %q", name, got, want)
		}
	}
	var m manifest
	if err := json.Unmarshal([]byte(entries["manifest.json"]), &m); err != nil {
		t.Fatal(err)
	}
	if m.Items != 3 || m.Documents != 1 || m.Attachments != 1 || m.Failures != 0 || m.OpVersion != "2.41.1" {
		t.Errorf("manifest = %+v", m)
	}
	if exists(filepath.Join(dir, oldArchive)) {
		t.Error("old archive was not pruned after a complete backup")
	}
}

func TestIncompleteBackup(t *testing.T) {
	t.Setenv("FAKE_FAIL", "1")
	dir, failures, entries := backup(t)
	if failures != 2 { // vault v2 item list + item i2 get
		t.Errorf("failures = %d, want 2", failures)
	}
	var m manifest
	if err := json.Unmarshal([]byte(entries["manifest.json"]), &m); err != nil {
		t.Fatal(err)
	}
	if m.Items != 3 || m.Failures != 2 || len(m.Vaults) != 2 || m.Vaults[1].Failures != 1 {
		t.Errorf("manifest = %+v", m)
	}
	if _, ok := entries["vaults/v1/items/i2.json"]; ok {
		t.Error("failed item is in the archive")
	}
	if !exists(filepath.Join(dir, oldArchive)) {
		t.Error("old archive was pruned after an incomplete backup")
	}
}

func TestCheck(t *testing.T) {
	cfg, _ := setup(t)
	if err := check(context.Background(), cfg); err != nil {
		t.Errorf("check with a good configuration: %v", err)
	}
	if left, _ := os.ReadDir(cfg.Dir); len(left) != 0 {
		t.Errorf("check left %d file(s) in the backup folder", len(left))
	}
	cfg.Dir = filepath.Join(cfg.Dir, "missing")
	if err := check(context.Background(), cfg); err == nil {
		t.Error("check passed with a backup folder that does not exist")
	}
}

func TestCleanName(t *testing.T) {
	for in, want := range map[string]string{
		"a.txt": "a.txt", "../x": ".._x", `a\b`: "a_b", "": "file", "..": "file", ".": "file", "a\nb": "a_b",
	} {
		if got := cleanName(in); got != want {
			t.Errorf("cleanName(%q) = %q, want %q", in, got, want)
		}
	}
}
