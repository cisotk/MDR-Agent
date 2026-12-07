package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllowed(t *testing.T) {
	dir := t.TempDir()
	logs := filepath.Join(dir, "log")
	secret := filepath.Join(dir, "etc")
	_ = os.MkdirAll(logs, 0o755)
	_ = os.MkdirAll(secret, 0o755)
	_ = os.WriteFile(filepath.Join(secret, "shadow"), []byte("x"), 0o600)
	_ = os.Symlink(filepath.Join(secret, "shadow"), filepath.Join(logs, "sneaky.log"))
	c := config{Allow: []string{logs}}
	cases := map[string]bool{
		filepath.Join(logs, "auth.log"):            true,
		filepath.Join(logs, "nginx", "access.log"): true,
		filepath.Join(secret, "shadow"):            false,
		filepath.Join(logs, "..", "etc", "shadow"): false,
		filepath.Join(logs, "sneaky.log"):          false, // symlink out of the folder
		"relative/auth.log":                        false,
		logs + "-other/auth.log":                   false,
	}
	for p, want := range cases {
		if _, got := c.allowed(p); got != want {
			t.Errorf("%s: allowed=%v want %v", p, got, want)
		}
	}
}

func TestReadFollowsRotationAndTruncation(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "app.log")
	_ = os.WriteFile(p, []byte("old 1\nold 2\n"), 0o644)
	a := &agent{cfg: config{Allow: []string{dir}, BackfillKB: 512}, state: &stateFile{path: filepath.Join(dir, "s.json"), Files: map[int64]*fileState{}}, status: map[int64]sourceStatus{}}
	s := source{ID: 1, Path: p}
	commit := func(r readResult) { n := r.next; a.state.Files[1] = &n }

	r := a.read(s)
	if strings.Join(r.lines, "|") != "old 1|old 2" || r.status.State != "ok" {
		t.Fatalf("first read %v %v", r.lines, r.status)
	}
	commit(r)
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString("new 1\npartial")
	f.Close()
	r = a.read(s)
	if strings.Join(r.lines, "|") != "new 1" {
		t.Fatalf("append %v", r.lines)
	}
	commit(r)
	f, _ = os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString(" line\n")
	f.Close()
	r = a.read(s)
	if strings.Join(r.lines, "|") != "partial line" {
		t.Fatalf("partial line kept until complete: %v", r.lines)
	}
	commit(r)

	_ = os.WriteFile(p, []byte("x\n"), 0o644) // same file, shorter: cleared
	r = a.read(s)
	if !r.truncated || strings.Join(r.lines, "|") != "x" {
		t.Fatalf("truncation %v %v", r.truncated, r.lines)
	}
	commit(r)

	_ = os.Rename(p, p+".1") // rotated
	_ = os.WriteFile(p, []byte("fresh\n"), 0o644)
	r = a.read(s)
	if r.truncated || strings.Join(r.lines, "|") != "fresh" {
		t.Fatalf("rotation %v %v", r.truncated, r.lines)
	}

	_ = os.Chmod(p, 0o000)
	if os.Geteuid() != 0 {
		if r = a.read(s); r.status.State != "permission_denied" {
			t.Fatalf("permission %v", r.status)
		}
	}
	if r = a.read(source{ID: 2, Path: filepath.Join(dir, "missing.log")}); r.status.State != "not_found" {
		t.Fatalf("missing %v", r.status)
	}
	if r = a.read(source{ID: 3, Path: "/etc/passwd"}); r.status.State != "not_allowed" || len(r.lines) != 0 {
		t.Fatalf("outside allow %v", r.status)
	}
}

func TestConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "agent.conf")
	_ = os.WriteFile(p, []byte("# c\napi_url = https://api.example.com/\ntoken = mdr_abc\nallow = /var/log, /opt/app/logs\n"), 0o600)
	c, err := loadConfig(p)
	if err != nil || c.APIURL != "https://api.example.com" || c.Token != "mdr_abc" || len(c.Allow) != 2 || c.Allow[1] != "/opt/app/logs" {
		t.Fatalf("%+v %v", c, err)
	}
	_ = os.WriteFile(p, []byte("api_url = http://api.example.com\ntoken = x\n"), 0o600)
	if _, err := loadConfig(p); err == nil {
		t.Fatal("plain http refused")
	}
}
