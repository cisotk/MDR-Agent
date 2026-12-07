// cisotk-mdr is the CISOTK MDR agent.
//
// It does one thing: it reads the log files you choose in the CISOTK MDR page
// and sends their new lines to CISOTK, where they are checked for anomalies.
//
// What it will never do:
//   - run commands, scripts or anything the server sends
//   - write, change or delete any file (except its own small state file)
//   - read a file outside the folders allowed in its own config on this
//     machine (default /var/log), even if the server asks for one
//   - read a file the user it runs as (cisotk-mdr) can't read
//
// It only makes outgoing HTTPS requests to the CISOTK API. It opens no port.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const version = "1.0.0"

const (
	defaultConfig   = "/etc/cisotk-mdr/agent.conf"
	defaultStateDir = "/var/lib/cisotk-mdr"
	maxLineBytes    = 8 * 1024        // longer lines are cut
	maxBatchLines   = 1000            // lines per request
	maxReadPerTick  = 2 * 1024 * 1024 // bytes read per file per pass
	maxSources      = 100
	tick            = 2 * time.Second
	configEvery     = 60 * time.Second
	statusEvery     = 60 * time.Second
)

// ---------- config on this machine ----------

type config struct {
	APIURL     string
	Token      string
	Allow      []string // folders (or files) the agent may read
	StateDir   string
	BackfillKB int64 // how much of a file's existing end to send the first time
}

func loadConfig(path string) (config, error) {
	c := config{StateDir: defaultStateDir, Allow: []string{"/var/log/"}, BackfillKB: 512}
	f, err := os.Open(path)
	if err != nil {
		return c, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	allowSet := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k, v = strings.TrimSpace(strings.ToLower(k)), strings.TrimSpace(v)
		switch k {
		case "api_url":
			c.APIURL = strings.TrimRight(v, "/")
		case "token":
			c.Token = v
		case "allow":
			if !allowSet {
				c.Allow, allowSet = nil, true
			}
			for _, p := range strings.Split(v, ",") {
				if p = strings.TrimSpace(p); p != "" {
					c.Allow = append(c.Allow, filepath.Clean(p))
				}
			}
		case "state_dir":
			c.StateDir = v
		case "backfill_kb":
			if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 && n <= 10240 {
				c.BackfillKB = n
			}
		}
	}
	if c.APIURL == "" || c.Token == "" {
		return c, errors.New("api_url and token must be set")
	}
	if !strings.HasPrefix(c.APIURL, "https://") && !strings.HasPrefix(c.APIURL, "http://127.0.0.1") && !strings.HasPrefix(c.APIURL, "http://localhost") {
		return c, errors.New("api_url must use https://")
	}
	return c, sc.Err()
}

// allowed: the path and the file it really points to (after symlinks) must
// both sit inside an allowed folder.
func (c config) allowed(path string) (string, bool) {
	if !filepath.IsAbs(path) || strings.Contains(path, "\x00") {
		return "", false
	}
	clean := filepath.Clean(path)
	inside := func(p string) bool {
		for _, a := range c.Allow {
			a = filepath.Clean(a)
			if p == a || strings.HasPrefix(p, strings.TrimRight(a, "/")+"/") {
				return true
			}
		}
		return false
	}
	if !inside(clean) {
		return "", false
	}
	real, err := filepath.EvalSymlinks(clean)
	if err != nil {
		return clean, true // not there yet: reported as not found when read
	}
	return real, inside(real)
}

// ---------- state: where each file was read up to ----------

type fileState struct {
	Path   string `json:"path"`
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

type stateFile struct {
	path  string
	Files map[int64]*fileState `json:"files"`
}

func loadState(dir string) *stateFile {
	s := &stateFile{path: filepath.Join(dir, "state.json"), Files: map[int64]*fileState{}}
	if b, err := os.ReadFile(s.path); err == nil {
		_ = json.Unmarshal(b, s)
		if s.Files == nil {
			s.Files = map[int64]*fileState{}
		}
	}
	return s
}

func (s *stateFile) save() {
	b, _ := json.Marshal(s)
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		_ = os.Rename(tmp, s.path)
	}
}

// ---------- talking to CISOTK ----------

type source struct {
	ID   int64  `json:"id"`
	Path string `json:"path"`
}

type sourceStatus struct {
	ID     int64  `json:"id"`
	State  string `json:"state"` // ok, not_found, permission_denied, not_allowed, not_a_file, error
	Detail string `json:"detail,omitempty"`
	Size   int64  `json:"size"`
}

type agent struct {
	cfg     config
	http    *http.Client
	state   *stateFile
	sources []source
	status  map[int64]sourceStatus
	authBad bool
}

var errAuth = errors.New("the agent token was refused (check token in the config, or create a new one in CISOTK)")

func (a *agent) call(ctx context.Context, method, path string, body any, out any) (int, error) {
	var rd io.Reader
	gz := false
	if body != nil {
		raw, _ := json.Marshal(body)
		if len(raw) > 4096 {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			_, _ = zw.Write(raw)
			_ = zw.Close()
			rd, gz = &buf, true
		} else {
			rd = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, a.cfg.APIURL+path, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	req.Header.Set("User-Agent", "cisotk-mdr-agent/"+version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		if gz {
			req.Header.Set("Content-Encoding", "gzip")
		}
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusUnauthorized {
		return resp.StatusCode, errAuth
	}
	if resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		var e struct {
			Message string `json:"message"`
		}
		if json.Unmarshal(raw, &e) == nil && e.Message != "" {
			msg = e.Message
		}
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return resp.StatusCode, fmt.Errorf("CISOTK answered %d: %s", resp.StatusCode, msg)
	}
	if out != nil {
		var env struct {
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return resp.StatusCode, errors.New("unexpected answer from CISOTK")
		}
		if len(env.Data) > 0 {
			_ = json.Unmarshal(env.Data, out)
		}
	}
	return resp.StatusCode, nil
}

func (a *agent) fetchConfig(ctx context.Context) error {
	var out struct {
		Sources []source `json:"sources"`
	}
	if _, err := a.call(ctx, http.MethodGet, "/mdr/agent/config", nil, &out); err != nil {
		return err
	}
	if len(out.Sources) > maxSources {
		out.Sources = out.Sources[:maxSources]
	}
	a.sources = out.Sources
	// forget files the server no longer asks for
	keep := map[int64]bool{}
	for _, s := range a.sources {
		keep[s.ID] = true
	}
	for id := range a.state.Files {
		if !keep[id] {
			delete(a.state.Files, id)
		}
	}
	for id := range a.status {
		if !keep[id] {
			delete(a.status, id)
		}
	}
	return nil
}

func (a *agent) sendStatus(ctx context.Context) error {
	host, _ := os.Hostname()
	list := make([]sourceStatus, 0, len(a.status))
	for _, s := range a.status {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	_, err := a.call(ctx, http.MethodPost, "/mdr/agent/status", map[string]any{
		"hostname": host, "os": osName(), "kernel": kernel(), "arch": runtime.GOARCH,
		"version": version, "allow": a.cfg.Allow, "sources": list,
	}, nil)
	return err
}

// ---------- reading files ----------

type readResult struct {
	lines     []string
	truncated bool
	next      fileState
	status    sourceStatus
}

func (a *agent) read(s source) readResult {
	res := readResult{status: sourceStatus{ID: s.ID, State: "ok"}}
	real, ok := a.cfg.allowed(s.Path)
	if !ok {
		res.status = sourceStatus{ID: s.ID, State: "not_allowed", Detail: "outside the folders allowed in " + defaultConfig}
		return res
	}
	f, err := os.Open(real)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrNotExist):
			res.status = sourceStatus{ID: s.ID, State: "not_found", Detail: "the file doesn't exist"}
		case errors.Is(err, os.ErrPermission):
			res.status = sourceStatus{ID: s.ID, State: "permission_denied", Detail: "the cisotk-mdr user can't read this file"}
		default:
			res.status = sourceStatus{ID: s.ID, State: "error", Detail: err.Error()}
		}
		return res
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		res.status = sourceStatus{ID: s.ID, State: "not_a_file", Detail: "this path isn't a regular file"}
		return res
	}
	res.status.Size = fi.Size()
	ino := inode(fi)
	st := a.state.Files[s.ID]
	next := fileState{Path: s.Path, Inode: ino}
	switch {
	case st == nil || st.Path != s.Path:
		// first time: start near the end, so recent history is checked too
		next.Offset = fi.Size() - a.cfg.BackfillKB*1024
		if next.Offset < 0 {
			next.Offset = 0
		}
	case st.Inode != ino:
		next.Offset = 0 // rotated: a new file took its place
	case fi.Size() < st.Offset:
		next.Offset, res.truncated = 0, true // shrunk: truncated or cleared
	default:
		next.Offset = st.Offset
	}
	if _, err := f.Seek(next.Offset, io.SeekStart); err != nil {
		res.status = sourceStatus{ID: s.ID, State: "error", Detail: err.Error()}
		return res
	}
	buf := make([]byte, 0, 64*1024)
	chunk := make([]byte, 64*1024)
	for len(buf) < maxReadPerTick {
		n, err := f.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if err != nil {
			break
		}
	}
	firstRead := st == nil || st.Path != s.Path
	consumed := 0
	if firstRead && next.Offset > 0 {
		// started mid-file: skip the partial first line
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			consumed = i + 1
		} else {
			consumed = len(buf)
		}
	}
	for consumed < len(buf) {
		i := bytes.IndexByte(buf[consumed:], '\n')
		if i < 0 {
			// partial last line: wait for the rest, unless it is huge
			if len(buf)-consumed < maxLineBytes*8 {
				break
			}
			i = len(buf) - consumed
		}
		line := buf[consumed : consumed+i]
		consumed += i + 1
		if consumed > len(buf) {
			consumed = len(buf)
		}
		line = bytes.TrimRight(line, "\r")
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if len(line) > maxLineBytes {
			line = line[:maxLineBytes]
		}
		res.lines = append(res.lines, strings.ToValidUTF8(string(line), "�"))
	}
	next.Offset += int64(consumed)
	res.next = next
	return res
}

// pass reads every file once and sends what is new.
func (a *agent) pass(ctx context.Context) (changed bool, err error) {
	for _, s := range a.sources {
		r := a.read(s)
		if old, ok := a.status[s.ID]; !ok || old.State != r.status.State || old.Detail != r.status.Detail {
			changed = true
		}
		a.status[s.ID] = r.status
		if r.status.State != "ok" {
			continue
		}
		lines := r.lines
		first := true
		for first || len(lines) > 0 {
			n := len(lines)
			if n > maxBatchLines {
				n = maxBatchLines
			}
			if n == 0 && !r.truncated {
				break
			}
			code, err := a.call(ctx, http.MethodPost, "/mdr/agent/lines", map[string]any{
				"source_id": s.ID, "truncated": r.truncated && first, "lines": lines[:n],
			}, nil)
			if code == http.StatusNotFound || code == http.StatusGone {
				delete(a.state.Files, s.ID) // removed in CISOTK: next config drops it
				break
			}
			if err != nil {
				return changed, err // keep the old offset: the lines are sent again
			}
			lines, first, r.truncated = lines[n:], false, false
		}
		ns := r.next
		a.state.Files[s.ID] = &ns
	}
	a.state.save()
	return changed, nil
}

// ---------- machine details ----------

func osName() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "PRETTY_NAME="); ok {
			return strings.Trim(v, `"`)
		}
	}
	return runtime.GOOS
}

func kernel() string {
	b, _ := os.ReadFile("/proc/sys/kernel/osrelease")
	return strings.TrimSpace(string(b))
}

func inode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}

// ---------- main ----------

func main() {
	cfgPath := flag.String("config", defaultConfig, "config file")
	check := flag.Bool("check", false, "show which log files this agent can read, then exit (sends nothing)")
	showVersion := flag.Bool("version", false, "print the version")
	flag.Parse()
	log.SetFlags(0)
	if *showVersion {
		fmt.Println("cisotk-mdr", version)
		return
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("config %s: %v", *cfgPath, err)
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil && !*check {
		log.Fatalf("state folder %s: %v", cfg.StateDir, err)
	}
	a := &agent{cfg: cfg, http: &http.Client{Timeout: 30 * time.Second}, state: loadState(cfg.StateDir), status: map[int64]sourceStatus{}}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if *check {
		runCheck(ctx, a)
		return
	}

	log.Printf("cisotk-mdr %s started: sending to %s, allowed folders %s", version, cfg.APIURL, strings.Join(cfg.Allow, ", "))
	var lastConfig, lastStatus time.Time
	wait := tick
	for {
		now := time.Now()
		if now.Sub(lastConfig) >= configEvery {
			if err := a.fetchConfig(ctx); err != nil {
				log.Printf("getting the list of files: %v", err)
				wait = backoff(wait)
				if !sleep(ctx, wait) {
					break
				}
				continue
			}
			lastConfig = now
		}
		changed, err := a.pass(ctx)
		if changed || now.Sub(lastStatus) >= statusEvery {
			if serr := a.sendStatus(ctx); serr == nil {
				lastStatus = now
			} else if err == nil {
				err = serr
			}
		}
		if err != nil {
			log.Printf("sending: %v", err)
			wait = backoff(wait)
		} else {
			wait = tick
		}
		if !sleep(ctx, wait) {
			break
		}
	}
	a.state.save()
	log.Printf("cisotk-mdr stopped")
}

func runCheck(ctx context.Context, a *agent) {
	fmt.Printf("cisotk-mdr %s\nAPI: %s\nAllowed folders: %s\n\n", version, a.cfg.APIURL, strings.Join(a.cfg.Allow, ", "))
	if err := a.fetchConfig(ctx); err != nil {
		fmt.Println("Couldn't get the list of log files from CISOTK:", err)
		os.Exit(1)
	}
	if len(a.sources) == 0 {
		fmt.Println("No log files chosen yet. Add them in CISOTK › Infrastructure Security › MDR.")
		return
	}
	for _, s := range a.sources {
		_, ok := a.cfg.allowed(s.Path)
		state := "ok"
		if !ok {
			state = "not allowed by " + defaultConfig
		} else if f, err := os.Open(s.Path); err != nil {
			state = err.Error()
		} else {
			f.Close()
			state = "readable"
		}
		fmt.Printf("  %-50s %s\n", s.Path, state)
	}
}

func backoff(d time.Duration) time.Duration {
	d *= 2
	if d < 5*time.Second {
		d = 5 * time.Second
	}
	if d > 2*time.Minute {
		d = 2 * time.Minute
	}
	return d
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
