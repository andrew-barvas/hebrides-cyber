package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/andrew-barvas/hebrides-cyber/agent/internal/config"
)

const token = "hcd_abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ"

func runCLI(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func TestVersionAndHelp(t *testing.T) {
	if code, out, _ := runCLI("version"); code != 0 || !strings.HasPrefix(out, "hebrides-agent ") {
		t.Errorf("version: %d %q", code, out)
	}
	if code, out, _ := runCLI("help"); code != 0 || !strings.Contains(out, "enrol") {
		t.Errorf("help: %d %q", code, out)
	}
	if code, _, _ := runCLI(); code != 2 {
		t.Error("no command is a usage error")
	}
	if code, _, errs := runCLI("scan"); code != 2 || !strings.Contains(errs, "unknown command") {
		t.Error("unknown command is a usage error")
	}
}

func TestEnrolValidatesAndSaves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	if code, _, _ := runCLI("enrol", "--config", path, "--token", "bad"); code != 2 {
		t.Error("bad token must be refused")
	}
	if code, _, _ := runCLI("enrol", "--config", path, "--token", token, "--server", "http://evil.example"); code != 2 {
		t.Error("http server must be refused")
	}
	code, out, errs := runCLI("enrol", "--config", path, "--token", token)
	if code != 0 || !strings.Contains(out, "Saved") {
		t.Fatalf("enrol: %d %q %q", code, out, errs)
	}
	cfg, err := config.Load(path)
	if err != nil || cfg.Token != token || cfg.Server != "https://www.hebridescyber.co.uk" {
		t.Fatalf("saved config wrong: %#v %v", cfg, err)
	}
}

func TestReportWithoutConfig(t *testing.T) {
	code, _, errs := runCLI("report", "--config", filepath.Join(t.TempDir(), "none.json"))
	if code != 1 || !strings.Contains(errs, "enrol") {
		t.Errorf("report without config: %d %q", code, errs)
	}
}

func TestReportRefusesInsecureSavedServer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.json")
	_ = config.Save(path, config.Config{Server: "http://evil.example", Token: token})
	if code, _, errs := runCLI("report", "--config", path); code != 1 || !strings.Contains(errs, "https") {
		t.Errorf("a tampered config must not send over http: %d %q", code, errs)
	}
}

// renewingServer accepts only the tokens in accept, and answers with next.
func renewingServer(t *testing.T, accept map[string]bool, next string) (*httptest.Server, *[]string) {
	t.Helper()
	var used []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		used = append(used, tok)
		if !accept[tok] {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = io.WriteString(w, `{"device_id":"d","summary":"ok","new_token":"`+next+`"}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &used
}

func TestReportSavesTheRenewedToken(t *testing.T) {
	next := "hcd_" + strings.Repeat("n", 43)
	srv, _ := renewingServer(t, map[string]bool{token: true}, next)
	path := filepath.Join(t.TempDir(), "agent.json")
	_ = config.Save(path, config.Config{Server: srv.URL, Token: token})
	code, out, errs := runCLI("report", "--config", path, "--allow-insecure-localhost")
	if code != 0 || strings.Contains(out+errs, next) {
		t.Fatalf("report: %d %q %q (a token must never be printed)", code, out, errs)
	}
	cfg, err := config.Load(path)
	if err != nil || cfg.Token != next || cfg.PreviousToken != token || cfg.Server != srv.URL {
		t.Fatalf("want the new token saved with the old one behind it, got %#v %v", cfg, err)
	}
}

func TestReportFallsBackToThePreviousToken(t *testing.T) {
	never, next := "hcd_"+strings.Repeat("x", 43), "hcd_"+strings.Repeat("n", 43)
	srv, used := renewingServer(t, map[string]bool{token: true}, next)
	path := filepath.Join(t.TempDir(), "agent.json")
	_ = config.Save(path, config.Config{Server: srv.URL, Token: never, PreviousToken: token})
	if code, _, errs := runCLI("report", "--config", path, "--allow-insecure-localhost"); code != 0 {
		t.Fatalf("report: %d %q", code, errs)
	}
	if len(*used) != 2 || (*used)[0] != never || (*used)[1] != token {
		t.Errorf("tokens tried: %v", *used)
	}
	if cfg, _ := config.Load(path); cfg.Token != next || cfg.PreviousToken != token {
		t.Errorf("saved %#v", cfg)
	}
}

func TestReportWithBothTokensRefused(t *testing.T) {
	srv, _ := renewingServer(t, nil, "")
	path := filepath.Join(t.TempDir(), "agent.json")
	before := config.Config{Server: srv.URL, Token: token, PreviousToken: "hcd_" + strings.Repeat("p", 43)}
	_ = config.Save(path, before)
	if code, _, errs := runCLI("report", "--config", path, "--allow-insecure-localhost"); code != 3 || !strings.Contains(errs, "enrol") {
		t.Errorf("want exit 3 and how to fix it, got %d %q", code, errs)
	}
	if cfg, _ := config.Load(path); cfg != before {
		t.Errorf("a refusal must not change the config: %#v", cfg)
	}
}

func TestReportSucceedsWhenTheNewTokenCannotBeSaved(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a folder this user can't write to")
	}
	srv, _ := renewingServer(t, map[string]bool{token: true}, "hcd_"+strings.Repeat("n", 43))
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json")
	_ = config.Save(path, config.Config{Server: srv.URL, Token: token})
	_ = os.Chmod(dir, 0o500)
	defer func() { _ = os.Chmod(dir, 0o700) }()
	if code, _, errs := runCLI("report", "--config", path, "--allow-insecure-localhost"); code != 0 || !strings.Contains(errs, "couldn't save") {
		t.Errorf("the report was sent, so want exit 0 with a warning: %d %q", code, errs)
	}
	if cfg, _ := config.Load(path); cfg.Token != token {
		t.Errorf("the old token must stay: %#v", cfg)
	}
}
