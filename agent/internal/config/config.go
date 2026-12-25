// Package config stores the agent's server origin and device token.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Config is the on-disk agent configuration.
type Config struct {
	Server string `json:"server"`
	Token  string `json:"token"`
	// PreviousToken is the token the last report was sent with. The server
	// keeps it working until Token is first used, so it is the way back if
	// Token never took effect.
	PreviousToken string `json:"previous_token,omitempty"`
}

// DefaultPath is the machine-wide config file for goos. getenv is os.Getenv
// outside tests.
func DefaultPath(goos string, getenv func(string) string) string {
	switch goos {
	case "windows":
		base := getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "HebridesCyber", "agent.json")
	case "darwin":
		return "/Library/Application Support/HebridesCyber/agent.json"
	default:
		return "/etc/hebrides-agent/agent.json"
	}
}

// Load reads the config file.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Config{}, fmt.Errorf("no agent config at %s: run `hebrides-agent enrol --token <token>` first", path)
		}
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("agent config %s is not valid JSON: %w", path, err)
	}
	return c, nil
}

// Save writes the config readable by its owner only (0600; on Windows the
// ProgramData ACL applies, and the packaging step tightens it to
// Administrators and SYSTEM).
func Save(path string, c Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := writeSynced(tmp, data); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// writeSynced puts the file on disk before returning, so losing power during
// a token renewal leaves the old file or the new one, never an empty one.
func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
