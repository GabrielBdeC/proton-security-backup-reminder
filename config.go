package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
)

const appID = "com.local.protonsecuritybackupreminder"
const appName = "Proton Security Backup Reminder"
const binName = "proton-security-backup-reminder"

type Config struct {
	LastSaveDir       string `json:"last_save_dir"`
	LastAuthenticator string `json:"last_authenticator"`
	LastPass          string `json:"last_pass"`
}

func userConfigRoot() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, binName), nil
}

func userDataRoot() (string, error) {
	if runtime.GOOS == "windows" {
		if v := os.Getenv("LOCALAPPDATA"); v != "" {
			return filepath.Join(v, binName), nil
		}
		if v := os.Getenv("APPDATA"); v != "" {
			return filepath.Join(v, binName), nil
		}
	}
	if runtime.GOOS == "darwin" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "Application Support", binName), nil
	}
	if v := os.Getenv("XDG_DATA_HOME"); v != "" {
		return filepath.Join(v, binName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "share", binName), nil
}

func configPath() (string, error) {
	root, err := userConfigRoot()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "config.json"), nil
}

func loadConfig() (Config, error) {
	path, err := configPath()
	if err != nil {
		return Config{}, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Config{}, nil
	}
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func saveConfig(cfg Config) error {
	path, err := configPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0600)
}

func keyPaths() (identityPath, recipientPath string, err error) {
	root, err := userConfigRoot()
	if err != nil {
		return "", "", err
	}
	return filepath.Join(root, "age-identity.txt"), filepath.Join(root, "recipient.txt"), nil
}
