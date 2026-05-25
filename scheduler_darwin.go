//go:build darwin

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

const launchAgent = "com.local.protonsecuritybackupreminder.plist"

func installedBinaryPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Applications", binName), nil
}

func SchedulerExists() bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	_, err = os.Stat(filepath.Join(home, "Library", "LaunchAgents", launchAgent))
	return err == nil
}

func InstallScheduler() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	installed, err := installedBinaryPath()
	if err != nil {
		return err
	}
	if err := copyFile(exe, installed, 0700); err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, "Library", "LaunchAgents")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.local.protonsecuritybackupreminder</string>
<key>ProgramArguments</key><array><string>%s</string><string>--monthly-reminder</string></array>
<key>StartCalendarInterval</key><dict><key>Day</key><integer>1</integer><key>Hour</key><integer>4</integer><key>Minute</key><integer>0</integer></dict>
<key>RunAtLoad</key><false/>
</dict></plist>
`, installed)
	path := filepath.Join(dir, launchAgent)
	if err := os.WriteFile(path, []byte(plist), 0600); err != nil {
		return err
	}
	_ = exec.Command("launchctl", "unload", path).Run()
	return exec.Command("launchctl", "load", path).Run()
}

func UninstallScheduler() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	path := filepath.Join(home, "Library", "LaunchAgents", launchAgent)
	_ = exec.Command("launchctl", "unload", path).Run()
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func SchedulerInstallMessage() string { return "Scheduler mensal criado com LaunchAgent." }

func SchedulerUninstallMessage() string {
	return "Scheduler mensal removido do LaunchAgent. A cópia instalada do aplicativo foi mantida."
}
