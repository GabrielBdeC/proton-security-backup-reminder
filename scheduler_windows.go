//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

const windowsTaskName = "ProtonSecurityBackupReminder"

func installedBinaryPath() (string, error) {
	root := os.Getenv("LOCALAPPDATA")
	if root == "" {
		var err error
		root, err = os.UserConfigDir()
		if err != nil {
			return "", err
		}
	}
	return filepath.Join(root, binName, binName+".exe"), nil
}

func SchedulerExists() bool {
	return exec.Command("schtasks", "/Query", "/TN", windowsTaskName).Run() == nil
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
	tr := fmt.Sprintf("\"%s\" --monthly-reminder", installed)
	return exec.Command("schtasks", "/Create", "/F", "/SC", "MONTHLY", "/D", "1", "/ST", "04:00", "/TN", windowsTaskName, "/TR", tr).Run()
}

func UninstallScheduler() error {
	return exec.Command("schtasks", "/Delete", "/F", "/TN", windowsTaskName).Run()
}

func SchedulerInstallMessage() string { return "Scheduler mensal criado com Windows Task Scheduler." }

func SchedulerUninstallMessage() string {
	return "Scheduler mensal removido do Windows Task Scheduler. A cópia instalada do aplicativo foi mantida."
}
