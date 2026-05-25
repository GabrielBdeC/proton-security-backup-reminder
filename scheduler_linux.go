//go:build linux

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

const systemdService = "proton-security-backup-reminder.service"
const systemdTimer = "proton-security-backup-reminder.timer"

func installedBinaryPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "bin", binName), nil
}

func SchedulerExists() bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	if _, err := os.Stat(filepath.Join(home, ".config", "systemd", "user", systemdTimer)); err == nil {
		return true
	}
	cmd := exec.Command("systemctl", "--user", "is-enabled", systemdTimer)
	return cmd.Run() == nil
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
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	if err := os.MkdirAll(unitDir, 0700); err != nil {
		return err
	}
	service := fmt.Sprintf(`[Unit]
Description=Open Proton Security Backup Reminder when the monthly backup is missing

[Service]
Type=simple
ExecStart=%q --monthly-reminder
`, installed)
	timer := `[Unit]
Description=Monthly Proton security backup reminder

[Timer]
OnCalendar=*-*-01 04:00:00
Persistent=true
RandomizedDelaySec=30m

[Install]
WantedBy=timers.target
`
	if err := os.WriteFile(filepath.Join(unitDir, systemdService), []byte(service), 0600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(unitDir, systemdTimer), []byte(timer), 0600); err != nil {
		return err
	}
	if err := exec.Command("systemctl", "--user", "daemon-reload").Run(); err != nil {
		return fmt.Errorf("falha ao recarregar systemd user: %w", err)
	}
	if err := exec.Command("systemctl", "--user", "enable", "--now", systemdTimer).Run(); err != nil {
		return fmt.Errorf("falha ao ativar timer systemd user: %w", err)
	}
	return nil
}

func UninstallScheduler() error {
	if err := exec.Command("systemctl", "--user", "disable", "--now", systemdTimer).Run(); err != nil {
		return fmt.Errorf("falha ao desativar timer systemd user: %w", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	unitDir := filepath.Join(home, ".config", "systemd", "user")
	for _, name := range []string{systemdService, systemdTimer} {
		err := os.Remove(filepath.Join(unitDir, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := exec.Command("systemctl", "--user", "daemon-reload").Run(); err != nil {
		return fmt.Errorf("falha ao recarregar systemd user: %w", err)
	}
	return nil
}

func SchedulerInstallMessage() string {
	return "Scheduler mensal criado com systemd user timer. Se quiser que rode mesmo sem login gráfico ativo, execute: loginctl enable-linger $USER"
}

func SchedulerUninstallMessage() string {
	return "Scheduler mensal removido. A cópia instalada do aplicativo foi mantida."
}
