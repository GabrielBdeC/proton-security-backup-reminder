package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type SelectedExport struct {
	Kind string
	Path string
}

type BackupHashes struct {
	PlainZipSHA256   string
	EncryptedSHA256  string
	EncryptedOutPath string
}

func defaultBackupFilename() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = runtime.GOOS
	}
	host = sanitizeFilename(host)
	return fmt.Sprintf("proton-security-backup-%s-%s.zip.age", time.Now().Format("2006-01"), host)
}

func sanitizeFilename(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "host"
	}
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "host"
	}
	return b.String()
}

func createEncryptedBackupToFile(exports []SelectedExport, outPath string) (BackupHashes, error) {
	recipient, recipientText, err := readRecipient()
	if err != nil {
		return BackupHashes{}, err
	}
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	if err := writeZip(zw, exports, recipientText); err != nil {
		return BackupHashes{}, err
	}
	if err := zw.Close(); err != nil {
		return BackupHashes{}, err
	}
	plainHash := sha256.Sum256(zipBuf.Bytes())

	if err := os.MkdirAll(filepath.Dir(outPath), 0700); err != nil {
		return BackupHashes{}, err
	}
	tmp := outPath + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return BackupHashes{}, err
	}
	h := sha256.New()
	mw := io.MultiWriter(out, h)
	if err := ageEncrypt(mw, bytes.NewReader(zipBuf.Bytes()), recipient); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return BackupHashes{}, err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return BackupHashes{}, err
	}
	if err := os.Rename(tmp, outPath); err != nil {
		_ = os.Remove(tmp)
		return BackupHashes{}, err
	}
	encHash := hex.EncodeToString(h.Sum(nil))
	plainHex := hex.EncodeToString(plainHash[:])
	_ = os.WriteFile(outPath+".sha256", []byte(encHash+"  "+filepath.Base(outPath)+"\n"), 0600)
	_ = os.WriteFile(outPath+".plainzip.sha256", []byte(plainHex+"  plain.zip\n"), 0600)
	return BackupHashes{PlainZipSHA256: plainHex, EncryptedSHA256: encHash, EncryptedOutPath: outPath}, nil
}

func writeZip(zw *zip.Writer, exports []SelectedExport, recipient string) error {
	manifest := strings.Builder{}
	manifest.WriteString("Proton Security Backup Reminder\n")
	manifest.WriteString("created_utc=" + time.Now().UTC().Format(time.RFC3339) + "\n")
	manifest.WriteString("recipient=" + recipient + "\n")
	manifest.WriteString("\nfiles:\n")

	for _, item := range exports {
		if strings.TrimSpace(item.Path) == "" {
			continue
		}
		info, err := os.Stat(item.Path)
		if err != nil {
			return fmt.Errorf("não consegui ler %s: %w", item.Path, err)
		}
		if info.IsDir() {
			return fmt.Errorf("%s é uma pasta, selecione um arquivo exportado", item.Path)
		}
		sum, err := fileSHA256(item.Path)
		if err != nil {
			return err
		}
		zipName := filepath.ToSlash(filepath.Join(item.Kind, filepath.Base(item.Path)))
		manifest.WriteString(fmt.Sprintf("- kind=%s name=%s size=%d sha256=%s modified=%s\n", item.Kind, filepath.Base(item.Path), info.Size(), sum, info.ModTime().UTC().Format(time.RFC3339)))
		if err := addFileToZip(zw, item.Path, zipName); err != nil {
			return err
		}
	}

	hdr := &zip.FileHeader{Name: "MANIFEST.txt", Method: zip.Deflate}
	hdr.SetModTime(time.Now())
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, manifest.String())
	return err
}

func addFileToZip(zw *zip.Writer, srcPath, zipName string) error {
	info, err := os.Stat(srcPath)
	if err != nil {
		return err
	}
	hdr, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}
	hdr.Name = zipName
	hdr.Method = zip.Deflate
	w, err := zw.CreateHeader(hdr)
	if err != nil {
		return err
	}
	f, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func backupForCurrentMonthExists(cfg Config) bool {
	if strings.TrimSpace(cfg.LastSaveDir) == "" {
		return false
	}
	pattern := filepath.Join(cfg.LastSaveDir, fmt.Sprintf("proton-security-backup-%s-*.zip.age", time.Now().Format("2006-01")))
	matches, err := filepath.Glob(pattern)
	return err == nil && len(matches) > 0
}
