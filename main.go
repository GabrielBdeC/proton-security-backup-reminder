package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	monthlyMode := hasArg("--monthly-reminder")
	cfg, err := loadConfig()
	if err == nil && monthlyMode && backupForCurrentMonthExists(cfg) {
		return
	}
	if err := runTkApp(cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func hasArg(arg string) bool {
	for _, a := range os.Args[1:] {
		if a == arg {
			return true
		}
	}
	return false
}

func runTkApp(cfg Config) error {
	wish, err := exec.LookPath("wish")
	if err != nil {
		return fmt.Errorf("não encontrei o runtime Tk 'wish'. Instale tk: sudo apt install tk")
	}
	script, err := writeTkScript(cfg)
	if err != nil {
		return err
	}
	defer os.Remove(script)
	cmd := exec.Command(wish, script)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- handleTkCommands(stdout, stdin, cfg) }()
	waitErr := cmd.Wait()
	_ = stdin.Close()
	if err := <-done; err != nil {
		return err
	}
	return waitErr
}

func handleTkCommands(r io.Reader, w io.Writer, cfg Config) error {
	s := bufio.NewScanner(r)
	for s.Scan() {
		line := s.Text()
		parts := strings.Split(line, "\t")
		if len(parts) == 0 {
			continue
		}
		switch parts[0] {
		case "AUTH":
			if len(parts) >= 2 {
				cfg.LastAuthenticator = dec(parts[1])
				_ = saveConfig(cfg)
			}
		case "PASS":
			if len(parts) >= 2 {
				cfg.LastPass = dec(parts[1])
				_ = saveConfig(cfg)
			}
		case "CONFIG":
			info, err := ensureKeyPair()
			if err != nil {
				sendMsg(w, "Erro", err.Error())
				continue
			}
			prefix := "Chaves age configuradas."
			if info.Created {
				prefix = "Nova chave age criada."
			}
			sendSetKey(w, info.RecipientPath)
			sendMsg(w, "Criptografia", prefix+"\n\nChave pública:\n"+info.RecipientPath+"\n\nChave privada:\n"+info.IdentityPath+"\n\nCopie a chave privada para um local físico seguro.")
		case "OPENKEY":
			_, recipientPath, err := keyPaths()
			if err != nil {
				sendMsg(w, "Erro", err.Error())
				continue
			}
			_ = os.MkdirAll(filepath.Dir(recipientPath), 0700)
			if err := openPath(filepath.Dir(recipientPath)); err != nil {
				sendMsg(w, "Erro", err.Error())
			}
		case "BACKUP":
			if len(parts) < 4 {
				sendMsg(w, "Erro", "Comando inválido")
				continue
			}
			authPath, passPath, outPath := dec(parts[1]), dec(parts[2]), dec(parts[3])
			if strings.TrimSpace(authPath) == "" || strings.TrimSpace(passPath) == "" || strings.TrimSpace(outPath) == "" {
				sendMsg(w, "Arquivos pendentes", "Selecione os exports do Proton Authenticator e do Proton Pass antes de gerar o backup.")
				continue
			}
			exports := []SelectedExport{{Kind: "authenticator", Path: authPath}, {Kind: "pass", Path: passPath}}
			hashes, err := createEncryptedBackupToFile(exports, outPath)
			if err != nil {
				sendMsg(w, "Erro", err.Error())
				continue
			}
			cfg.LastAuthenticator, cfg.LastPass, cfg.LastSaveDir = authPath, passPath, filepath.Dir(outPath)
			_ = saveConfig(cfg)
			sendMsg(w, "Backup criado", "Backup criptografado criado com sucesso.\n\nArquivo:\n"+hashes.EncryptedOutPath+"\n\nSHA256:\n"+hashes.EncryptedSHA256)
		case "SCHED":
			if err := InstallScheduler(); err != nil {
				sendMsg(w, "Erro", err.Error())
				continue
			}
			sendSchedulerState(w, true)
			sendMsg(w, "Scheduler criado", SchedulerInstallMessage())
		case "UNSCHED":
			if err := UninstallScheduler(); err != nil {
				sendMsg(w, "Erro", err.Error())
				continue
			}
			sendSchedulerState(w, false)
			sendMsg(w, "Scheduler removido", SchedulerUninstallMessage())
		case "EXIT":
			return nil
		}
	}
	return s.Err()
}

func writeTkScript(cfg Config) (string, error) {
	_, recipientPath, _ := keyPaths()
	keyStatus := "Chave pública: ainda não configurada"
	if recipientPath != "" {
		if _, err := os.Stat(recipientPath); err == nil {
			keyStatus = "Chave pública: " + recipientPath
		}
	}
	schedExists := "0"
	if SchedulerExists() {
		schedExists = "1"
	}
	script := strings.ReplaceAll(tkScript, "__AUTH__", enc(cfg.LastAuthenticator))
	script = strings.ReplaceAll(script, "__PASS__", enc(cfg.LastPass))
	script = strings.ReplaceAll(script, "__LASTDIR__", enc(cfg.LastSaveDir))
	script = strings.ReplaceAll(script, "__DEFAULTNAME__", enc(defaultBackupFilename()))
	script = strings.ReplaceAll(script, "__KEYSTATUS__", enc(keyStatus))
	script = strings.ReplaceAll(script, "__SCHEDEXISTS__", schedExists)
	f, err := os.CreateTemp("", "psbr-*.tcl")
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(script); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return f.Name(), nil
}

func enc(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
func dec(s string) string { b, _ := base64.StdEncoding.DecodeString(s); return string(b) }

func sendMsg(w io.Writer, title, msg string) { fmt.Fprintf(w, "MSG\t%s\t%s\n", enc(title), enc(msg)) }
func sendSetKey(w io.Writer, key string)     { fmt.Fprintf(w, "SETKEY\t%s\n", enc("Chave pública: "+key)) }
func sendSchedulerState(w io.Writer, exists bool) {
	if exists {
		fmt.Fprintln(w, "SCHEDSTATE\t1")
		return
	}
	fmt.Fprintln(w, "SCHEDSTATE\t0")
}

const tkScript = `
package require Tk
wm title . "Proton Security Backup Reminder"
wm minsize . 620 440

proc b64d {s} { return [encoding convertfrom utf-8 [binary decode base64 $s]] }
proc b64e {s} { return [binary encode base64 [encoding convertto utf-8 $s]] }
proc sendcmd {cmd args} { puts stdout [join [concat [list $cmd] $args] "\t"]; flush stdout }
proc shortpath {p} { if {$p eq ""} { return "Nenhum arquivo selecionado" }; if {[string length $p] <= 70} { return $p }; return "...[string range $p end-66 end]" }

set authPath [b64d "__AUTH__"]
set passPath [b64d "__PASS__"]
set lastDir [b64d "__LASTDIR__"]
set defaultName [b64d "__DEFAULTNAME__"]
set keyStatus [b64d "__KEYSTATUS__"]
set schedExists __SCHEDEXISTS__
set authChecked [expr {$authPath ne ""}]
set passChecked [expr {$passPath ne ""}]

proc updateSchedulerButtons {} {
    global schedExists
    pack forget .root.scheduler.create
    pack forget .root.scheduler.remove
    if {$schedExists} {
        pack .root.scheduler.remove -fill x
    } else {
        pack .root.scheduler.create -fill x
    }
}

frame .root -padx 18 -pady 18
pack .root -fill both -expand 1
label .root.title -text "Proton security backup reminder" -font "TkDefaultFont 16 bold" -anchor w
pack .root.title -fill x
message .root.intro -width 570 -anchor w -justify left -text "Faça o backup de suas chaves desse mês.\n\nExporte os arquivos com ou sem senha. Recomendável: sem senha, porque este app já cria um backup criptografado com age.\n\nSalve o resultado em local seguro, preferencialmente um drive.\n\nSalve a chave privada em local seguro, preferencialmente fisicamente."
pack .root.intro -fill x -pady {10 12}

frame .root.auth
checkbutton .root.auth.chk -text "Proton Authenticator" -variable authChecked -state disabled
button .root.auth.btn -text "Upload" -command {
    set f [tk_getOpenFile -title "Selecione o export do Proton Authenticator"]
    if {$f ne ""} { set authPath $f; set authChecked 1; .root.auth.path configure -text [shortpath $authPath]; sendcmd AUTH [b64e $authPath] }
}
label .root.auth.path -text [shortpath $authPath] -anchor w
pack .root.auth.chk -side left
pack .root.auth.btn -side right
pack .root.auth.path -side left -fill x -expand 1 -padx 12
pack .root.auth -fill x -pady 4

frame .root.pass
checkbutton .root.pass.chk -text "Proton Pass" -variable passChecked -state disabled
button .root.pass.btn -text "Upload" -command {
    set f [tk_getOpenFile -title "Selecione o export do Proton Pass"]
    if {$f ne ""} { set passPath $f; set passChecked 1; .root.pass.path configure -text [shortpath $passPath]; sendcmd PASS [b64e $passPath] }
}
label .root.pass.path -text [shortpath $passPath] -anchor w
pack .root.pass.chk -side left
pack .root.pass.btn -side right
pack .root.pass.path -side left -fill x -expand 1 -padx 12
pack .root.pass -fill x -pady 4

frame .root.sep -height 1 -background #cccccc
pack .root.sep -fill x -pady 12

button .root.generate -text "Gerar backup criptografado" -command {
    if {$authPath eq "" || $passPath eq ""} { tk_messageBox -title "Arquivos pendentes" -message "Selecione os exports do Proton Authenticator e do Proton Pass antes de gerar o backup." -icon info; return }
    set opts [list -title "Salvar backup criptografado" -initialfile $defaultName]
    if {$lastDir ne ""} { lappend opts -initialdir $lastDir }
    set out [tk_getSaveFile {*}$opts]
    if {$out ne ""} { set lastDir [file dirname $out]; sendcmd BACKUP [b64e $authPath] [b64e $passPath] [b64e $out] }
}
pack .root.generate -fill x -pady 6

frame .root.keys
button .root.keys.cfg -text "Configurar criptografia" -command { sendcmd CONFIG }
button .root.keys.open -text "Abrir local de chave pública" -command { sendcmd OPENKEY }
pack .root.keys.cfg -side left -fill x -expand 1 -padx {0 4}
pack .root.keys.open -side left -fill x -expand 1 -padx {4 0}
pack .root.keys -fill x -pady 4
label .root.keystatus -text $keyStatus -anchor w
pack .root.keystatus -fill x -pady 4
frame .root.scheduler
button .root.scheduler.create -text "Criar scheduler mensal" -command { sendcmd SCHED }
button .root.scheduler.remove -text "Remover scheduler mensal" -command { sendcmd UNSCHED }
updateSchedulerButtons
pack .root.scheduler -fill x -pady 8

proc readstdin {} {
    if {[gets stdin line] < 0} { return }
    set parts [split $line "\t"]
    set cmd [lindex $parts 0]
    if {$cmd eq "MSG"} {
        tk_messageBox -title [b64d [lindex $parts 1]] -message [b64d [lindex $parts 2]] -icon info
    } elseif {$cmd eq "SETKEY"} {
        .root.keystatus configure -text [b64d [lindex $parts 1]]
    } elseif {$cmd eq "SCHEDSTATE"} {
        set ::schedExists [expr {[lindex $parts 1] eq "1"}]
        updateSchedulerButtons
    }
}
fileevent stdin readable readstdin
wm protocol . WM_DELETE_WINDOW { sendcmd EXIT; destroy . }
`
