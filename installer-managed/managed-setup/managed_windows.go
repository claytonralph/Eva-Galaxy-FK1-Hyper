// Copyright 2026 VTM Labs. SPDX-License-Identifier: Apache-2.0
package main

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// Do not use PATH or an inherited SystemRoot to resolve a privileged executable.
func systemPS() (string, error) {
	buf := make([]uint16, 32768)
	n, _, e := syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW").Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 || n >= uintptr(len(buf)) {
		return "", fmt.Errorf("system directory: %v", e)
	}
	return filepath.Join(syscall.UTF16ToString(buf[:n]), `WindowsPowerShell\v1.0\powershell.exe`), nil
}
func encoded(s string) string {
	u := utf16.Encode([]rune(s))
	b := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}
func psRun(ps, script string, extra ...string) (string, error) {
	c := exec.Command(ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded(script))
	c.Dir = filepath.Dir(ps)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	for _, v := range os.Environ() {
		k := strings.ToUpper(strings.SplitN(v, "=", 2)[0])
		if !strings.HasPrefix(k, "FK1_SETUP_") && k != "PATH" && k != "PSMODULEPATH" && k != "SYSTEMROOT" && k != "WINDIR" && k != "COMSPEC" {
			c.Env = append(c.Env, v)
		}
	}
	sysdir := filepath.Dir(filepath.Dir(filepath.Dir(ps)))
	windir := filepath.Dir(sysdir)
	c.Env = append(c.Env, "PATH="+sysdir+";"+windir+";"+filepath.Dir(ps), "PSModulePath="+filepath.Join(filepath.Dir(ps), "Modules"), "SystemRoot="+windir, "windir="+windir, "ComSpec="+filepath.Join(sysdir, "cmd.exe"))
	c.Env = append(c.Env, extra...)
	b, e := c.CombinedOutput()
	if e != nil {
		return strings.TrimSpace(string(b)), fmt.Errorf("%v: %s", e, strings.TrimSpace(string(b)))
	}
	return strings.TrimSpace(string(b)), nil
}

// Resolve the installation directory from Windows, not from a user-supplied drive.
const prepare = `$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue';
$who=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent());if(-not $who.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Administrator approval required'}
if(-not [Environment]::Is64BitProcess -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64'){throw 'Windows x64 required'}
$base=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles);$drive=[IO.Path]::GetPathRoot([Environment]::SystemDirectory)
if(-not $base -or [IO.Path]::GetPathRoot($base) -ine $drive -or $base -ieq $drive){throw 'Protected Program Files location required'}
$letter=$drive.TrimEnd('\');$v=@(Get-CimInstance Win32_Volume|Where-Object {$_.DriveLetter -ieq $letter -and $_.DriveType -eq 3 -and $_.FileSystem -eq 'NTFS'});if($v.Count -ne 1){throw 'Fixed local NTFS system volume required'}
$ti=[Security.Principal.NTAccount]::new('NT SERVICE','TrustedInstaller').Translate([Security.Principal.SecurityIdentifier]).Value
$cur=Get-Item -LiteralPath $base -Force
while($null -ne $cur){
 if(($cur.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Reparse installation path refused'}
 $trusted=@('S-1-5-18','S-1-5-32-544');if($cur.FullName -ieq $base -or $cur.FullName -ieq $drive){$trusted+=@($ti)}
 $acl=Get-Acl -LiteralPath $cur.FullName;if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw ('Untrusted installation parent: '+$cur.FullName)}
 $mask=0x000D0156;if($cur.FullName -ieq $drive){$mask=0x000D0040}
 foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $trusted -and (($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0) -and (([int64]$ace.FileSystemRights -band $mask) -ne 0)){throw ('Untrusted installation parent permissions: '+$cur.FullName)}}
 $cur=$cur.Parent
}
$stage=Join-Path $base ('FK1Setup-'+[guid]::NewGuid().ToString('N'));$sd=New-Object Security.AccessControl.DirectorySecurity;$sd.SetSecurityDescriptorSddlForm('O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)');$null=[IO.Directory]::CreateDirectory($stage,$sd);Write-Output $stage`
const execute = `$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';$stage=$env:FK1_SETUP_STAGE;$action=$env:FK1_SETUP_ACTION;$account=$env:FK1_SETUP_ACCOUNT;
$base=[Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
if((Split-Path -Parent $stage) -ine $base -or (Split-Path -Leaf $stage) -notmatch '^FK1Setup-[0-9a-f]{32}$' -or $action -notin @('Install','Status','Retire')){throw 'Invalid staged operation'}
$trusted=@('S-1-5-18','S-1-5-32-544');$owner=[Security.Principal.SecurityIdentifier]::new('S-1-5-32-544');
foreach($p in @(Get-Item -LiteralPath $stage; Get-ChildItem -LiteralPath $stage -Force -Recurse)){if(($p.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Reparse stage refused'};$acl=Get-Acl -LiteralPath $p.FullName;foreach($ace in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($ace.AccessControlType -eq 'Allow' -and $ace.IdentityReference.Value -notin $trusted){throw 'Unexpected staging ACL'}};$acl.SetOwner($owner);Set-Acl -LiteralPath $p.FullName -AclObject $acl}
$controller=Join-Path $stage 'source\Deploy-Managed.ps1';if((Get-FileHash -LiteralPath $controller).Hash -ne $env:FK1_SETUP_CONTROLLER){throw 'Controller hash mismatch'}
& $controller -Action $action -ApplicationSID $account -InstallConsent 'INSTALL FK1 HYPER'
if(-not $?){throw 'Installation operation failed'}`

func managed(action, account string, progress func(string)) (string, error) {
	if action != "Install" && action != "Status" && action != "Retire" {
		return "", fmt.Errorf("invalid action")
	}
	if action == "Install" && !validSID(account) {
		return "", fmt.Errorf("Local Windows user SID required")
	}
	progress("Verifying embedded installer and security components...")
	files, e := verifyBundle(bundle)
	if e != nil {
		return "", fmt.Errorf("Embedded payload verification: %w", e)
	}
	ps, e := systemPS()
	if e != nil {
		return "", e
	}
	progress("Checking Windows and protected installation folder...")
	stage, e := psRun(ps, prepare)
	if e != nil {
		return "", fmt.Errorf("Protected installation preflight: %w", e)
	}
	if !validStage(stage) || !filepath.IsAbs(stage) {
		return "", fmt.Errorf("unexpected stage path: %q", stage)
	}
	progress("Staging verified application components...")
	if e = stageBundle(stage, files); e != nil {
		return "", fmt.Errorf("Component staging failed at %s: %w", stage, e)
	}
	progress("Configuring security services: " + action + "...")
	out, e := psRun(ps, execute, "FK1_SETUP_STAGE="+stage, "FK1_SETUP_ACTION="+action, "FK1_SETUP_ACCOUNT="+account, "FK1_SETUP_CONTROLLER="+expected["source/Deploy-Managed.ps1"])
	// The stage is newly created in a verified administrator-only directory. Keep diagnostics there.
	logPath := filepath.Join(stage, "installation.log")
	logResult := "Installation log could not be saved. Copy the error dialog. "
	if f, le := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600); le == nil {
		_, we := f.WriteString(out)
		ce := f.Close()
		if we == nil && ce == nil {
			logResult = "Installation log: " + logPath
		}
	}
	if e != nil {
		return "", fmt.Errorf("Security component deployment: %w\n%s", e, logResult)
	}
	return out + "\nVerified staging retained at " + stage, nil
}
