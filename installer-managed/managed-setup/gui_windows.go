// Copyright 2026 VTM Labs. Licensed under Apache-2.0.
package main

import (
	_ "embed"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

var u = syscall.NewLazyDLL("user32.dll")
var k = syscall.NewLazyDLL("kernel32.dll")
var g = syscall.NewLazyDLL("gdi32.dll")
var s = syscall.NewLazyDLL("shell32.dll")
var o = syscall.NewLazyDLL("ole32.dll")
var cc = syscall.NewLazyDLL("comctl32.dll")
var window, edit, info, bar, installBtn, removeBtn, browseBtn, launchBtn, closeBtn uintptr
var busy, installed bool
var requestedSID, requestedAction string
var elevatedChild bool
var childExit = 1
var navyBrush, fieldBrush, uiFont, titleFont uintptr

// COLORREF stores RGB in little-endian order. Exact FK-1 family palette.
func rgb(r, g, b uintptr) uintptr { return r | g<<8 | b<<16 }

var navy = rgb(9, 24, 46)
var panelColor = rgb(17, 40, 71)
var fieldColor = rgb(28, 58, 96)
var foreground = rgb(229, 234, 243)
var muted = rgb(166, 181, 204)
var outline = rgb(81, 121, 168)
var blue = rgb(33, 121, 233)

type rect struct{ Left, Top, Right, Bottom int32 }
type drawItem struct {
	Type, ID, Item, Action, State uint32
	Hwnd, DC                      uintptr
	Bounds                        rect
	Data                          uintptr
}

//go:embed fk1-hyper.ico
var productICO []byte
var productIcon uintptr

// Decode only a bounds-checked 48px icon entry from the compiled-in ICO.
func loadProductIcon() uintptr {
	if len(productICO) < 6 || binary.LittleEndian.Uint16(productICO[2:4]) != 1 {
		return 0
	}
	count := int(binary.LittleEndian.Uint16(productICO[4:6]))
	if count > (len(productICO)-6)/16 {
		return 0
	}
	for i := 0; i < count; i++ {
		e := productICO[6+i*16 : 6+(i+1)*16]
		if e[0] != 48 || e[1] != 48 {
			continue
		}
		n := uint64(binary.LittleEndian.Uint32(e[8:12]))
		off := uint64(binary.LittleEndian.Uint32(e[12:16]))
		if n == 0 || off > uint64(len(productICO)) || n > uint64(len(productICO))-off {
			return 0
		}
		return call(u, "CreateIconFromResourceEx", uintptr(unsafe.Pointer(&productICO[off])), uintptr(n), 1, 0x00030000, 48, 48, 0)
	}
	return 0
}
func drawLogo(d *drawItem) {
	call(u, "FillRect", d.DC, uintptr(unsafe.Pointer(&d.Bounds)), navyBrush)
	if productIcon != 0 {
		call(u, "DrawIconEx", d.DC, 3, 0, productIcon, 48, 48, 0, 0, 3)
	}
}
func drawButton(d *drawItem) {
	fill, edge, fg := fieldColor, outline, foreground
	if d.ID == idInstall {
		fill = rgb(23, 105, 207)
		edge = rgb(121, 188, 255)
	}
	if d.State&4 != 0 {
		fill = panelColor
		fg = muted
		edge = rgb(75, 101, 131)
	} else if d.State&1 != 0 {
		fill = rgb(18, 48, 88)
	} else if d.State&0x40 != 0 {
		fill = rgb(49, 87, 126)
	}
	call(u, "FillRect", d.DC, uintptr(unsafe.Pointer(&d.Bounds)), navyBrush)
	brush := call(g, "CreateSolidBrush", fill)
	pen := call(g, "CreatePen", 0, 1, edge)
	oldB := call(g, "SelectObject", d.DC, brush)
	oldP := call(g, "SelectObject", d.DC, pen)
	call(g, "RoundRect", d.DC, uintptr(d.Bounds.Left), uintptr(d.Bounds.Top), uintptr(d.Bounds.Right), uintptr(d.Bounds.Bottom), 10, 10)
	call(g, "SelectObject", d.DC, oldB)
	call(g, "SelectObject", d.DC, oldP)
	call(g, "DeleteObject", brush)
	call(g, "DeleteObject", pen)
	oldF := call(g, "SelectObject", d.DC, uiFont)
	call(g, "SetBkMode", d.DC, 1)
	call(g, "SetTextColor", d.DC, fg)
	r := d.Bounds
	call(u, "DrawTextW", d.DC, ptr(text(d.Hwnd)), ^uintptr(0), uintptr(unsafe.Pointer(&r)), 0x25)
	call(g, "SelectObject", d.DC, oldF)
	if d.State&0x10 != 0 && d.State&4 == 0 {
		r.Left += 4
		r.Right -= 4
		r.Top += 4
		r.Bottom -= 4
		call(u, "DrawFocusRect", d.DC, uintptr(unsafe.Pointer(&r)))
	}
}

var installedRoot string
var stateMu sync.Mutex
var latest string
var lastErr error
var actionDone string

const setupTitle = "Eva-Galaxy Fk1-Hyper 1.0 | Setup R3"

const wmProgress = 0x8001
const wmDone = 0x8002
const idBrowse = 101
const idInstall = 102
const idRemove = 103
const idLaunch = 104
const idClose = 105

func wstr(s string) *uint16 { p, _ := syscall.UTF16PtrFromString(s); return p }

var stringsKeep []*uint16

func ptr(s string) uintptr {
	p := wstr(s)
	stringsKeep = append(stringsKeep, p)
	return uintptr(unsafe.Pointer(p))
}

//go:uintptrescapes
func call(d *syscall.LazyDLL, n string, a ...uintptr) uintptr {
	r, _, _ := d.NewProc(n).Call(a...)
	return r
}
func msg(h, m, w, l uintptr) uintptr { return call(u, "SendMessageW", h, m, w, l) }
func set(h uintptr, t string)        { call(u, "SetWindowTextW", h, ptr(t)) }
func text(h uintptr) string {
	buf := make([]uint16, 32768)
	n := call(u, "GetWindowTextW", h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return syscall.UTF16ToString(buf[:n])
}
func enable(h uintptr, b bool) {
	var v uintptr
	if b {
		v = 1
	}
	call(u, "EnableWindow", h, v)
}
func dialog(t string, flags uintptr) uintptr {
	return call(u, "MessageBoxW", window, ptr(t), ptr(setupTitle), flags)
}
func control(cl, t string, x, y, w, h int, style, id uintptr) uintptr {
	if cl == "BUTTON" {
		style = (style &^ 0xf) | 0xb
	} // native owner-drawn button, keyboard/command handling retained
	hnd := call(u, "CreateWindowExW", 0, ptr(cl), ptr(t), 0x50000000|style, uintptr(x), uintptr(y), uintptr(w), uintptr(h), window, id, 0, 0)
	if hnd == 0 {
		panic("Cannot create " + cl)
	}
	msg(hnd, 0x30, uiFont, 1)
	return hnd
}

type browseInfo struct {
	owner, root, display, title uintptr
	flags                       uint32
	callback, param             uintptr
	image                       int32
}

func browse() {
	dialog("Installs the bundled application, protected storage service and isolated signer. Windows will request administrator approval. No separate runtime or disk setup is required.", 0x40)
}
func ownSID() (string, error) {
	t, e := syscall.OpenCurrentProcessToken()
	if e != nil {
		return "", e
	}
	defer t.Close()
	x, e := t.GetTokenUser()
	if e != nil {
		return "", e
	}
	sid, e := x.User.Sid.String()
	if e != nil || !validSID(sid) {
		return "", fmt.Errorf("A local Windows account is required")
	}
	return sid, nil
}
func elevated() bool {
	g, e := syscall.StringToSid("S-1-5-32-544")
	if e != nil {
		return false
	}
	var m int32
	r, _, _ := syscall.NewLazyDLL("advapi32.dll").NewProc("CheckTokenMembership").Call(0, uintptr(unsafe.Pointer(g)), uintptr(unsafe.Pointer(&m)))
	return r != 0 && m != 0
}

type shellExecuteInfo struct {
	cbSize, mask                      uint32
	hwnd                              uintptr
	verb, file, parameters, directory *uint16
	show                              int32
	instance, idList                  uintptr
	class                             *uint16
	classKey                          uintptr
	hotKey                            uint32
	icon, process                     uintptr
}

func requestElevation(action, sid string) (syscall.Handle, error) {
	if !validSID(sid) || (action != "Install" && action != "Retire") {
		return 0, fmt.Errorf("Invalid installation request")
	}
	exe, e := os.Executable()
	if e != nil {
		return 0, e
	}
	si := shellExecuteInfo{mask: 0x40 | 0x100, hwnd: window, verb: wstr("runas"), file: wstr(exe), parameters: wstr("--approved-operation " + action + " " + sid), directory: wstr(filepath.Dir(exe)), show: 1}
	si.cbSize = uint32(unsafe.Sizeof(si))
	r, _, err := s.NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&si)))
	runtime.KeepAlive(&si)
	if r == 0 || si.process == 0 {
		return 0, fmt.Errorf("Administrator approval cancelled or unavailable: %v", err)
	}
	return syscall.Handle(si.process), nil
}

// Only the original non-elevated user writes the user's Start-menu shortcut.
// The controller creates no privileged files in a user-writable directory.
func finishUserInstall() (string, error) {
	if elevated() {
		return "", fmt.Errorf("Installation completed; reopen setup normally to create the user shortcut")
	}
	ps, e := systemPS()
	if e != nil {
		return "", e
	}
	return psRun(ps, `$ErrorActionPreference='Stop';$root=Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)) 'Eva-Galaxy Fk1-Hyper';$marker=Join-Path $root 'deployment.complete';if([IO.File]::ReadAllText($marker) -cne 'FK1-HYPER-DEPLOYMENT-COMPLETE-v1'){throw 'Deployment not complete'};
 $file=Join-Path $root 'launch-account.txt';$item=Get-Item -LiteralPath $file;if($item.Length -gt 100 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Invalid launch metadata'};$account=[IO.File]::ReadAllText($file);
 $menu=[Environment]::GetFolderPath([Environment+SpecialFolder]::Programs);if(-not $menu){throw 'Start menu unavailable'};$path=Join-Path $menu 'Eva-Galaxy Fk1-Hyper.lnk';if(Test-Path -LiteralPath $path){throw 'Existing shortcut refused; do not overwrite an existing file'};
 $launch=Join-Path $root 'Launch-Fk1-Hyper.exe';if($account -ceq 'direct'){$p=Start-Process -FilePath $launch -ArgumentList '--preflight' -PassThru;$null=$p.Handle;if(-not $p.WaitForExit(180000)){throw 'Application preflight timed out'};if($p.ExitCode -ne 0){throw ('Application preflight failed: '+$p.ExitCode)};$p.Dispose()};$shell=New-Object -ComObject WScript.Shell;$link=$shell.CreateShortcut($path);
 if($account -ceq 'direct'){$link.TargetPath=$launch;$link.WorkingDirectory=$root}
 else{if($account -cnotmatch ('^'+[regex]::Escape([Environment]::MachineName)+'\\fka[0-9a-f]{12}$')){throw 'Invalid standard account target'};$link.TargetPath=Join-Path ([Environment]::SystemDirectory) 'runas.exe';$link.Arguments='/profile /user:'+$account+' "\"'+$launch+'\""';$link.WorkingDirectory=[Environment]::SystemDirectory};
 $link.Description='Eva-Galaxy Fk1-Hyper 1.0';$link.Save();Write-Output 'Open Eva-Galaxy Fk1-Hyper from the Start menu. If Windows requests the application password, use the password chosen during installation.'`)
}
func begin(action string) {
	if busy {
		return
	}
	account := requestedSID
	if !elevatedChild {
		if elevated() {
			dialog("Open Setup normally (not Run as administrator). Windows will request approval automatically.", 0x30)
			return
		}
		var err error
		account, err = ownSID()
		if err != nil {
			dialog(err.Error(), 0x10)
			return
		}
		prompt := "Install Eva-Galaxy Fk1-Hyper? Setup configures a Windows durability service and a separate signer account. It will not format or repartition your disks."
		if action == "Retire" {
			prompt = "Stop and remove FK1 Hyper's startup registrations? Your identity and data will be retained."
		}
		if dialog(prompt, 0x24) != 6 {
			return
		}
		h, err := requestElevation(action, account)
		if err != nil {
			dialog(err.Error(), 0x10)
			return
		}
		busy = true
		for _, x := range []uintptr{installBtn, removeBtn, closeBtn} {
			if x != 0 {
				enable(x, false)
			}
		}
		set(info, "Installing application and security components...")
		msg(bar, 0x402, 20, 0)
		go func() {
			defer syscall.CloseHandle(h)
			var code uint32
			_, waitErr := syscall.WaitForSingleObject(h, syscall.INFINITE)
			if waitErr == nil {
				waitErr = syscall.GetExitCodeProcess(h, &code)
			}
			var out string
			if waitErr == nil && code != 0 {
				waitErr = fmt.Errorf("Installation stopped (exit %d). The elevated setup window displayed the specific error. Do not retry repeatedly. If a protected installation log was created, retain it; no existing deployment will be overwritten.", code)
			}
			if waitErr == nil && action == "Install" {
				out, waitErr = finishUserInstall()
			}
			if waitErr == nil && action == "Retire" {
				out = "Startup services removed. Your identity and data were retained."
			}
			stateMu.Lock()
			lastErr = waitErr
			actionDone = action
			latest = out
			stateMu.Unlock()
			call(u, "PostMessageW", window, wmDone, 0, 0)
		}()
		return
	}
	if !elevated() || action != requestedAction || !validSID(account) {
		dialog("Administrator approval and a valid installation request are required.", 0x10)
		return
	}
	busy = true
	for _, h := range []uintptr{installBtn, removeBtn, closeBtn} {
		if h != 0 {
			enable(h, false)
		}
	}
	set(info, "Preparing installation...")
	msg(bar, 0x402, 10, 0)
	go func() {
		out, err := managed(action, account, func(t string) {
			stateMu.Lock()
			latest = t
			stateMu.Unlock()
			call(u, "PostMessageW", window, wmProgress, 0, 0)
		})
		stateMu.Lock()
		lastErr = err
		actionDone = action
		latest = out
		stateMu.Unlock()
		call(u, "PostMessageW", window, wmDone, 0, 0)
	}()
}
func wndproc(h, m, w, l uintptr) uintptr {
	switch m {
	case 0x135, 0x138: // WM_CTLCOLORBTN / STATIC
		call(g, "SetTextColor", w, foreground)
		call(g, "SetBkColor", w, navy)
		return navyBrush
	case 0x133: // WM_CTLCOLOREDIT
		call(g, "SetTextColor", w, foreground)
		call(g, "SetBkColor", w, fieldColor)
		return fieldBrush
	case 0x2b: // WM_DRAWITEM
		if l != 0 {
			d := (*drawItem)(unsafe.Pointer(l))
			if d.Type == 5 && d.ID == 108 {
				drawLogo(d)
				return 1
			}
			if d.Type == 4 {
				drawButton(d)
				return 1
			}
		}
	case 0x111:
		switch w & 0xffff {
		case 106:
			if w>>16 == 0x300 && !busy {
				installed = false
				enable(launchBtn, true)
			}
		case idBrowse:
			browse()
		case idInstall:
			begin("Install")
		case idRemove:
			begin("Retire")
		case idLaunch:
			begin("Status")
		case idClose:
			if !busy {
				call(u, "DestroyWindow", h)
			}
		}
		return 0
	case wmProgress:
		stateMu.Lock()
		t := latest
		stateMu.Unlock()
		set(info, t)
		msg(bar, 0x402, 45, 0)
		return 0
	case wmDone:
		stateMu.Lock()
		err, a, out := lastErr, actionDone, latest
		stateMu.Unlock()
		busy = false
		if elevatedChild {
			if err != nil {
				childExit = 1
				dialog(err.Error()+"\n\nPress Ctrl+C while this error box is open to copy the complete diagnostic before closing it.", 0x10)
			} else {
				childExit = 0
			}
			call(u, "DestroyWindow", h)
			return 0
		}
		for _, h := range []uintptr{installBtn, removeBtn, closeBtn} {
			if h != 0 {
				enable(h, true)
			}
		}
		if err != nil {
			msg(bar, 0x402, 0, 0)
			set(info, "Operation stopped. See the error details. No existing files were automatically removed.")
			dialog(err.Error(), 0x10)
		} else {
			msg(bar, 0x402, 100, 0)
			set(info, a+" completed.")
			dialog(out, 0x40)
		}
		return 0
	case 0x10:
		if !busy {
			call(u, "DestroyWindow", h)
		}
		return 0
	case 2:
		call(u, "PostQuitMessage", 0)
		return 0
	}
	return call(u, "DefWindowProcW", h, m, w, l)
}

type wc struct {
	style                                           uint32
	proc                                            uintptr
	clsExtra, wndExtra                              int32
	instance, icon, cursor, background, menu, class uintptr
}
type winMsg struct {
	hwnd           uintptr
	message        uint32
	wparam, lparam uintptr
	time           uint32
	x, y           int32
	private        uint32
}

func main() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if len(os.Args) != 1 {
		if len(os.Args) != 4 || os.Args[1] != "--approved-operation" || (os.Args[2] != "Install" && os.Args[2] != "Retire") || !validSID(os.Args[3]) || !elevated() {
			os.Exit(2)
		}
		requestedAction = os.Args[2]
		requestedSID = os.Args[3]
		elevatedChild = true
	}
	call(o, "CoInitializeEx", 0, 2)
	defer call(o, "CoUninitialize")
	call(cc, "InitCommonControls")
	inst := call(k, "GetModuleHandleW", 0)
	navyBrush = call(g, "CreateSolidBrush", navy)
	fieldBrush = call(g, "CreateSolidBrush", fieldColor)
	defer call(g, "DeleteObject", navyBrush)
	defer call(g, "DeleteObject", fieldBrush)
	uiFont = call(g, "CreateFontW", uintptr(^uint32(15)), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, ptr("Segoe UI"))
	titleFont = call(g, "CreateFontW", uintptr(^uint32(21)), 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 5, 0, ptr("Segoe UI"))
	if uiFont == 0 {
		uiFont = call(g, "GetStockObject", 17)
	}
	if titleFont == 0 {
		titleFont = uiFont
	}

	productIcon = loadProductIcon()
	if productIcon != 0 {
		defer call(u, "DestroyIcon", productIcon)
	}
	class := wstr("HVSetupWindowV1")
	stringsKeep = append(stringsKeep, class)
	c := wc{proc: syscall.NewCallback(wndproc), instance: inst, icon: productIcon, cursor: call(u, "LoadCursorW", 0, 32512), background: navyBrush, class: uintptr(unsafe.Pointer(class))}
	if call(u, "RegisterClassW", uintptr(unsafe.Pointer(&c))) == 0 {
		dialog("Unable to register the installer window.", 0x10)
		return
	}
	// Center the fixed-size setup window. Native controls inherit the system font.
	width, height := uintptr(660), uintptr(350)
	sw, sh := call(u, "GetSystemMetrics", 0), call(u, "GetSystemMetrics", 1)
	window = call(u, "CreateWindowExW", 0, uintptr(unsafe.Pointer(class)), ptr(setupTitle), 0x00CA0000, (sw-width)/2, (sh-height)/2, width, height, 0, 0, inst, 0)
	if window == 0 {
		dialog("Unable to open the installer window.", 0x10)
		return
	}
	control("STATIC", "", 20, 10, 54, 48, 0xd, 108)
	heading := control("STATIC", "Eva-Galaxy Fk1-Hyper", 82, 13, 510, 29, 0, 0)
	msg(heading, 0x30, titleFont, 1)
	control("STATIC", "1.0  |  Open Source  |  Setup R3", 82, 45, 510, 24, 0, 0)
	control("STATIC", "Install Eva-Galaxy Fk1-Hyper on this computer.", 20, 91, 570, 26, 0, 0)
	control("STATIC", "The bundled application and its security components are configured automatically.", 20, 122, 570, 42, 0, 0)
	bar = control("msctls_progress32", "", 20, 172, 575, 18, 0, 0)
	ux := syscall.NewLazyDLL("uxtheme.dll")
	call(ux, "SetWindowTheme", bar, ptr(""), ptr(""))
	msg(bar, 0x409, 0, blue)
	msg(bar, 0x2001, 0, fieldColor)
	info = control("STATIC", "Ready to install. Setup R3.", 20, 200, 575, 35, 0, 107)
	installBtn = control("BUTTON", "Install", 20, 235, 160, 32, 0x10001, idInstall)
	removeBtn = control("BUTTON", "Remove services", 190, 235, 155, 32, 0x10000, idRemove)
	closeBtn = control("BUTTON", "Close", 470, 235, 125, 32, 0x10000, idClose)
	call(u, "ShowWindow", window, 5)
	call(u, "UpdateWindow", window)
	if elevatedChild {
		begin(requestedAction)
	}
	var m winMsg
	for {
		r := int32(call(u, "GetMessageW", uintptr(unsafe.Pointer(&m)), 0, 0, 0))
		if r <= 0 {
			break
		}
		if call(u, "IsDialogMessageW", window, uintptr(unsafe.Pointer(&m))) == 0 {
			call(u, "TranslateMessage", uintptr(unsafe.Pointer(&m)))
			call(u, "DispatchMessageW", uintptr(unsafe.Pointer(&m)))
		}
	}
	if elevatedChild {
		os.Exit(childExit)
	}
}
