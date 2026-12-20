// Copyright 2026 VTM Labs. Licensed under Apache-2.0.
package main

import (
	_ "embed"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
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
	return call(u, "MessageBoxW", window, ptr(t), ptr("Eva-Galaxy Fk1-Hyper 1.0 Setup"), flags)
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
	var display [260]uint16
	bi := browseInfo{owner: window, display: uintptr(unsafe.Pointer(&display[0])), title: ptr("Select an existing parent folder. Setup creates the EVA-HYPERVELOCITY-1.0 subfolder."), flags: 0x41}
	id := call(s, "SHBrowseForFolderW", uintptr(unsafe.Pointer(&bi)))
	if id == 0 {
		return
	}
	defer call(o, "CoTaskMemFree", id)
	var path [260]uint16
	if call(s, "SHGetPathFromIDListW", id, uintptr(unsafe.Pointer(&path[0]))) != 0 {
		set(edit, filepath.Join(syscall.UTF16ToString(path[:]), "EVA-HYPERVELOCITY-1.0"))
		installed = false
		enable(launchBtn, false)
	}
}
func begin(action string) {
	if busy {
		return
	}
	root := text(edit)
	if root == "" {
		dialog("Choose an installation folder.", 0x30)
		return
	}
	if action == "uninstall" && dialog("Close the application first. Remove the verified application? Unexpected or modified files will cause removal to be refused.", 0x24) != 6 {
		return
	}
	busy = true
	installed = false
	for _, h := range []uintptr{edit, browseBtn, installBtn, removeBtn, launchBtn, closeBtn} {
		enable(h, false)
	}
	msg(bar, 0x402, 10, 0)
	set(info, "Preparing...")
	go func() {
		operation := action
		if action == "launch" {
			operation = "verify"
		}
		err := setup(operation, root, func(t string) {
			stateMu.Lock()
			latest = t
			stateMu.Unlock()
			call(u, "PostMessageW", window, wmProgress, 0, 0)
		})
		stateMu.Lock()
		lastErr = err
		actionDone = action
		installedRoot = root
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
				enable(launchBtn, false)
			}
		case idBrowse:
			browse()
		case idInstall:
			begin("install")
		case idRemove:
			begin("uninstall")
		case idLaunch:
			if installed && !busy {
				begin("launch")
			}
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
		err, a := lastErr, actionDone
		stateMu.Unlock()
		busy = false
		if err == nil {
			msg(bar, 0x402, 100, 0)
		} else {
			msg(bar, 0x402, 0, 0)
		}
		for _, b := range []uintptr{edit, browseBtn, installBtn, removeBtn, closeBtn} {
			enable(b, true)
		}
		if err != nil {
			set(info, "Operation stopped. Read the error. Partial installation or removal may need manual attention.")
			dialog(err.Error(), 0x10)
		} else if a == "launch" {
			installed = true
			enable(launchBtn, true)
			cmd := exec.Command(appPath(installedRoot))
			cmd.Dir = filepath.Dir(appPath(installedRoot))
			if err := cmd.Start(); err != nil {
				dialog(err.Error(), 0x10)
				set(info, "Application launch failed.")
			} else {
				cmd.Process.Release()
				set(info, "Application process started. Protected operations require elevation.")
			}
		} else if a == "install" {
			installed = true
			enable(launchBtn, true)
			set(info, "Installation verified successfully. Click Launch application.")
		} else {
			set(info, "Application removed successfully.")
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
	// Explicit native automation mode: uses same installer core, no UI prompts.
	if len(os.Args) == 3 && (os.Args[1] == "--test-install" || os.Args[1] == "--test-uninstall" || os.Args[1] == "--test-verify") {
		a := os.Args[1][7:]
		if err := setup(a, os.Args[2], func(string) {}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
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
	width, height := uintptr(630), uintptr(400)
	sw, sh := call(u, "GetSystemMetrics", 0), call(u, "GetSystemMetrics", 1)
	window = call(u, "CreateWindowExW", 0, uintptr(unsafe.Pointer(class)), ptr("Eva-Galaxy Fk1-Hyper 1.0 | Setup"), 0x00CA0000, (sw-width)/2, (sh-height)/2, width, height, 0, 0, inst, 0)
	if window == 0 {
		dialog("Unable to open the installer window.", 0x10)
		return
	}
	control("STATIC", "", 20, 10, 54, 48, 0xd, 108)
	heading := control("STATIC", "Eva-Galaxy Fk1-Hyper", 82, 13, 510, 29, 0, 0)
	msg(heading, 0x30, titleFont, 1)
	control("STATIC", "1.0  |  Setup", 82, 45, 510, 24, 0, 0)
	control("STATIC", "Installation folder (must be new or an exact existing installation):", 20, 82, 570, 20, 0, 0)
	edit = control("EDIT", setupDefault(), 20, 105, 460, 27, 0x00810080, 106)
	browseBtn = control("BUTTON", "Browse...", 490, 105, 105, 27, 0x10000, idBrowse)
	control("STATIC", "Setup installs the bundled desktop and verifies every file. No Python installation required.", 20, 145, 570, 40, 0, 0)
	control("STATIC", "Protected operations require administrator privileges. Use disposable test data only. Setup never elevates automatically.", 20, 190, 570, 40, 0, 0)
	bar = control("msctls_progress32", "", 20, 239, 575, 18, 0, 0)
	// Disable visual styles for the progress control only, so the colour messages apply.
	ux := syscall.NewLazyDLL("uxtheme.dll")
	call(ux, "SetWindowTheme", bar, ptr(""), ptr(""))
	msg(bar, 0x409, 0, blue)
	msg(bar, 0x2001, 0, fieldColor)
	info = control("STATIC", "Ready. Choose a folder, then click Install / Verify.", 20, 265, 575, 38, 0, 107)
	installBtn = control("BUTTON", "Install / Verify", 20, 310, 135, 32, 0x10001, idInstall)
	removeBtn = control("BUTTON", "Uninstall", 165, 310, 105, 32, 0x10000, idRemove)
	launchBtn = control("BUTTON", "Launch application", 280, 310, 180, 32, 0x10000, idLaunch)
	enable(launchBtn, false)
	closeBtn = control("BUTTON", "Close", 470, 310, 125, 32, 0x10000, idClose)
	call(u, "ShowWindow", window, 5)
	call(u, "UpdateWindow", window)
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
}
