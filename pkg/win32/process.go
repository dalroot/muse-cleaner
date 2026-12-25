package win32

import (
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	procCreateSnapshot  = kernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW = kernel32.NewProc("Process32FirstW")
	procProcess32NextW  = kernel32.NewProc("Process32NextW")
	procOpenProcess     = kernel32.NewProc("OpenProcess")
	procQueryFullImage  = kernel32.NewProc("QueryFullProcessImageNameW")
	procGetProcessTimes = kernel32.NewProc("GetProcessTimes")
	procTerminate       = kernel32.NewProc("TerminateProcess")
	procEnumWindows     = user32.NewProc("EnumWindows")
	procGetWindowThread = user32.NewProc("GetWindowThreadProcessId")
	procPostMessageW    = user32.NewProc("PostMessageW")
)

const (
	th32csSnapProcess   = 0x00000002
	processQueryLimited = 0x1000
	processTerminate    = 0x0001
	invalidHandle       = ^uintptr(0)
	wmClose             = 0x0010
)

// ProcessInfo is one process from a Toolhelp32 snapshot.
type ProcessInfo struct {
	PID          uint32
	ParentPID    uint32
	Name         string // image base name, e.g. Muse.Root.exe
	Path         string // full image path when readable
	CreationTime uint64 // FILETIME ticks when readable (0 if inaccessible)
}

// ListProcesses returns a Toolhelp32 snapshot with full image paths where
// the process token allows reading them.
func ListProcesses() []ProcessInfo {
	snap, _, _ := procCreateSnapshot.Call(th32csSnapProcess, 0)
	if snap == invalidHandle {
		return nil
	}
	defer procCloseHandle.Call(snap)
	var entry struct {
		Size            uint32
		CntUsage        uint32
		ProcessID       uint32
		DefaultHeapID   uintptr
		ModuleID        uint32
		CntThreads      uint32
		ParentProcessID uint32
		PriClassBase    int32
		Flags           uint32
		ExeFile         [260]uint16
	}
	entry.Size = uint32(unsafe.Sizeof(entry))
	var out []ProcessInfo
	r, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&entry)))
	for r != 0 {
		p := ProcessInfo{
			PID:       entry.ProcessID,
			ParentPID: entry.ParentProcessID,
			Name:      utf16Str(entry.ExeFile[:]),
		}
		p.Path, p.CreationTime = processIdentity(p.PID)
		out = append(out, p)
		r, _, _ = procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&entry)))
	}
	return out
}

func processIdentity(pid uint32) (string, uint64) {
	h, _, _ := procOpenProcess.Call(processQueryLimited, 0, uintptr(pid))
	if h == 0 {
		return "", 0
	}
	defer procCloseHandle.Call(h)
	var path string
	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r, _, _ := procQueryFullImage.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 {
		path = utf16Str(buf[:size])
	}
	var ct, et, kt, ut uint64
	if ok, _, _ := procGetProcessTimes.Call(h, uintptr(unsafe.Pointer(&ct)), uintptr(unsafe.Pointer(&et)), uintptr(unsafe.Pointer(&kt)), uintptr(unsafe.Pointer(&ut))); ok != 0 {
		return path, ct
	}
	return path, 0
}

// ProcessImagePath returns the full image path for a PID, or "".
func ProcessImagePath(pid uint32) string {
	p, _ := processIdentity(pid)
	return p
}

// IsImageRunning reports whether any process with the image base name runs.
func IsImageRunning(image string) bool {
	for _, p := range ListProcesses() {
		if strings.EqualFold(p.Name, image) {
			return true
		}
	}
	return false
}

// FindByImage returns processes whose base name matches any of images.
func FindByImage(images ...string) []ProcessInfo {
	set := map[string]bool{}
	for _, im := range images {
		set[strings.ToLower(im)] = true
	}
	var out []ProcessInfo
	for _, p := range ListProcesses() {
		if set[strings.ToLower(p.Name)] {
			out = append(out, p)
		}
	}
	return out
}

// processTree returns root PIDs plus all descendants (children first).
func processTree(roots []uint32, all []ProcessInfo) []uint32 {
	children := map[uint32][]uint32{}
	for _, p := range all {
		children[p.ParentPID] = append(children[p.ParentPID], p.PID)
	}
	var order []uint32
	var walk func(pid uint32)
	seen := map[uint32]bool{}
	walk = func(pid uint32) {
		if seen[pid] {
			return
		}
		seen[pid] = true
		for _, c := range children[pid] {
			walk(c)
		}
		order = append(order, pid)
	}
	for _, r := range roots {
		walk(r)
	}
	return order
}

var (
	enumMu         sync.Mutex
	enumTargetPIDs map[uint32]bool
	enumWindows    []uintptr
)

func enumWindowsCallback(hwnd uintptr, _ uintptr) uintptr {
	var pid uint32
	procGetWindowThread.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if enumTargetPIDs[pid] {
		enumWindows = append(enumWindows, hwnd)
	}
	return 1
}

// CloseProcessTree gracefully closes (WM_CLOSE to top-level windows) then
// terminates the full process trees rooted at the named images. Returns the
// PIDs that were terminated.
func CloseProcessTree(images ...string) []uint32 {
	all := ListProcesses()
	var roots []uint32
	set := map[string]bool{}
	for _, im := range images {
		set[strings.ToLower(im)] = true
	}
	for _, p := range all {
		if set[strings.ToLower(p.Name)] {
			roots = append(roots, p.PID)
		}
	}
	if len(roots) == 0 {
		return nil
	}
	tree := processTree(roots, all)
	byPID := make(map[uint32]ProcessInfo, len(all))
	for _, p := range all {
		byPID[p.PID] = p
	}

	// Graceful: WM_CLOSE to windows owned by tree processes.
	enumMu.Lock()
	enumTargetPIDs = map[uint32]bool{}
	for _, pid := range tree {
		enumTargetPIDs[pid] = true
	}
	enumWindows = nil
	cb := syscall.NewCallback(enumWindowsCallback)
	procEnumWindows.Call(cb, 0)
	windowsToClose := append([]uintptr(nil), enumWindows...)
	enumTargetPIDs = nil
	enumWindows = nil
	enumMu.Unlock()
	for _, hwnd := range windowsToClose {
		procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		alive := false
		for _, p := range ListProcesses() {
			if enumAlive(p.PID, tree) {
				alive = true
				break
			}
		}
		if !alive {
			return tree
		}
		time.Sleep(150 * time.Millisecond)
	}

	// Force: terminate children first (tree is already children-first),
	// revalidating PID identity (creation time + base name) to guard
	// against PID reuse between snapshot and termination.
	var terminated []uint32
	for _, pid := range tree {
		orig := byPID[pid]
		curPath, curCT := processIdentity(pid)
		if orig.CreationTime != 0 && curCT != 0 && curCT != orig.CreationTime {
			continue
		}
		if orig.Name != "" && curPath != "" && !strings.EqualFold(filepath.Base(curPath), orig.Name) {
			continue
		}
		h, _, _ := procOpenProcess.Call(processTerminate, 0, uintptr(pid))
		if h != 0 {
			procTerminate.Call(h, 1)
			procCloseHandle.Call(h)
			terminated = append(terminated, pid)
		}
	}
	return terminated
}

func enumAlive(pid uint32, tree []uint32) bool {
	for _, t := range tree {
		if t == pid {
			return true
		}
	}
	return false
}
