package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	defaultDarwinTCCProbeTimeout = 4 * time.Second
	defaultFDAProbeTTL           = 5 * time.Second
	macosFullDiskAccessURL       = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
)

var ErrMacOSPermissionPending = errors.New("waiting for macOS folder permission on host")

type PermissionProbeResult struct {
	Path   string `json:"path"`
	Status string `json:"status"` // "granted", "denied", "timed_out", "missing", "forbidden", "error"
	Error  string `json:"error,omitempty"`
}

type PermissionsStatusResponse struct {
	OS             string `json:"os"`
	FullDiskAccess *bool  `json:"full_disk_access,omitempty"`
	Executable     string `json:"executable,omitempty"`
}

type PermissionsProbeRequest struct {
	Paths []string `json:"paths,omitempty"`
}

type PermissionsProbeResponse struct {
	OS             string                  `json:"os"`
	FullDiskAccess *bool                   `json:"full_disk_access,omitempty"`
	Results        []PermissionProbeResult `json:"results"`
}

func defaultFDAProbePaths(home string) []string {
	var paths []string
	if home != "" {
		paths = append(paths, filepath.Join(home, "Library", "Application Support", "com.apple.TCC", "TCC.db"))
	}
	paths = append(paths, "/Library/Preferences/com.apple.TimeMachine.plist")
	return paths
}

// checkFullDiskAccessAt probes macOS TCC-protected files that require Full Disk Access
// without triggering any interactive macOS permission popup.
func checkFullDiskAccessAt(paths []string) bool {
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		f, err := os.Open(p)
		if err == nil {
			_ = f.Close()
			return true
		}
		if os.IsPermission(err) {
			return false
		}
	}
	return false
}

func (s *Server) checkFullDiskAccessCached() *bool {
	paths := s.fdaProbePaths
	if paths == nil {
		if runtime.GOOS != "darwin" {
			return nil
		}
		paths = defaultFDAProbePaths(s.homeDir)
	}

	s.fdaCheckMu.Lock()
	if !s.fdaCheckedAt.IsZero() && time.Since(s.fdaCheckedAt) < defaultFDAProbeTTL {
		val := s.cachedFDA
		s.fdaCheckMu.Unlock()
		return &val
	}
	s.fdaCheckMu.Unlock()

	val := checkFullDiskAccessAt(paths)

	s.fdaCheckMu.Lock()
	s.cachedFDA = val
	s.fdaCheckedAt = time.Now()
	s.fdaCheckMu.Unlock()
	return &val
}

func (s *Server) effectiveDirOpenTimeout() time.Duration {
	if s.dirOpenTimeout > 0 {
		return s.dirOpenTimeout
	}
	if runtime.GOOS == "darwin" {
		return defaultDarwinTCCProbeTimeout
	}
	return 0
}

type dirOpenResult struct {
	file    *os.File
	info    os.FileInfo
	batch   []os.DirEntry
	readErr error
	err     error
}

// openDirFirstBatch opens cleanPath, stats it, and reads its first batch of directory
// entries. On macOS (or whenever timeout > 0), the operation is bounded so an unanswered
// TCC permission popup on the host returns ErrMacOSPermissionPending instead of hanging
// the mobile client indefinitely.
func (s *Server) openDirFirstBatch(ctx context.Context, cleanPath string, timeout time.Duration) (*os.File, os.FileInfo, []os.DirEntry, error, error) {
	openFn := s.dirOpenFn
	run := func() dirOpenResult {
		if openFn != nil {
			return openFn(cleanPath)
		}
		f, err := os.Open(cleanPath)
		if err != nil {
			return dirOpenResult{err: err}
		}
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return dirOpenResult{err: err}
		}
		if !info.IsDir() {
			return dirOpenResult{file: f, info: info}
		}
		batch, readErr := f.ReadDir(1024)
		return dirOpenResult{file: f, info: info, batch: batch, readErr: readErr}
	}

	if timeout <= 0 {
		res := run()
		return res.file, res.info, res.batch, res.readErr, res.err
	}

	ch := make(chan dirOpenResult, 1)
	go func() {
		ch <- run()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case res := <-ch:
		return res.file, res.info, res.batch, res.readErr, res.err
	case <-timer.C:
		go func() {
			if res := <-ch; res.file != nil {
				_ = res.file.Close()
			}
		}()
		return nil, nil, nil, nil, ErrMacOSPermissionPending
	case <-ctx.Done():
		go func() {
			if res := <-ch; res.file != nil {
				_ = res.file.Close()
			}
		}()
		return nil, nil, nil, nil, ctx.Err()
	}
}

func defaultPermissionProbeDirs(goos, home, volumesDir string) []string {
	var dirs []string
	seen := make(map[string]bool)
	addIfExists := func(p string) {
		clean := filepath.Clean(p)
		if clean == "" || seen[clean] {
			return
		}
		info, err := os.Stat(clean)
		if err != nil || !info.IsDir() {
			return
		}
		seen[clean] = true
		dirs = append(dirs, clean)
	}

	if goos == "darwin" {
		if home != "" {
			for _, name := range []string{"Desktop", "Documents", "Downloads"} {
				addIfExists(filepath.Join(home, name))
			}
		}
		if volumesDir != "" {
			if vols, err := os.ReadDir(volumesDir); err == nil {
				for _, v := range vols {
					name := v.Name()
					if strings.HasPrefix(name, ".") {
						continue
					}
					full := filepath.Join(volumesDir, name)
					if resolved, err := filepath.EvalSymlinks(full); err == nil && resolved == "/" {
						continue
					}
					addIfExists(full)
				}
			}
		}
		return dirs
	}

	if home != "" {
		addIfExists(home)
	}
	return dirs
}

func probeDirPermission(ctx context.Context, path string, timeout time.Duration) PermissionProbeResult {
	type probeOut struct {
		err error
	}
	ch := make(chan probeOut, 1)
	go func() {
		f, err := os.Open(path)
		if err != nil {
			ch <- probeOut{err: err}
			return
		}
		defer f.Close()
		_, readErr := f.ReadDir(1)
		if errors.Is(readErr, io.EOF) {
			readErr = nil
		}
		ch <- probeOut{err: readErr}
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case out := <-ch:
		switch {
		case out.err == nil:
			return PermissionProbeResult{Path: path, Status: "granted"}
		case os.IsPermission(out.err):
			return PermissionProbeResult{Path: path, Status: "denied", Error: "permission denied"}
		case os.IsNotExist(out.err):
			return PermissionProbeResult{Path: path, Status: "missing", Error: "not found"}
		default:
			return PermissionProbeResult{Path: path, Status: "error", Error: out.err.Error()}
		}
	case <-timer.C:
		return PermissionProbeResult{Path: path, Status: "timed_out", Error: "timed out waiting for macOS permission prompt"}
	case <-ctx.Done():
		return PermissionProbeResult{Path: path, Status: "timed_out", Error: "cancelled"}
	}
}

func (s *Server) handlePermissionsStatus(w http.ResponseWriter, r *http.Request) {
	exe := s.cfg.ExecPath
	if exe == "" {
		exe = resolveHookExecutable(nil, nil)
	}
	writeJSON(w, http.StatusOK, PermissionsStatusResponse{
		OS:             runtime.GOOS,
		FullDiskAccess: s.checkFullDiskAccessCached(),
		Executable:     exe,
	})
}

func (s *Server) handlePermissionsProbe(w http.ResponseWriter, r *http.Request) {
	req, ok := decodeJSONBody[PermissionsProbeRequest](w, r, 16*1024, true)
	if !ok {
		return
	}

	var targets []string
	if len(req.Paths) > 0 {
		for _, raw := range req.Paths {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			targets = append(targets, resolvePath(trimmed, s.homeDir))
		}
	} else {
		targets = defaultPermissionProbeDirs(runtime.GOOS, s.homeDir, "/Volumes")
	}

	results := make([]PermissionProbeResult, 0, len(targets))
	for _, target := range targets {
		if err := s.checkAllowedPath(target); err != nil {
			results = append(results, PermissionProbeResult{
				Path:   target,
				Status: "forbidden",
				Error:  "path is outside allowed roots",
			})
			continue
		}
		results = append(results, probeDirPermission(r.Context(), target, 45*time.Second))
	}

	writeJSON(w, http.StatusOK, PermissionsProbeResponse{
		OS:             runtime.GOOS,
		FullDiskAccess: s.checkFullDiskAccessCached(),
		Results:        results,
	})
}

// --- CLI: `runneld permissions` and post-install macOS TCC guidance ---

func localDaemonBaseURL(addr string) string {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "http://127.0.0.1:7681"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, portStr)
}

func fetchLocalPermissionsStatus(ctx context.Context, baseURL, token string) (*PermissionsStatusResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/permissions", nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("daemon returned HTTP %d", resp.StatusCode)
	}
	var status PermissionsStatusResponse
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		return nil, err
	}
	return &status, nil
}

func waitForLocalPermissionsStatus(baseURL, token string, maxWait time.Duration) (*PermissionsStatusResponse, error) {
	deadline := time.Now().Add(maxWait)
	var lastErr error
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		st, err := fetchLocalPermissionsStatus(ctx, baseURL, token)
		cancel()
		if err == nil {
			return st, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return nil, lastErr
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func triggerLocalPermissionsProbe(baseURL, token string) (*PermissionsProbeResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/permissions/probe", bytes.NewReader([]byte("{}")))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 3 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("daemon returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out PermissionsProbeResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func openMacOSFullDiskAccessSettings(exePath string) {
	_ = exec.Command("open", macosFullDiskAccessURL).Run()
	if exePath != "" {
		_ = exec.Command("open", "-R", exePath).Run()
	}
}

func printProbeResults(results []PermissionProbeResult) {
	if len(results) == 0 {
		fmt.Println("  No protected macOS folders found to probe.")
		return
	}
	anyDenied := false
	for _, res := range results {
		switch res.Status {
		case "granted":
			fmt.Printf("  ✓ %s\n", res.Path)
		case "denied":
			anyDenied = true
			fmt.Printf("  ✗ %s (denied)\n", res.Path)
		case "timed_out":
			anyDenied = true
			fmt.Printf("  ! %s (timed out waiting for macOS popup)\n", res.Path)
		default:
			fmt.Printf("  • %s (%s)\n", res.Path, res.Status)
		}
	}
	if anyDenied {
		fmt.Println()
		fmt.Println("  Tip: to grant access to denied folders or future external drives, run:")
		fmt.Println("    runneld permissions --open-settings")
	}
}

func runPermissionsCommand(args []string) int {
	fs := flag.NewFlagSet("permissions", flag.ContinueOnError)
	addr := fs.String("addr", envOrDefault("RUNNELD_ADDR", ":7681"), "Local runneld listen address")
	doProbe := fs.Bool("probe", false, "Trigger macOS folder access prompts via the running runneld daemon")
	openSettings := fs.Bool("open-settings", false, "Open macOS Full Disk Access settings and reveal the runneld binary")
	statusOnly := fs.Bool("status", false, "Print current macOS permission status without prompting")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "error: unexpected argument %q\n", fs.Arg(0))
		return 2
	}

	if runtime.GOOS != "darwin" {
		fmt.Printf("macOS folder permissions are only required on macOS (current OS: %s).\n", runtime.GOOS)
		return 0
	}

	exePath := resolveHookExecutable(nil, nil)
	baseURL := localDaemonBaseURL(*addr)
	token := strings.TrimSpace(os.Getenv("RUNNELD_TOKEN"))
	if token == "" {
		if saved, _, err := readPersistedToken(); err == nil {
			token = saved
		}
	}

	if *openSettings {
		return guideFullDiskAccessSetup(baseURL, token, exePath, isTerminalFile(os.Stdin))
	}

	status, err := waitForLocalPermissionsStatus(baseURL, token, 3*time.Second)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Could not reach running runneld daemon at %s (%v).\n", baseURL, err)
		fmt.Fprintln(os.Stderr, "Start the LaunchAgent first with `runneld service install` (or run `runneld permissions --open-settings`).")
		return 1
	}
	if status.Executable != "" {
		exePath = status.Executable
	}

	if *statusOnly {
		if status.FullDiskAccess != nil && *status.FullDiskAccess {
			fmt.Printf("✓ macOS Full Disk Access: granted (%s)\n", exePath)
		} else {
			fmt.Printf("• macOS Full Disk Access: not granted (%s)\n", exePath)
			fmt.Println("  Individual folders may still be granted under System Settings → Privacy & Security → Files & Folders.")
			fmt.Println("  Run `runneld permissions` to trigger folder prompts or enable Full Disk Access.")
		}
		return 0
	}

	if *doProbe {
		fmt.Println("Triggering macOS folder prompts from the background runneld daemon...")
		fmt.Println("Click Allow on any macOS dialogs that appear on screen.")
		res, probeErr := triggerLocalPermissionsProbe(baseURL, token)
		if probeErr != nil {
			fmt.Fprintf(os.Stderr, "error: permission probe failed: %v\n", probeErr)
			return 1
		}
		printProbeResults(res.Results)
		return 0
	}

	return runMacOSPermissionsWizard(*addr, exePath, false)
}

func guideFullDiskAccessSetup(baseURL, token, exePath string, interactive bool) int {
	fmt.Println()
	fmt.Println("Opening System Settings → Privacy & Security → Full Disk Access...")
	if exePath != "" {
		fmt.Printf("  Binary: %s\n", exePath)
	}
	fmt.Println("  1. Drag the highlighted `runneld` binary into the Full Disk Access list")
	fmt.Println("     (or click '+' and press Cmd+Shift+G to paste the binary path above).")
	fmt.Println("  2. Make sure the toggle next to `runneld` is switched ON.")
	openMacOSFullDiskAccessSettings(exePath)

	if !interactive {
		fmt.Println("  3. Restart runneld when done: runneld service start")
		return 0
	}

	fmt.Print("\nPress Enter once you've enabled Full Disk Access (or Ctrl+C to skip)... ")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')

	// Restart the LaunchAgent so macOS applies the new Full Disk Access grant.
	fmt.Println("Restarting runneld LaunchAgent...")
	_ = serviceStart()

	if st, err := waitForLocalPermissionsStatus(baseURL, token, 4*time.Second); err == nil {
		if st.FullDiskAccess != nil && *st.FullDiskAccess {
			fmt.Println("✓ Full Disk Access verified!")
			return 0
		}
	}
	fmt.Println("! Full Disk Access does not appear active yet. If you just toggled it, run `runneld service start` and `runneld permissions --status`.")
	return 0
}

func runMacOSPermissionsWizard(addr, exePath string, calledFromInstall bool) int {
	if runtime.GOOS != "darwin" {
		return 0
	}
	baseURL := localDaemonBaseURL(addr)
	token := strings.TrimSpace(os.Getenv("RUNNELD_TOKEN"))
	if token == "" {
		if saved, _, err := readPersistedToken(); err == nil {
			token = saved
		}
	}

	status, err := waitForLocalPermissionsStatus(baseURL, token, 4*time.Second)
	if err != nil {
		if !calledFromInstall {
			fmt.Fprintf(os.Stderr, "Could not reach running runneld daemon at %s (%v).\n", baseURL, err)
			return 1
		}
		fmt.Println()
		fmt.Println("Tip: run `runneld permissions` to grant macOS folder access for the background daemon.")
		return 0
	}
	if status.Executable != "" {
		exePath = status.Executable
	}
	if status.FullDiskAccess != nil && *status.FullDiskAccess {
		fmt.Println("✓ macOS Full Disk Access is already granted for runneld.")
		return 0
	}

	if !isTerminalFile(os.Stdin) {
		fmt.Println("Tip: run `runneld permissions` on this Mac to grant folder / Full Disk Access for runneld.")
		return 0
	}

	fmt.Println()
	fmt.Println("macOS folder access:")
	fmt.Println("  runneld runs as a background LaunchAgent, so macOS blocks access to")
	fmt.Println("  Desktop, Documents, Downloads, and external drives until granted.")
	fmt.Println()
	fmt.Println("  [1] Trigger macOS folder prompts now (Desktop, Documents, Downloads, Volumes)")
	fmt.Println("  [2] Open Full Disk Access in System Settings (recommended — covers all folders & drives)")
	fmt.Println("  [3] Skip for now (run `runneld permissions` anytime)")
	fmt.Print("Choose [1/2/3] (default 1): ")

	reader := bufio.NewReader(os.Stdin)
	line, readErr := reader.ReadString('\n')
	if readErr != nil && len(line) == 0 {
		return 0
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "", "1":
		fmt.Println()
		fmt.Println("Triggering macOS folder prompts from the background runneld daemon...")
		fmt.Println("Click Allow on any macOS dialogs that appear on your screen.")
		res, probeErr := triggerLocalPermissionsProbe(baseURL, token)
		if probeErr != nil {
			fmt.Fprintf(os.Stderr, "! Warning: permission probe failed: %v\n", probeErr)
			return 0
		}
		printProbeResults(res.Results)
		return 0
	case "2":
		return guideFullDiskAccessSetup(baseURL, token, exePath, true)
	default:
		fmt.Println("  Skipped. Run `runneld permissions` anytime to grant macOS folder access.")
		return 0
	}
}
