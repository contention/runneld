package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestUnitQRCodeTerminalRenderingStyles(t *testing.T) {
	uri := buildPairingURI("macmini:7681", "0123456789abcdef0123456789abcdef0123456789abcdef")
	qr, err := EncodeQR([]byte(uri))
	if err != nil {
		t.Fatalf("EncodeQR failed: %v", err)
	}

	const quiet = 4
	total := qr.Size + quiet*2
	expectedHalfRows := (total + 1) / 2

	plain := qr.RenderTerminal()
	if strings.Contains(plain, "\x1b[") {
		t.Fatalf("plain RenderTerminal should not include ANSI escape sequences")
	}
	if got := len(strings.Split(strings.TrimSuffix(plain, "\n"), "\n")); got != expectedHalfRows {
		t.Fatalf("plain row count = %d, want %d", got, expectedHalfRows)
	}

	compact := qr.RenderTerminalANSI()
	if !strings.Contains(compact, "\x1b[107m") || !strings.Contains(compact, "\x1b[40m") || !strings.Contains(compact, "\x1b[30;107m") {
		t.Fatalf("compact ANSI rendering missing expected SGR codes")
	}
	if strings.Contains(compact, "█") {
		t.Fatalf("compact ANSI rendering should use full-cell white background spaces instead of █")
	}
	compactLines := strings.Split(strings.TrimSuffix(compact, "\n"), "\n")
	if len(compactLines) != expectedHalfRows {
		t.Fatalf("compact row count = %d, want %d", len(compactLines), expectedHalfRows)
	}
	for i, line := range compactLines {
		if !strings.HasSuffix(line, "\x1b[0m") {
			t.Fatalf("compact line %d missing ANSI reset suffix", i)
		}
	}

	wide := qr.RenderTerminalANSIFull()
	if strings.ContainsAny(wide, "█▀▄") {
		t.Fatalf("wide ANSI rendering should not use any Unicode block glyphs")
	}
	if !strings.Contains(wide, "\x1b[107m") || !strings.Contains(wide, "\x1b[40m") {
		t.Fatalf("wide ANSI rendering missing white/black background SGR codes")
	}
	wideLines := strings.Split(strings.TrimSuffix(wide, "\n"), "\n")
	if len(wideLines) != total {
		t.Fatalf("wide row count = %d, want %d", len(wideLines), total)
	}

	// Verify style selection matrix.
	if got := qr.RenderTerminalFor("auto", false, false, 160, 80); got != plain {
		t.Fatalf("non-TTY should fall back to plain rendering")
	}
	if got := qr.RenderTerminalFor("auto", true, true, 160, 80); got != plain {
		t.Fatalf("NO_COLOR should fall back to plain rendering")
	}
	if got := qr.RenderTerminalFor("plain", true, false, 160, 80); got != plain {
		t.Fatalf("explicit plain style should return plain rendering")
	}
	if got := qr.RenderTerminalFor("auto", true, false, 80, 24); got != compact {
		t.Fatalf("auto style on 80x24 terminal should select compact ANSI rendering")
	}
	if got := qr.RenderTerminalFor("auto", true, false, total*2, total+6); got != wide {
		t.Fatalf("auto style on large terminal should select gapless wide ANSI rendering")
	}
	if got := qr.RenderTerminalFor("wide", true, false, 80, 24); got != wide {
		t.Fatalf("explicit wide style should return wide ANSI rendering")
	}
	if got := qr.RenderTerminalFor("compact", true, false, 200, 100); got != compact {
		t.Fatalf("explicit compact style should return compact ANSI rendering")
	}
}

func TestUnitPermissionsCheckProbeAndTCCTimeout(t *testing.T) {
	tmp := t.TempDir()
	readableFile := filepath.Join(tmp, "readable.db")
	if err := os.WriteFile(readableFile, []byte("ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	missingFile := filepath.Join(tmp, "does-not-exist.db")

	if !checkFullDiskAccessAt([]string{missingFile, readableFile}) {
		t.Fatalf("expected checkFullDiskAccessAt to fall through ENOENT and succeed on readable file")
	}
	if checkFullDiskAccessAt([]string{missingFile}) {
		t.Fatalf("expected checkFullDiskAccessAt to return false when all candidates are missing")
	}

	if os.Geteuid() != 0 {
		deniedFile := filepath.Join(tmp, "denied.db")
		if err := os.WriteFile(deniedFile, []byte("secret"), 0o000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(deniedFile, 0o600) })

		if checkFullDiskAccessAt([]string{deniedFile, readableFile}) {
			t.Fatalf("expected checkFullDiskAccessAt to return false immediately on EPERM")
		}
	}

	// Test defaultPermissionProbeDirs on darwin layout.
	fakeHome := filepath.Join(tmp, "home")
	fakeVolumes := filepath.Join(tmp, "Volumes")
	for _, d := range []string{
		filepath.Join(fakeHome, "Desktop"),
		filepath.Join(fakeHome, "Documents"),
		filepath.Join(fakeVolumes, "ExternalSSD"),
		filepath.Join(fakeVolumes, ".hidden"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.Symlink("/", filepath.Join(fakeVolumes, "Macintosh HD"))

	probeDirs := defaultPermissionProbeDirs("darwin", fakeHome, fakeVolumes)
	wantDirs := []string{
		filepath.Join(fakeHome, "Desktop"),
		filepath.Join(fakeHome, "Documents"),
		filepath.Join(fakeVolumes, "ExternalSSD"),
	}
	if len(probeDirs) != len(wantDirs) {
		t.Fatalf("defaultPermissionProbeDirs = %v, want %v", probeDirs, wantDirs)
	}
	for i := range wantDirs {
		if probeDirs[i] != wantDirs[i] {
			t.Fatalf("probeDirs[%d] = %q, want %q", i, probeDirs[i], wantDirs[i])
		}
	}

	// Test localDaemonBaseURL normalization.
	urlCases := map[string]string{
		":7681":           "http://127.0.0.1:7681",
		"0.0.0.0:7681":    "http://127.0.0.1:7681",
		"[::]:9000":       "http://127.0.0.1:9000",
		"127.0.0.1:8080":  "http://127.0.0.1:8080",
		"100.64.0.5:7681": "http://100.64.0.5:7681",
	}
	for in, want := range urlCases {
		if got := localDaemonBaseURL(in); got != want {
			t.Fatalf("localDaemonBaseURL(%q) = %q, want %q", in, got, want)
		}
	}

	// Test HTTP endpoints: /health, /permissions, /permissions/probe, and /fs/dirs TCC timeout.
	const token = "permissions-test-token-1234567890"
	allowedDir := filepath.Join(tmp, "allowed")
	outsideDir := filepath.Join(tmp, "outside")
	if err := os.MkdirAll(allowedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatal(err)
	}

	srv := NewServer(NewTmuxClient("unused"), token, ServerConfig{
		HomeDir:  allowedDir,
		FSRoots:  []string{allowedDir},
		ExecPath: "/Users/test/.local/bin/runneld",
	})
	srv.fdaProbePaths = []string{readableFile}
	handler := srv.Handler()

	// 1. /health reports full_disk_access when configured.
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health status = %d", rec.Code)
	}
	var healthResp HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &healthResp); err != nil {
		t.Fatalf("decode /health: %v", err)
	}
	if healthResp.FullDiskAccess == nil || !*healthResp.FullDiskAccess {
		t.Fatalf("expected full_disk_access=true in /health, got %+v", healthResp.FullDiskAccess)
	}

	// 2. /permissions requires auth and returns status + executable.
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/permissions", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated GET /permissions status = %d, want 401", rec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/permissions", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /permissions status = %d: %s", rec.Code, rec.Body.String())
	}
	var permResp PermissionsStatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &permResp); err != nil {
		t.Fatalf("decode /permissions: %v", err)
	}
	if permResp.Executable != "/Users/test/.local/bin/runneld" || permResp.FullDiskAccess == nil || !*permResp.FullDiskAccess {
		t.Fatalf("unexpected /permissions response: %+v", permResp)
	}

	// 3. POST /permissions/probe returns granted, missing, and forbidden statuses.
	probeBody, _ := json.Marshal(PermissionsProbeRequest{
		Paths: []string{
			allowedDir,
			filepath.Join(allowedDir, "missing-sub"),
			outsideDir,
		},
	})
	req = httptest.NewRequest(http.MethodPost, "/permissions/probe", bytes.NewReader(probeBody))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /permissions/probe status = %d: %s", rec.Code, rec.Body.String())
	}
	var probeResp PermissionsProbeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &probeResp); err != nil {
		t.Fatalf("decode /permissions/probe: %v", err)
	}
	if len(probeResp.Results) != 3 {
		t.Fatalf("expected 3 probe results, got %+v", probeResp.Results)
	}
	if probeResp.Results[0].Status != "granted" || probeResp.Results[1].Status != "missing" || probeResp.Results[2].Status != "forbidden" {
		t.Fatalf("unexpected probe results: %+v", probeResp.Results)
	}

	// 4. Simulated macOS TCC modal blocking os.Open on /fs/dirs returns 403 promptly with structured code.
	release := make(chan struct{})
	srv.dirOpenTimeout = 40 * time.Millisecond
	srv.dirOpenFn = func(path string) dirOpenResult {
		<-release
		return dirOpenResult{err: os.ErrPermission}
	}

	for _, endpoint := range []string{"/fs/dirs", "/fs/list"} {
		req = httptest.NewRequest(http.MethodGet, endpoint+"?path="+url.QueryEscape(allowedDir), nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec = httptest.NewRecorder()
		start := time.Now()
		handler.ServeHTTP(rec, req)
		elapsed := time.Since(start)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s TCC timeout status = %d, want 403 (%s)", endpoint, rec.Code, rec.Body.String())
		}
		if elapsed > 2*time.Second {
			t.Fatalf("%s TCC timeout took too long: %v", endpoint, elapsed)
		}
		var errBody map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &errBody); err != nil {
			t.Fatalf("decode error body: %v", err)
		}
		if errBody["code"] != "macos_permission_prompt_pending" {
			t.Fatalf("%s expected code macos_permission_prompt_pending, got %+v", endpoint, errBody)
		}
	}
	close(release)

	// 5. Immediate EPERM on /fs/dirs returns 403 (with macos_permission_denied code on darwin).
	srv.dirOpenFn = func(path string) dirOpenResult {
		return dirOpenResult{err: os.ErrPermission}
	}
	req = httptest.NewRequest(http.MethodGet, "/fs/dirs?path="+url.QueryEscape(allowedDir), nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("EPERM /fs/dirs status = %d, want 403", rec.Code)
	}
	var permErr map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &permErr); err != nil {
		t.Fatalf("decode EPERM error body: %v", err)
	}
	if !strings.Contains(strings.ToLower(permErr["error"]), "permission denied") {
		t.Fatalf("expected permission denied in error body, got %+v", permErr)
	}
	if runtime.GOOS == "darwin" && permErr["code"] != "macos_permission_denied" {
		t.Fatalf("expected macos_permission_denied code on darwin, got %+v", permErr)
	}
}
