//go:build windows

package dumpclient

import (
	"context"
	"encoding/csv"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// listSidecarPIDs enumerates running sidecars; a variable so tests can stub it.
var listSidecarPIDs = queryTasklistPIDs

// PruneStaleSidecars terminates leftover sidecars under managedDir whose image
// is not keepPath. The sidecar is spawned detached, so an upgrade can leave the
// previous build running and holding its version directory.
func PruneStaleSidecars(managedDir, keepPath string) []int {
	if strings.TrimSpace(managedDir) == "" || strings.TrimSpace(keepPath) == "" {
		return nil
	}
	var killed []int
	for _, pid := range listSidecarPIDs() {
		if pid <= 0 {
			continue
		}
		path, err := inspectImagePath(pid)
		if err != nil || !isManagedSidecarPath(path, managedDir) || samePath(path, keepPath) {
			continue
		}
		if err := killPID(pid); err == nil {
			killed = append(killed, pid)
		}
	}
	return killed
}

// tasklistExecutable pins the system binary, mirroring netstatExecutable.
func tasklistExecutable() string {
	root := strings.TrimSpace(os.Getenv("SystemRoot"))
	if root == "" || !filepath.IsAbs(root) {
		root = `C:\Windows`
	}
	return filepath.Join(root, "System32", "tasklist.exe")
}

func queryTasklistPIDs() []int {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, tasklistExecutable(), "/FI", "IMAGENAME eq "+exeName, "/FO", "CSV", "/NH")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return parseTasklistPIDs(string(out))
}

// parseTasklistPIDs reads the CSV tasklist prints, ignoring the header and the
// localized "no tasks" line.
func parseTasklistPIDs(output string) []int {
	reader := csv.NewReader(strings.NewReader(output))
	reader.FieldsPerRecord = -1
	records, err := reader.ReadAll()
	if err != nil {
		return nil
	}
	var pids []int
	for _, record := range records {
		if len(record) < 2 || !strings.EqualFold(strings.TrimSpace(record[0]), exeName) {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(record[1]))
		if err != nil || pid <= 0 {
			continue
		}
		pids = append(pids, pid)
	}
	return pids
}
