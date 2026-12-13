//go:build windows

package dumpclient

import (
	"path/filepath"
	"testing"
)

func TestParseTasklistPIDs(t *testing.T) {
	output := "\"wxapkg-dump.exe\",\"1234\",\"Console\",\"1\",\"12,345 K\"\r\n" +
		"\"wxapkg-dump.exe\",\"5678\",\"Console\",\"1\",\"9,999 K\"\r\n" +
		"INFO: No tasks are running which match the specified criteria.\r\n"

	pids := parseTasklistPIDs(output)
	if len(pids) != 2 || pids[0] != 1234 || pids[1] != 5678 {
		t.Fatalf("pids=%v", pids)
	}
	if got := parseTasklistPIDs("INFO: No tasks are running which match the specified criteria.\r\n"); len(got) != 0 {
		t.Fatalf("no-task output must yield no pids, got %v", got)
	}
}

func TestPruneStaleSidecarsSkipsExpectedAndForeign(t *testing.T) {
	managed := filepath.Join(`C:\workbench`, "data", "bin")
	keep := filepath.Join(managed, "versions", "new", "wxapkg-dump.exe")
	stale := filepath.Join(managed, "versions", "old", "wxapkg-dump.exe")
	foreign := filepath.Join(`C:\other`, "wxapkg-dump.exe")

	oldList := listSidecarPIDs
	oldInspect := inspectImagePath
	oldKill := killPID
	defer func() {
		listSidecarPIDs = oldList
		inspectImagePath = oldInspect
		killPID = oldKill
	}()

	paths := map[int]string{11: stale, 12: keep, 13: foreign}
	listSidecarPIDs = func() []int { return []int{11, 12, 13} }
	inspectImagePath = func(pid int) (string, error) { return paths[pid], nil }
	var killed []int
	killPID = func(pid int) error {
		killed = append(killed, pid)
		return nil
	}

	got := PruneStaleSidecars(managed, keep)
	if len(got) != 1 || got[0] != 11 {
		t.Fatalf("pruned=%v", got)
	}
	if len(killed) != 1 || killed[0] != 11 {
		t.Fatalf("killed=%v", killed)
	}
}
