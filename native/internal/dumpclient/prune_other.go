//go:build !windows

package dumpclient

// PruneStaleSidecars is a no-op where the process inventory is unavailable.
func PruneStaleSidecars(managedDir, keepPath string) []int { return nil }
