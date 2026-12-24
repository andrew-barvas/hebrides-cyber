//go:build !amd64

package collect

// systemCPUID is nil off x86-64: there is no CPUID to run.
func systemCPUID() *CPUID { return nil }
