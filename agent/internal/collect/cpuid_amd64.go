package collect

// cpuid and xgetbv are in cpuid_amd64.s.
func cpuid(eaxArg, ecxArg uint32) (eax, ebx, ecx, edx uint32)

func xgetbv() (eax, edx uint32)

func systemCPUID() *CPUID {
	return &CPUID{Query: cpuid, XGetBV: xgetbv}
}
