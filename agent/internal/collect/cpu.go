package collect

import (
	"errors"
	"strings"

	"github.com/andrew-barvas/hebrides-cyber/agent/internal/inventory"
)

// CPUID reads the processor's own feature flags. It is nil where there is no
// x86 CPUID instruction to run.
type CPUID struct {
	// Query runs CPUID with EAX=leaf and ECX=sub.
	Query func(leaf, sub uint32) (eax, ebx, ecx, edx uint32)
	// XGetBV reads XCR0, the register state the operating system saves.
	XGetBV func() (eax, edx uint32)
}

// What a feature needs the operating system to enable before code can use it.
const (
	stateNone = iota
	stateAVX
	stateAVX512
)

type cpuFeature struct {
	name  string
	leaf7 bool
	reg   byte
	bit   uint
	state int
}

// cpuFeatures is the fixed list the agent reports, in the names Linux uses in
// /proc/cpuinfo. Threat Watch rules name these (docs/THREAT-WATCH.md §3.3):
// keeping the list short keeps the payload small and says nothing else about
// the machine. Leaf 1 bits are in ECX; leaf 7 (sub-leaf 0) bits in EBX or ECX.
var cpuFeatures = []cpuFeature{
	{"pclmulqdq", false, 'c', 1, stateNone},
	{"sse4_2", false, 'c', 20, stateNone},
	{"aes", false, 'c', 25, stateNone},
	{"avx", false, 'c', 28, stateAVX},
	{"bmi1", true, 'b', 3, stateNone},
	{"avx2", true, 'b', 5, stateAVX},
	{"bmi2", true, 'b', 8, stateNone},
	{"avx512f", true, 'b', 16, stateAVX512},
	{"avx512dq", true, 'b', 17, stateAVX512},
	{"sha_ni", true, 'b', 29, stateNone},
	{"avx512bw", true, 'b', 30, stateAVX512},
	{"avx512vl", true, 'b', 31, stateAVX512},
	{"avx512vbmi", true, 'c', 1, stateAVX512},
	{"avx512_vbmi2", true, 'c', 6, stateAVX512},
	{"gfni", true, 'c', 8, stateNone},
	{"vaes", true, 'c', 9, stateAVX},
	{"vpclmulqdq", true, 'c', 10, stateAVX},
	{"avx512_vnni", true, 'c', 11, stateAVX512},
}

const (
	leaf1OSXSAVE    = 1 << 27
	leaf1Hypervisor = 1 << 31
	// XCR0 bits: SSE and AVX (YMM) state; then opmask, ZMM_Hi256, Hi16_ZMM.
	xcr0AVX    = 0x6
	xcr0AVX512 = 0xe0
)

// DecodeCPU reads the listed features from CPUID, keeping only those the
// operating system has enabled (an AVX-512 flag without the OS saving ZMM
// state can't be used, so a JIT compiler won't use it either), and whether
// the machine runs as a guest of a hypervisor.
func DecodeCPU(c *CPUID) inventory.CPUFacts {
	maxLeaf, _, _, _ := c.Query(0, 0)
	_, _, ecx1, _ := c.Query(1, 0)
	var ebx7, ecx7 uint32
	if maxLeaf >= 7 {
		_, ebx7, ecx7, _ = c.Query(7, 0)
	}
	osAVX, osAVX512 := false, false
	if ecx1&leaf1OSXSAVE != 0 && c.XGetBV != nil {
		xcr0, _ := c.XGetBV()
		osAVX = xcr0&xcr0AVX == xcr0AVX
		if osAVX {
			osAVX512 = xcr0&xcr0AVX512 == xcr0AVX512
		}
	}
	features := []string{}
	for _, f := range cpuFeatures {
		reg := ecx1
		if f.leaf7 {
			reg = ecx7
			if f.reg == 'b' {
				reg = ebx7
			}
		}
		if reg&(1<<f.bit) == 0 {
			continue
		}
		if f.state == stateAVX && !osAVX {
			continue
		}
		if f.state == stateAVX512 && !osAVX512 {
			continue
		}
		features = append(features, f.name)
	}

	vm := false
	hypervisor := ""
	if ecx1&leaf1Hypervisor != 0 {
		vm = true
		maxHV, b, cc, d := c.Query(0x40000000, 0)
		hypervisor = cpuVendor(b, cc, d)
		// Windows with Hyper-V or virtualisation-based security runs the
		// machine's own OS on the hypervisor, as the root partition, which
		// may create partitions. That is the physical machine, not a guest.
		if hypervisor == "Microsoft Hv" && maxHV >= 0x40000003 {
			_, privileges, _, _ := c.Query(0x40000003, 0)
			if privileges&1 != 0 {
				vm = false
			}
		}
	}
	return inventory.CPUFacts{Checked: true, Features: features, VirtualMachine: &vm, Hypervisor: hypervisor}
}

// cpuVendor turns the 12 bytes in EBX, ECX, EDX into text.
func cpuVendor(regs ...uint32) string {
	var b strings.Builder
	for _, r := range regs {
		for shift := 0; shift < 32; shift += 8 {
			c := byte(r >> shift)
			if c >= 0x20 && c < 0x7f {
				b.WriteByte(c)
			}
		}
	}
	return strings.TrimSpace(b.String())
}

// collectCPU fills inv.Facts.CPU. Only an x86 CPU can have the x86 features
// rules ask about, so an ARM machine reports none, with the VM question left
// open.
func collectCPU(env Env, inv *inventory.Inventory) {
	switch {
	case env.CPUID != nil:
		inv.Facts.CPU = DecodeCPU(env.CPUID)
	case env.GOARCH == "amd64" || env.GOARCH == "386":
		addErr(inv, "cpu features", errors.New("CPUID isn't available in this build"))
	default:
		inv.Facts.CPU = inventory.CPUFacts{Checked: true, Features: []string{}}
	}
}
