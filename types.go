package main

import (
	"encoding/binary"
	"errors"
	"regexp"

	"github.com/cilium/ebpf/btf"
)

const (
	TOOL_NAME           = "mem2json"
	TOOL_VERSION        = "0.1.0"
	FORMAT_VERSION      = "6.2.0"
	MIN_MARKER_GAP      = 0x200 // 256 names * at least 2 bytes each
	MAX_MARKER_GAP      = 0x40000
	MIN_MARKERS         = 4 // real kernel has way more than 768 symbols
	MAX_MARKERS_TRIM    = 3
	TWO_MiB             = 0x200000
	x86_64_START_KERNEL = 0xffffffff81000000
	TOKEN_INDEX_SLACK   = 2
	TOKEN_INDEX_ENTRIES = 256
	MAX_TOKEN_LEN       = 128
)

// symbolTypes gives types to kernel symbols that Volatility reads with
// object_from_symbol() or whose type it inspects. Values are Go-style type
// expressions:
//
//	"*X"   pointer to X
//	"[N]X" array of N X
//	"struct X" / "union X", or a base/typedef name resolved through BTF
//
// A symbol gets a type only if it's in kallsyms AND every name in its
// expression resolves in the capture's BTF; otherwise it stays void.
//
// Typedef names follow dwarf2json's rule (toISFType does the same):
//   - a typedef of a struct or union, named or anonymous, keeps the TYPEDEF's
//     name: gate_desc -> struct gate_desc, pgd_t -> struct pgd_t
//   - any other typedef is flattened: u32 -> base unsigned int,
//     tracepoint_ptr_t (const int on x86_64) -> base int
//
// Sources: every object_from_symbol call in Volatility 3's Linux code (commit
// 39f3fd6), kernel declarations in v5.4/v6.12/v6.17, and cross-checked against
// dwarf2json ISFs for Ubuntu 5.4, Debian 5.10, Debian 6.1, Debian 6.12,
// Ubuntu 6.16 and Ubuntu 6.17: every entry below matches wherever the symbol
// exists, except the noted array counts.
var symbolTypes = map[string]string{
	// --- core: process list, KASLR detection, modules
	"init_task":   "struct task_struct",
	"init_files":  "struct files_struct",
	"init_mm":     "struct mm_struct",
	"modules":     "struct list_head",
	"mod_tree":    "struct mod_tree_root",
	"module_kset": "*struct kset",

	// kernels without module tree lookup (absent in all six reference kernels)
	"module_addr_min": "long unsigned int",
	"module_addr_max": "long unsigned int",

	// --- memory layout
	"vmemmap_base": "long unsigned int",
	"mem_map":      "*struct page", // present on Ubuntu 5.4 only
	"init_top_pgt": "[0]pgd_t",     // Volatility uses the address; typed for parity

	// --- dmesg / kmsg
	"prb":           "*struct printk_ringbuffer", // 5.10+
	"log_buf":       "*char",
	"log_buf_len":   "u32",
	"log_first_idx": "u32", // before 5.10
	"log_next_idx":  "u32", // before 5.10

	// --- lists and registries
	"net_namespace_list":         "struct list_head",
	"bpf_kallsyms":               "struct list_head",
	"ftrace_mod_maps":            "struct list_head",
	"ftrace_ops_trampoline_list": "struct list_head", // 5.10+
	"tty_drivers":                "struct list_head",
	"keyboard_notifier_list":     "struct atomic_notifier_head",
	"prog_idr":                   "struct idr",
	"bpf_tree":                   "struct latch_tree_root",

	// --- ftrace
	"ftrace_list_end": "struct ftrace_ops",
	"ftrace_ops_list": "*struct ftrace_ops",

	// --- misc scalars
	"num_registered_fb": "int",
	"cap_last_cap":      "int",

	// --- timekeeping
	"tk_core":         "struct tk_data",    // named on ~6.13–6.16; older kernels: anonymous struct, see below
	"timekeeper_data": "[1]struct tk_data", // 6.17+; Volatility reads only [0] (dwarf2json shows 9 on Ubuntu 6.17)

	// --- arrays
	"idt_table":                  "[256]gate_desc",      // dwarf2json shows 0 on 5.4 (extern declaration); 256 is the real size
	"registered_fb":              "[32]*struct fb_info", // FB_MAX
	"__start___tracepoints_ptrs": "[0]tracepoint_ptr_t",
	"__start___ksymtab":          "[0]struct kernel_symbol",
	"__stop___ksymtab":           "[0]struct kernel_symbol",

	// --- section markers and strings: Volatility uses only the address, but
	// dwarf2json types them as char arrays, so match it
	"_text":        "[0]char",
	"_etext":       "[0]char",
	"_stext":       "[0]char",
	"_sinittext":   "[0]char",
	"_einittext":   "[0]char",
	"_end":         "[0]char",
	"linux_banner": "[0]char", // also gets constant_data
	"__start_BTF":  "[0]char",
	"__stop_BTF":   "[0]char",

	// --- sockets (sockstat uses only the addresses)
	"socket_file_ops":          "struct file_operations",
	"sockfs_dentry_operations": "struct dentry_operations",

	// --- kallsyms tables (Volatility's linux.kallsyms reads these; it uses
	// kallsyms_num_syms's type SIZE to choose 4- or 8-byte tables)
	"kallsyms_num_syms":      "unsigned int",
	"kallsyms_names":         "[0]unsigned char",
	"kallsyms_markers":       "[0]unsigned int",
	"kallsyms_token_table":   "[0]char",
	"kallsyms_token_index":   "[0]short unsigned int",
	"kallsyms_offsets":       "[0]int",
	"kallsyms_relative_base": "long unsigned int",
	"kallsyms_seqs_of_names": "[0]unsigned char",     // 6.2+
	"kallsyms_addresses":     "[0]long unsigned int", // only kernels without relative offsets

	// --- check_afinfo: network afinfo structs
	"tcp4_seq_afinfo":     "struct tcp_seq_afinfo",
	"tcp6_seq_afinfo":     "struct tcp_seq_afinfo",
	"udp4_seq_afinfo":     "struct udp_seq_afinfo",
	"udp6_seq_afinfo":     "struct udp_seq_afinfo",
	"udplite4_seq_afinfo": "struct udp_seq_afinfo",
	"udplite6_seq_afinfo": "struct udp_seq_afinfo",

	// --- check_afinfo: seq_operations tables (tcp_seq_ops is absent in all
	// six reference kernels; harmless to keep)
	"raw_seq_ops":    "struct seq_operations",
	"udp_seq_ops":    "struct seq_operations",
	"arp_seq_ops":    "struct seq_operations",
	"unix_seq_ops":   "struct seq_operations",
	"udp6_seq_ops":   "struct seq_operations",
	"raw6_seq_ops":   "struct seq_operations",
	"tcp_seq_ops":    "struct seq_operations",
	"tcp4_seq_ops":   "struct seq_operations",
	"tcp6_seq_ops":   "struct seq_operations",
	"packet_seq_ops": "struct seq_operations",
}

// Handled in code, not in this map:
//
//   taint_flags  "[N]struct taint_flag", N changes by version (18 on 5.4/5.10,
//                19 on 6.1/6.12, 20 on 6.16/6.17); taintFlagsCount in main.go
//                counts the entries in the capture.
//
//   tk_core      if "struct tk_data" doesn't resolve (5.x–6.12), find the
//                anonymous struct in BTF whose members are exactly seq and
//                timekeeper, and use your unnamed_ name for it.
//
//   kallsyms_*   these may not be in kallsyms itself. If they're missing, add
//                them from the positions your carver found:
//                runtime address = file offset + (runtime address of
//                linux_banner - file offset of the banner hit), then subtract
//                the slide as for every other symbol.
//
// Not needed for 5.2+ kernels: pid_hash, pidhash_shift, height_to_maxindex,
// height_to_maxnodes, log_end, nf_hooks, timekeeper, wall_to_monotonic,
// total_sleep_time.

type isfFile struct {
	Metadata  isfMetadata            `json:"metadata"`
	Basetypes map[string]isfBaseType `json:"base_types"`
	Usertypes map[string]isfUserType `json:"user_types"`
	Enums     map[string]isfEnum     `json:"enums"`
	Symbols   map[string]isfSymbol   `json:"symbols"`
}

type isfMetadata struct {
	Format   string       `json:"format"`
	Producer isfProducer  `json:"producer"`
	Linux    isfLinuxMeta `json:"linux"`
}

type isfLinuxMeta struct {
	Symbols []isfSource `json:"symbols"`
	Types   []isfSource `json:"types"`
}

type isfSource struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	HashType  string `json:"hash_type"`
	HashValue string `json:"hash_value"`
}
type isfProducer struct {
	Name     string `json:"name"`
	Version  string `json:"version"`
	Datetime string `json:"datetime,omitempty"`
}

type isfBaseType struct {
	Size   int    `json:"size"`
	Signed bool   `json:"signed"`
	Kind   string `json:"kind"`
	Endian string `json:"endian"`
}

type isfUserType struct {
	Kind   string              `json:"kind"`
	Size   int                 `json:"size"`
	Fields map[string]isfField `json:"fields"`
}

type isfEnum struct {
	Size      int              `json:"size"`
	Base      string           `json:"base"`
	Constants map[string]int64 `json:"constants"`
}

type isfSymbol struct {
	Address      uint64   `json:"address"`
	Type         *isfType `json:"type,omitempty"`
	ConstantData string   `json:"constant_data,omitempty"`
}

type isfType struct {
	Kind        string   `json:"kind"`
	Name        string   `json:"name,omitempty"`         // base, struct, union, enum
	Subtype     *isfType `json:"subtype,omitempty"`      // pointer, array
	Count       *int     `json:"count,omitempty"`        // array: a pointer, so count 0 is written
	BitPosition *int     `json:"bit_position,omitempty"` // bitfield: a pointer, so position 0 is written
	BitLength   *int     `json:"bit_length,omitempty"`   // bitfield
	Type        *isfType `json:"type,omitempty"`         // bitfield: base or enum
}

type isfField struct {
	Type      isfType `json:"type"`
	Offset    int     `json:"offset"` // required: the first field is at 0
	Anonymous bool    `json:"anonymous,omitempty"`
}

type btfHeader struct {
	Magic   uint16
	Version uint8
	Flags   uint8
	HdrLen  uint32
	TypeOff uint32
	TypeLen uint32
	StrOff  uint32
	StrLen  uint32
}

type kernelSymbol struct {
	name                            string
	runTimeAddress, linkTimeAddress uint64
	ktype                           byte // kallsyms type letter
	absolute                        bool
}

type memStruct struct {
	data  []byte
	order binary.ByteOrder
	ptr   int // pointer size
}

var errBounds = errors.New("read out of bounds")

// helper functions for reading and handling memory data

// byteAt returns the byte at off, bounds-checked.
func (m *memStruct) byteAt(off int) (byte, error) {
	if off < 0 || off >= len(m.data) {
		return 0, errBounds
	}
	return m.data[off], nil
}

// bytes returns the n bytes at off, bounds-checked.
func (m *memStruct) bytes(off, n int) ([]byte, error) {
	if off < 0 || n < 0 || off+n > len(m.data) {
		return nil, errBounds
	}
	return m.data[off : off+n], nil
}

// u16 reads a uint16 at off in the capture's byte order.
func (m *memStruct) u16(off int) (uint16, error) {
	b, err := m.bytes(off, 2)
	if err != nil {
		return 0, err
	}
	return m.order.Uint16(b), nil
}

// u32 reads a uint32 at off in the capture's byte order.
func (m *memStruct) u32(off int) (uint32, error) {
	b, err := m.bytes(off, 4)
	if err != nil {
		return 0, err
	}
	return m.order.Uint32(b), nil
}

// ptrVal reads a pointer-sized value at off in the capture's byte order.
func (m *memStruct) ptrVal(off int) (uint64, error) {
	b, err := m.bytes(off, m.ptr)
	if err != nil {
		return 0, err
	}
	if m.ptr == 8 {
		return m.order.Uint64(b), nil
	}
	return uint64(m.order.Uint32(b)), nil
}

// nameEntry reads the header of one kallsyms_names entry: `count` token bytes
// follow `hdrLen` header bytes. Since 6.1, a name longer than 127 tokens uses
// two header bytes (high bit set on the first): count = (b0 & 0x7f) | (b1 << 7).
// Older kernels never set the high bit, so this is right for every version.
// count == 0 means "not an entry" (padding before the next table).
func (m *memStruct) nameEntry(off int) (count, hdrLen int, err error) {
	b0, err := m.byteAt(off)
	if err != nil {
		return 0, 0, err
	}
	if b0&0x80 == 0 {
		return int(b0), 1, nil
	}
	b1, err := m.byteAt(off + 1)
	if err != nil {
		return 0, 0, err
	}
	return int(b0&0x7f) | int(b1)<<7, 2, nil
}

// alignUp rounds x up to a multiple of a (a power of two).
func alignUp(x, a int) int { return (x + a - 1) &^ (a - 1) }

// alignDown rounds x down to a multiple of a (a power of two).
func alignDown(x, a int) int { return x &^ (a - 1) }

var kallsyms = make(map[string]kernelSymbol)

type tokenTable struct {
	start, end, tokenIndex int
	tokens                 []string
	offsets                [256]uint16
}

type candidate struct {
	start, total int
	order        binary.ByteOrder
}

// handle LE or BE kernels
var btfMagics = []struct {
	pattern []byte
	order   binary.ByteOrder
}{
	{[]byte{0x9f, 0xeb, 0x01, 0x00, 0x18, 0x00, 0x00, 0x00}, binary.LittleEndian},
	{[]byte{0xeb, 0x9f, 0x01, 0x00, 0x00, 0x00, 0x00, 0x18}, binary.BigEndian},
}

type btfHit struct {
	spec  *btf.Spec
	off   int
	order binary.ByteOrder // binary.LittleEndian or binary.BigEndian
}

var bannerRegex = regexp.MustCompile(`Linux version [0-9]+\.[0-9]+\.[0-9]+[[:print:]]+`)

// more strict format for validating potential matches
var bannerFormat = regexp.MustCompile(`^Linux version (\S+) \(([^)]+)\) \((.+)\) (#\S.*)$`)
var kernelShiftRegex = regexp.MustCompile(`KERNELOFFSET=[0-9a-f]+`)

// https://github.com/almanac-problem/btf2json
var kallsymsTokenTableRegex = regexp.MustCompile(
	`0\x001\x002\x003\x004\x005\x006\x007\x008\x009\x00` + // 0-9 ASCII (10 tokens)
		`(?:[0-9A-Za-z_.]{1,64}\x00){7}` + // 7 more tokens before upper-case alphabet
		`A\x00B\x00C\x00D\x00E\x00F\x00G\x00H\x00I\x00J\x00K\x00L\x00M\x00N\x00O\x00P\x00Q\x00R\x00S\x00T\x00U\x00V\x00W\x00X\x00Y\x00Z\x00` + // 26 tokens
		`(?:[0-9A-Za-z_.]{1,64}\x00){6}` + // 6 more tokens before lower-case alphabet
		`a\x00b\x00c\x00d\x00e\x00f\x00g\x00h\x00i\x00j\x00k\x00l\x00m\x00n\x00o\x00p\x00q\x00r\x00s\x00t\x00u\x00v\x00w\x00x\x00y\x00z\x00`, // 26 tokens
)
