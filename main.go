package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf/btf"
)

var btfcarved *btfHit
var kaslrShift int
var mem memStruct
var bannerOffsets []int // file offsets of every copy of the banner
var taintFlagsN int     // entries in taint_flags, 0 if unknown

// carvebtf scans the capture for a BTF blob and loads the first one that parses.
func carvebtf() error {
	var btfTmp btfHeader
	var cands []candidate
	for _, m := range btfMagics {
		for offset := 0; offset < len(mem.data); {
			idx := bytes.Index(mem.data[offset:], m.pattern)
			if idx == -1 {
				break
			}
			start := idx + offset
			offset = start + 1
			err := binary.Read(bytes.NewReader(mem.data[start:]), m.order, &btfTmp)
			if err != nil {
				continue
			}
			if btfTmp.TypeOff != 0 || btfTmp.StrOff != btfTmp.TypeLen || btfTmp.StrLen == 0 {
				continue
			}
			total := int(btfTmp.HdrLen) + int(btfTmp.StrOff) + int(btfTmp.StrLen)
			if start+total > len(mem.data) || mem.data[start+int(btfTmp.HdrLen)+int(btfTmp.StrOff)] != 0 {
				continue // string table must start with \0
			}
			if btfTmp.TypeLen > 1<<20 {
				cands = append(cands, candidate{start, total, m.order})
			}
		}
	}

	log.Printf("parsing btf for %d candidate positions...\n", len(cands))
	for _, c := range cands {
		sr := io.NewSectionReader(bytes.NewReader(mem.data), int64(c.start), int64(c.total))
		s, err := btf.LoadSpecFromReader(sr)
		if err != nil {
			log.Printf("0x%x: %v\n", c.start, err)
			continue
		}
		log.Printf("0x%x: parsed ok\n", c.start)
		btfcarved = &btfHit{order: c.order, off: c.start, spec: s}
		mem.order = c.order
		break
	}
	if btfcarved == nil {
		return errors.New("no usable BTF spec found")
	}
	log.Println("loaded btf spec. Printing the count types and data sections:")
	counts := map[string]int{}
	for typ, err := range btfcarved.spec.All() {
		if err != nil {
			return err
		}
		counts[fmt.Sprintf("%T", typ)]++ // "*btf.Struct", "*btf.Func", ...
		if ds, ok := typ.(*btf.Datasec); ok {
			log.Printf("datasec %-16s %d vars\n", ds.Name, len(ds.Vars))
		}
	}
	for k, n := range counts {
		log.Printf("%-16s %d\n", k, n)
	}
	var typ *btf.Int
	if err := btfcarved.spec.TypeByName("long unsigned int", &typ); err != nil {
		return err
	}
	log.Printf("pointer size: %d\n", typ.Size)
	log.Printf("byte order: %s\n", btfcarved.order)
	mem.ptr = int(typ.Size)
	return nil
}

// balancedParens reports whether data has as many '(' as ')'.
func balancedParens(data []byte) bool {
	leftCount := 0
	rightCount := 0
	for i := range data {
		switch data[i] {
		case '(':
			leftCount++
		case ')':
			rightCount++
		}
	}
	return leftCount == rightCount
}

// carvebanner finds the real linux_banner string; it fails if the capture holds
// more than one different banner, since it can't tell which kernel is running.
func carvebanner() (string, error) {
	log.Println("scanning for banner hits (may take a moment)...")
	locs := bannerRegex.FindAllIndex(mem.data, -1)
	if len(locs) == 0 {
		return "", errors.New("no banner strings in capture?")
	}
	var matched []string
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		if end+1 >= len(mem.data) || mem.data[end] != '\n' || mem.data[end+1] != 0 {
			continue
		}
		if start == 0 || mem.data[start-1] != 0 {
			continue
		}
		m := bannerFormat.FindSubmatch(mem.data[start:end])
		if m == nil {
			continue // malformed
		}
		tail := m[4]
		if bytes.Contains(tail, []byte("  ")) || bytes.HasSuffix(tail, []byte(" ")) {
			continue // uts version with no build timestamp
		}
		if !balancedParens(tail) {
			continue
		}
		b := string(mem.data[start:end])
		bannerOffsets = append(bannerOffsets, start)
		if !slices.Contains(matched, b) {
			matched = append(matched, b) // keep each distinct banner once
		}
	}
	log.Printf("found %d distinct banner(s).\n", len(matched))
	if len(matched) == 0 {
		return "", errors.New("no banner passed the filters")
	}
	if len(matched) > 1 {
		for _, b := range matched {
			log.Printf("  banner: %s\n", b)
		}
		return "", errors.New("capture holds more than one kernel banner")
	}
	return matched[0], nil
}

// printableASCII reports whether b is a printable, non-space ASCII byte.
func printableASCII(b byte) bool {
	return b >= 0x21 && b <= 0x7e
}

// read256tokens reads the 256 NUL-terminated kallsyms tokens starting at start.
func read256tokens(data []byte, start int) (tokenTable, error) {
	t := tokenTable{start: start}
	pos := start
	for i := 0; i < 256; i++ {
		rel := pos - start
		if rel > 0xffff {
			return t, errors.New("token table too large ")
		}
		t.offsets[i] = uint16(rel)
		n := 0
		for {
			if pos >= len(data) {
				return t, errors.New("ran out of data")
			}
			if data[pos] == 0 {
				break
			}
			n++
			pos++
			if n > MAX_TOKEN_LEN {
				return t, errors.New("token too large")
			}
		}
		t.tokens = append(t.tokens, string(data[pos-n:pos]))
		pos++ //skip NULL
	}
	t.end = pos
	return t, nil

}

// carvekallsyms finds and decodes the kallsyms tables into the kallsyms map (runtime addresses).
func carvekallsyms() error {
	log.Println("scanning for the kallsyms token table (can take a minute)...")
	// step 1 - regex and find token table candidates
	var out []tokenTable
	for _, loc := range kallsymsTokenTableRegex.FindAllIndex(mem.data, -1) {
		start := loc[0] // token 48 ("0")
		if start == 0 || mem.data[start-1] != 0 {
			continue
		}
		pos := start - 1 // the NUL ending token 47
		ok := true
		for t := 47; t >= 0 && ok; t-- {
			// walk back over token t's characters to the byte just before it
			for n := 0; ; n++ {
				if pos == 0 || n > MAX_TOKEN_LEN {
					ok = false
					break
				}
				pos--
				if mem.data[pos] == 0 {
					break // previous token's NUL (or zero padding before the table)
				}
				if !printableASCII(mem.data[pos]) {
					if t != 0 {
						ok = false // non-token byte in the middle of the table
					}
					break // t == 0: reached the bytes before the table
				}
			}
		}
		if !ok {
			continue
		}
		tableStart := pos + 1
		if tableStart%mem.ptr != 0 {
			continue // a correct walk lands on an ALIGN boundary
		}
		tt, err := read256tokens(mem.data, tableStart)
		if err != nil {
			continue
		}
		out = append(out, tt)
	}
	log.Printf("candidates: %d\n", len(out))
	// step 2 - validate with kallsyms_token_index
	var stillValid []tokenTable
	for _, c := range out {
		first := alignUp(c.end, mem.ptr)
		found := -1
		for step := 0; step <= TOKEN_INDEX_SLACK && found < 0; step++ {
			p := first + step*mem.ptr
			ok := true // reset for each candidate position
			for i := 0; i < TOKEN_INDEX_ENTRIES; i++ {
				v, err := mem.u16(p + 2*i)
				if err != nil || v != c.offsets[i] {
					ok = false
					break
				}
			}
			if ok {
				found = p
			}
		}
		if found >= 0 {
			c.tokenIndex = found
			stillValid = append(stillValid, c)
		}
	}
	if len(stillValid) == 0 {
		return errors.New("no valid token tables after step 2")
	}
	// step 3 - kallsyms_markers
	var failures []string
	for _, c := range stillValid {
		for p := alignDown(c.start-4, mem.ptr); p >= max(0, c.start-4<<20); p -= mem.ptr {
			v, err := mem.u32(p)
			if err != nil || v != 0 {
				continue
			}
			markers := []uint32{0}
			for q := p + 4; ; q += 4 {
				v, err := mem.u32(q)
				last := markers[len(markers)-1]
				if err != nil || v <= last || v-last < MIN_MARKER_GAP || v-last > MAX_MARKER_GAP {
					break
				}
				markers = append(markers, v)
			}
			if len(markers) < MIN_MARKERS {
				continue
			}
		trims:
			for trim := 0; trim <= MAX_MARKERS_TRIM && len(markers)-trim >= MIN_MARKERS; trim++ {
				mk := markers[:len(markers)-trim]
				mStart := p
				mEnd := p + 4*len(mk)
				last := int(mk[len(mk)-1])
				where := fmt.Sprintf("markers are at 0x%x (%d entries)", mStart, len(mk))
				// step 4a: kallsyms_names
				names := -1
				for s := max(0, mStart-last-MAX_MARKER_GAP); s < mStart-last; s++ {
					ok := true
					for i := 0; i+1 < len(mk) && ok; i++ {
						pos := s + int(mk[i])
						for range 256 {
							cnt, hl, err := mem.nameEntry(pos)
							if err != nil || cnt == 0 {
								ok = false
								break
							}
							pos += hl + cnt
						}
						if pos != s+int(mk[i+1]) {
							ok = false
						}
					}
					if !ok {
						continue
					}
					if names >= 0 {
						failures = append(failures, where+": more than one start for kallsyms names")
						continue trims
					}
					names = s
				}
				if names < 0 {
					failures = append(failures, where+": no start for kallsyms_names fits the markers")
					continue trims
				}
				// step 4b: symbol count
				pos := names + last
				k := 0
				for k < TOKEN_INDEX_ENTRIES && pos < mStart {
					cnt, hl, err := mem.nameEntry(pos)
					if err != nil || cnt == 0 || pos+hl+cnt > mStart {
						break
					}
					pos += hl + cnt
					k++
				}
				if k == 0 || alignUp(pos, mem.ptr) != mStart {
					failures = append(failures, where+": names don't end at markers")
					continue trims
				}
				n := (len(mk)-1)*256 + k
				// step 4c: kallsyms_num_syms
				numSymsPos := alignDown(names-4, mem.ptr)
				if stored, err := mem.u32(numSymsPos); err != nil || int(stored) != n {
					failures = append(failures, fmt.Sprintf("%s: num_syms is %d counted %d", where, stored, n))
					continue trims
				}
				// step 4d: seqs_of_names between markers and token table
				seqsBetween := alignUp(mEnd, mem.ptr) != c.start
				if seqsBetween && alignUp(alignUp(mEnd, mem.ptr)+3*n, mem.ptr) != c.start {
					failures = append(failures, where+": unexpected gap between markers and token table")
					continue trims
				}
				// step 5: decode names
				syms := make([]kernelSymbol, n)
				text := -1 // index of _text
				pos = names
				var sb strings.Builder
				decoded := 0
				for i := range syms {
					cnt, hl, err := mem.nameEntry(pos)
					if err != nil {
						break
					}
					idx, err := mem.bytes(pos+hl, cnt)
					if err != nil {
						break
					}
					sb.Reset()
					for _, t := range idx {
						sb.WriteString(c.tokens[t])
					}
					s := sb.String()
					if len(s) < 2 {
						break
					}
					syms[i] = kernelSymbol{name: s[1:], ktype: s[0]} // s[0] is the type letter (T, t, D, ...)
					if text < 0 && syms[i].name == "_text" {
						text = i // save for later checks
					}
					pos += hl + cnt
					decoded++
				}
				if decoded != n {
					failures = append(failures, fmt.Sprintf("%s: only %d of %d names decode", where, decoded, n))
					continue trims
				}
				if text < 0 {
					failures = append(failures, where+": names don't decode (or no _text)")
					continue trims
				}
				// step 6: kallsyms_offsets and kallsyms_relative_base
				offsetsNew := alignUp(c.tokenIndex+512, mem.ptr) // 6.4+: after the token index
				baseNew := alignUp(offsetsNew+4*n, mem.ptr)
				baseOld := numSymsPos - mem.ptr
				offsetsOld := alignDown(baseOld-4*n, mem.ptr)
				type place struct{ offsets, base int }
				places := []place{{offsetsNew, baseNew}, {offsetsOld, baseOld}}
				if seqsBetween {
					places = []place{{offsetsOld, baseOld}} // 6.2–6.3 uses the older order
				}
				topBit := uint64(1) << (8*mem.ptr - 1) // kernel addresses are in the top half

				for _, pl := range places {
					base, err := mem.ptrVal(pl.base)
					if err != nil {
						continue
					}
					for _, absPercpu := range []bool{false, true} {
						var prev uint64
						ok := true
						for i := range syms {
							raw, err := mem.u32(pl.offsets + 4*i)
							if err != nil {
								ok = false
								break
							}
							addr, abs := base+uint64(raw), false
							if absPercpu {
								if int32(raw) >= 0 {
									addr, abs = uint64(raw), true
								} else {
									addr = base - 1 - uint64(int64(int32(raw)))
								}
							}
							if addr < prev {
								ok = false
								break
							}
							prev = addr
							syms[i].runTimeAddress, syms[i].absolute = addr, abs
						}
						// The _text check also rejects the per-CPU decoding of
						// plain data, where every symbol would look absolute.
						if ok && !syms[text].absolute && syms[text].runTimeAddress&topBit != 0 {
							// found and decoded the real kallsyms, load them so they can be looked up by name
							// Duplicate names (static symbols in different files): a function
							// beats data, since plugins look up code addresses by name;
							// otherwise last wins. dwarf2json picks by ELF symtab order,
							// which kallsyms doesn't keep, so a few still differ.
							for i := range len(syms) {
								sym := syms[i]
								old, seen := kallsyms[sym.name]
								if seen && isText(old.ktype) && !isText(sym.ktype) {
									continue
								}
								kallsyms[sym.name] = sym
							}
							return nil
						}
					}
				}
				failures = append(failures, where+": no layout/encoding gives sorted kernel addresses")
			}

		}
	}
	if len(failures) == 0 {
		return errors.New("no kallsyms_markers before the token table")
	}
	return errors.New("kallsyms not found: " + failures[0])
}

// isText reports whether a kallsyms type letter is a code symbol.
func isText(t byte) bool {
	return t == 't' || t == 'T'
}

// toCStringBytes returns s as bytes with a trailing NUL.
func toCStringBytes(s string) []byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	b[len(s)] = 0
	return b
}

// kaslr computes the KASLR slide from _text and cross-checks it with VMCOREINFO KERNELOFFSET.
func kaslr() error {
	// attempt to find kaslr through VMCOREINFO (direct regex, the easy button)
	log.Println("attempting to resolve kaslr through VMCOREINFO...")
	locs := kernelShiftRegex.FindAllIndex(mem.data, -1)
	log.Printf("found %d hits for KERNELOFFSET (VMCOREINFO)\n", len(locs))
	var cands []int64
	for i := range locs {
		start := locs[i][0]
		end := locs[i][1]
		elems := strings.Split(string(mem.data[start:end]), "=")
		cand, err := strconv.ParseInt(elems[1], 16, 64)
		if err != nil {
			continue
		}
		cands = append(cands, cand)
	}
	log.Println("testing x86_64 default __START_KERNEL...")
	text, ok := kallsyms["_text"]
	if !ok {
		return errors.New("no _text in kallsyms")
	}
	textkaslr := int64(text.runTimeAddress - x86_64_START_KERNEL)
	if textkaslr%TWO_MiB != 0 {
		return fmt.Errorf("_text slide 0x%x is not a multiple of 2 MiB", textkaslr)
	}

	// _text from kallsyms is the authority; VMCOREINFO is only a cross-check
	// (stale copies from an earlier boot or kexec can survive in memory)
	agree := true
	for _, v := range cands {
		if v != cands[0] {
			agree = false
		}
	}
	switch {
	case len(cands) == 0:
		log.Println("no VMCOREINFO; using _text slide")
	case !agree:
		log.Printf("warning: VMCOREINFO copies disagree (%v); using _text slide\n", cands)
	case cands[0] != textkaslr:
		log.Printf("warning: VMCOREINFO KERNELOFFSET 0x%x disagrees with _text slide 0x%x; using _text\n", cands[0], textkaslr)
	default:
		log.Printf("VMCOREINFO and _text agree: 0x%x\n", textkaslr)
	}
	kaslrShift = int(textkaslr)
	return nil
}

// taintFlagsCount works out how many entries the taint_flags array has (it
// changes between kernel versions and isn't in BTF). .rodata is contiguous, so
// the array sits at the same distance from a banner copy in the file as
// taint_flags is from linux_banner in memory. Count entries from there while
// they look like real struct taint_flag values, capped by the next symbol.
func taintFlagsCount() (int, error) {
	tf, ok := kallsyms["taint_flags"]
	if !ok {
		return 0, errors.New("taint_flags not in kallsyms")
	}
	lb := kallsyms["linux_banner"]

	var st *btf.Struct
	if err := btfcarved.spec.TypeByName("taint_flag", &st); err != nil {
		return 0, fmt.Errorf("struct taint_flag: %w", err)
	}
	cTrue, cFalse, module, desc := -1, -1, -1, -1 // desc only on newer kernels
	for _, m := range st.Members {
		switch m.Name {
		case "c_true":
			cTrue = int(m.Offset.Bytes())
		case "c_false":
			cFalse = int(m.Offset.Bytes())
		case "module":
			module = int(m.Offset.Bytes())
		case "desc":
			desc = int(m.Offset.Bytes())
		}
	}
	size := int(st.Size)
	if cTrue < 0 || cFalse < 0 || module < 0 || size == 0 {
		return 0, errors.New("unexpected struct taint_flag layout")
	}

	// the array can't run past the next symbol
	next := uint64(math.MaxUint64)
	for _, s := range kallsyms {
		if !s.absolute && s.runTimeAddress > tf.runTimeAddress && s.runTimeAddress < next {
			next = s.runTimeAddress
		}
	}
	maxCount := int((next - tf.runTimeAddress) / uint64(size))
	topBit := uint64(1) << (8*mem.ptr - 1)
	distance := int(int64(tf.runTimeAddress - lb.runTimeAddress))

	best := 0
	for _, bo := range bannerOffsets {
		base := bo + distance
		count := 0
		for count < maxCount {
			e := base + count*size
			ct, err1 := mem.byteAt(e + cTrue)
			cf, err2 := mem.byteAt(e + cFalse)
			mo, err3 := mem.byteAt(e + module)
			if err1 != nil || err2 != nil || err3 != nil {
				break
			}
			// c_true is the taint letter; c_false is 'G' (first entry) or ' '
			if ct < 'A' || ct > 'Z' || (cf != 'G' && cf != ' ') || mo > 1 {
				break
			}
			if desc >= 0 {
				p, err := mem.ptrVal(e + desc)
				if err != nil || p&topBit == 0 {
					break // desc must point into the kernel
				}
			}
			count++
		}
		if count > best {
			best = count // the right banner copy gives the longest run
		}
	}
	if best == 0 {
		return 0, errors.New("no valid taint_flags entries next to any banner copy")
	}
	return best, nil
}

// buildISF assembles the symbols, types and metadata into ISF JSON bytes.
func buildISF(path, banner string) ([]byte, error) {
	fileName := filepath.Base(path)
	fileHash := sha256.Sum256(mem.data)
	// encode kallsyms
	voidType := isfType{Kind: "base", Name: "void"}
	syms := make(map[string]isfSymbol, len(kallsyms))
	typed, fellBack := 0, []string{}
	for name, sym := range kallsyms {
		t := voidType
		if expr, ok := symbolTypes[name]; ok {
			if d, ok := descriptorFor(btfcarved.spec, expr); ok {
				t = d
				typed++
			} else {
				fellBack = append(fellBack, name) // in the map, but a name didn't resolve in BTF
			}
		}
		entry := isfSymbol{
			Address: sym.linkTimeAddress,
			Type:    &t,
		}
		if name == "linux_banner" {
			entry.ConstantData = base64.StdEncoding.EncodeToString(toCStringBytes(banner + "\n"))
		}
		syms[name] = entry
	}
	if e, ok := syms["taint_flags"]; ok && taintFlagsN > 0 {
		n := taintFlagsN
		e.Type = &isfType{Kind: "array", Count: &n, Subtype: &isfType{Kind: "struct", Name: "taint_flag"}}
		syms["taint_flags"] = e
		typed++
	}
	log.Printf("symbols: %d, typed from table: %d, fell back to void: %v\n", len(syms), typed, fellBack)
	bt, ut, en, err := buildTypes(btfcarved.spec, mem.order, mem.ptr)
	if err != nil {
		return nil, err
	}
	// returns the byte version of the marshaled ISF
	isf := isfFile{
		Metadata: isfMetadata{
			Linux: isfLinuxMeta{
				Types: []isfSource{{
					Kind:      "dwarf",
					Name:      fmt.Sprintf("btf from %s @ 0x%x", fileName, btfcarved.off),
					HashType:  "sha256",
					HashValue: hex.EncodeToString(fileHash[:]),
				}},
				Symbols: []isfSource{{
					Kind:      "symtab",
					Name:      fmt.Sprintf("kallsyms from %s", fileName),
					HashType:  "sha256",
					HashValue: hex.EncodeToString(fileHash[:]),
				}},
			},
			Format: FORMAT_VERSION,
			Producer: isfProducer{
				Name:     TOOL_NAME,
				Version:  TOOL_VERSION,
				Datetime: time.Now().UTC().Format(time.RFC3339),
			},
		},
		Basetypes: bt,
		Usertypes: ut,
		Enums:     en,
		Symbols:   syms,
	}

	isfBytes, err := json.MarshalIndent(isf, "", "  ")
	if err != nil {
		return nil, err
	}

	return isfBytes, nil
}

// main runs the carving pipeline on a capture and writes the ISF file.
func main() {
	log.Printf("mem2json version: %s\n", TOOL_VERSION)
	if len(os.Args) < 2 {
		log.Fatalf("usage: %s /path/to/memory\n", os.Args[0])
	}
	memPath := os.Args[1]

	data, err := mapCapture(memPath)
	if err != nil {
		log.Fatalf("error reading memory capture: %v\n", err)
	}
	mem = memStruct{data: data}
	log.Println("carving linux banner...")
	banner, err := carvebanner()
	if err != nil {
		log.Fatalf("error carving banner: %v\n", err)
	}
	log.Printf("carved banner: %s\n", banner)

	log.Println("finding and loading btf...")
	err = carvebtf()
	if err != nil {
		log.Fatalf("error carving btf: %v\n", err)
	}
	log.Println("carving kallsyms...")
	err = carvekallsyms()
	if err != nil {
		log.Fatalf("error carving kallsyms: %v\n", err)
	}
	log.Printf("kallsyms carved, symbols: %d\n", len(kallsyms))
	log.Println("computing kaslr...")
	err = kaslr()
	if err != nil {
		log.Fatalf("error computing kaslr: %v\n", err)
	}
	log.Printf("kaslr: 0x%x\n", kaslrShift)
	log.Println("applying kaslr to get link time addresses...")
	for name, sym := range kallsyms {
		sym.linkTimeAddress = sym.runTimeAddress
		if !sym.absolute {
			sym.linkTimeAddress -= uint64(kaslrShift)
		}
		kallsyms[name] = sym // write the modified copy back
	}
	// sanity check on kaslr
	if t := kallsyms["_text"]; t.linkTimeAddress != x86_64_START_KERNEL {
		log.Fatalf("link-time _text is 0x%x, expected 0x%x", t.linkTimeAddress, uint64(x86_64_START_KERNEL))
	}
	log.Println("link time addressed computed")
	log.Println("ensuring required symbols exist...")
	for _, n := range []string{"linux_banner", "init_task", "init_files", "init_mm", "init_top_pgt"} {
		if _, ok := kallsyms[n]; !ok {
			log.Fatalf("required symbol %s not in kallsyms (kernel built without CONFIG_KALLSYMS_ALL?)", n)
		}
	}
	count, err := taintFlagsCount()
	if err != nil {
		log.Printf("warning: taint_flags left untyped: %v\n", err)
	} else {
		taintFlagsN = count
		log.Printf("taint_flags: %d entries\n", count)
	}
	log.Println("verified. formatting into isf...")

	// Linux version <release> -> <release>.mem2json.json (doesn't clash with dwarf2json ISFs)
	outputFileName := strings.Split(banner, " ")[2] + ".mem2json.json"
	isf, err := buildISF(memPath, banner)
	if err != nil {
		log.Fatalf("error building isf: %v\n", err)
	}
	if err := os.WriteFile(outputFileName, isf, 0o644); err != nil {
		log.Fatalf("error writing output file: %v\n", err)
	}
	log.Printf("wrote %d bytes to output file: %s\n", len(isf), outputFileName)
	log.Println("done :) ")
}
