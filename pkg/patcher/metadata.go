package patcher

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"fmt"
)

// methodDef is one MethodDef row resolved against TypeDef ranges and #Blob.
type methodDef struct {
	Token         uint32
	Name          string
	DeclaringType string
	Signature     []byte
	ILOffset      int // file offset of IL code (after header)
	ILLength      int
	HeaderOffset  int
	TinyHeader    bool
}

type assemblyMeta struct {
	methods       []methodDef
	cliOffset     int
	nullableToken uint32 // MemberRef token of Nullable<bool> .ctor, 0 if absent
}

// parseAssemblyMeta parses PE/CLI metadata tables needed for gate identity:
// TypeDef (declaring type), MethodDef (name+signature), MemberRef+TypeSpec
// (dynamic Nullable<bool> constructor token). Bounds-checked throughout.
func parseAssemblyMeta(raw []byte) (*assemblyMeta, error) {
	if len(raw) < 0x40 {
		return nil, fmt.Errorf("file too small for PE")
	}
	peFile, err := pe.NewFile(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("invalid PE: %w", err)
	}
	defer peFile.Close()
	var cliRVA uint32
	switch oh := peFile.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		cliRVA = oh.DataDirectory[14].VirtualAddress
	case *pe.OptionalHeader32:
		cliRVA = oh.DataDirectory[14].VirtualAddress
	default:
		return nil, fmt.Errorf("unsupported PE optional header")
	}
	if cliRVA == 0 {
		return nil, fmt.Errorf("no CLI header in PE")
	}
	rva2off := func(rva uint32) (int, bool) {
		for _, sec := range peFile.Sections {
			end := sec.VirtualAddress + maxU32(sec.VirtualSize, sec.Size)
			if rva >= sec.VirtualAddress && rva < end {
				off := int(sec.Offset + (rva - sec.VirtualAddress))
				if off >= 0 && off < len(raw) {
					return off, true
				}
			}
		}
		return 0, false
	}
	cliOff, ok := rva2off(cliRVA)
	if !ok || cliOff+72 > len(raw) {
		return nil, fmt.Errorf("cannot map CLI RVA 0x%x", cliRVA)
	}
	metaOff, ok := rva2off(binary.LittleEndian.Uint32(raw[cliOff+8 : cliOff+12]))
	if !ok || metaOff+20 > len(raw) {
		return nil, fmt.Errorf("cannot map metadata RVA")
	}
	verLen := int(binary.LittleEndian.Uint32(raw[metaOff+12 : metaOff+16]))
	if verLen < 0 || metaOff+16+verLen+4 > len(raw) {
		return nil, fmt.Errorf("bad metadata version length")
	}
	nStreams := int(binary.LittleEndian.Uint16(raw[metaOff+16+verLen+2 : metaOff+16+verLen+4]))
	pos := metaOff + 16 + verLen + 4
	type streamInfo struct{ off, sz int }
	streams := map[string]streamInfo{}
	for i := 0; i < nStreams; i++ {
		if pos+8 > len(raw) {
			return nil, fmt.Errorf("truncated stream header")
		}
		soff := int(binary.LittleEndian.Uint32(raw[pos : pos+4]))
		ssz := int(binary.LittleEndian.Uint32(raw[pos+4 : pos+8]))
		pos += 8
		start := pos
		for pos < len(raw) && raw[pos] != 0 {
			pos++
		}
		if pos >= len(raw) {
			return nil, fmt.Errorf("unterminated stream name")
		}
		name := string(raw[start:pos])
		pos = (pos + 4) &^ 3
		if metaOff+soff < 0 || metaOff+soff+ssz > len(raw) {
			return nil, fmt.Errorf("stream %s out of bounds", name)
		}
		streams[name] = streamInfo{metaOff + soff, ssz}
	}
	strSt, ok1 := streams["#Strings"]
	blobSt, ok2 := streams["#Blob"]
	tblSt, ok3 := streams["#~"]
	if !ok1 || !ok2 || !ok3 {
		return nil, fmt.Errorf("missing #Strings/#Blob/#~ metadata stream")
	}
	getStr := func(idx int) (string, error) {
		if idx < 0 || idx >= strSt.sz {
			return "", fmt.Errorf("string index %d out of bounds", idx)
		}
		start := strSt.off + idx
		end := start
		for end < strSt.off+strSt.sz && raw[end] != 0 {
			end++
		}
		return string(raw[start:end]), nil
	}
	getBlob := func(idx int) ([]byte, error) {
		if idx < 0 || idx >= blobSt.sz {
			return nil, fmt.Errorf("blob index %d out of bounds", idx)
		}
		p := blobSt.off + idx
		b := raw[p]
		var ln, hdr int
		switch {
		case b&0x80 == 0:
			ln, hdr = int(b), 1
		case b&0xc0 == 0x80:
			if p+2 > blobSt.off+blobSt.sz {
				return nil, fmt.Errorf("truncated blob length")
			}
			ln, hdr = int(b&0x3f)<<8|int(raw[p+1]), 2
		default:
			if p+4 > blobSt.off+blobSt.sz {
				return nil, fmt.Errorf("truncated blob length")
			}
			ln = int(b&0x1f)<<24 | int(raw[p+1])<<16 | int(raw[p+2])<<8 | int(raw[p+3])
			hdr = 4
		}
		if p+hdr+ln > blobSt.off+blobSt.sz {
			return nil, fmt.Errorf("blob overruns stream")
		}
		out := make([]byte, ln)
		copy(out, raw[p+hdr:p+hdr+ln])
		return out, nil
	}

	tOff := tblSt.off
	if tOff+24 > len(raw) {
		return nil, fmt.Errorf("truncated #~ header")
	}
	heaps := raw[tOff+6]
	strSz, guidSz, blobSz := 2, 2, 2
	if heaps&1 != 0 {
		strSz = 4
	}
	if heaps&2 != 0 {
		guidSz = 4
	}
	if heaps&4 != 0 {
		blobSz = 4
	}
	valid := binary.LittleEndian.Uint64(raw[tOff+8 : tOff+16])
	p := tOff + 24
	counts := map[int]int{}
	for tid := 0; tid < 64; tid++ {
		if valid&(1<<uint(tid)) != 0 {
			if p+4 > len(raw) {
				return nil, fmt.Errorf("truncated table counts")
			}
			counts[tid] = int(binary.LittleEndian.Uint32(raw[p : p+4]))
			p += 4
		}
	}
	idxSz := func(tids []int, bits uint) int {
		mx := 0
		for _, t := range tids {
			if counts[t] > mx {
				mx = counts[t]
			}
		}
		if mx >= (1 << (16 - bits)) {
			return 4
		}
		return 2
	}
	tblIdx := func(tid int) int {
		if counts[tid] >= 65536 {
			return 4
		}
		return 2
	}
	// ECMA-335 row sizes for tables we must skip or read.
	rowSz := map[int]int{
		0x00: 2 + strSz + 3*guidSz,
		0x01: idxSz([]int{0, 1, 0x1a, 0x23}, 2) + 2*strSz,
		0x02: 4 + 2*strSz + idxSz([]int{2, 1, 0x1b}, 2) + tblIdx(4) + tblIdx(6),
		0x03: tblIdx(4),
		0x04: 2 + strSz + blobSz,
		0x05: tblIdx(6),
		0x06: 4 + 2 + 2 + strSz + blobSz + tblIdx(8),
		0x07: tblIdx(8),
		0x08: 2 + 2 + strSz,
		0x09: tblIdx(2) + idxSz([]int{4, 6}, 1),
		0x0a: idxSz([]int{2, 1, 0x1a, 6, 0x1b}, 3) + strSz + blobSz,
		0x0b: 2 + idxSz([]int{4, 8, 0x17}, 2) + blobSz,
		0x0c: idxSz([]int{2, 4, 6, 8, 10, 9, 0x0a, 0, 0x0e, 0x17, 0x14, 0x11, 0x1a, 0x1b, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2a, 0x2c}, 5) + idxSz([]int{6, 10}, 3) + blobSz,
		0x0d: tblIdx(4) + blobSz,
		0x0e: 2 + idxSz([]int{2, 6, 0x20}, 2) + blobSz,
		0x0f: 2 + 4 + tblIdx(2),
		0x10: 4 + tblIdx(4),
		0x11: blobSz,
		0x12: tblIdx(2) + tblIdx(0x14),
		0x13: tblIdx(0x14),
		0x14: 2 + strSz + idxSz([]int{2, 1, 0x1b}, 2),
		0x15: tblIdx(2) + tblIdx(0x17),
		0x16: tblIdx(0x17),
		0x17: 2 + strSz + blobSz,
		0x18: 2 + tblIdx(6) + idxSz([]int{0x14, 0x17}, 1),
		0x19: tblIdx(2) + idxSz([]int{6, 10}, 1) + idxSz([]int{6, 10}, 1),
		0x1a: strSz,
		0x1b: blobSz,
		0x1c: 2 + idxSz([]int{4, 6}, 1) + strSz + tblIdx(0x1a),
		0x1d: 4 + tblIdx(4),
		0x20: 4 + 2 + 2 + 2 + 2 + 4 + blobSz + 2*strSz,
		0x23: 2 + 2 + 2 + 2 + 4 + 2*blobSz + 2*strSz,
		0x26: 4 + strSz + blobSz,
		0x27: 4 + 4 + strSz + strSz + idxSz([]int{2, 0x23, 0x26, 0x01}, 2),
		0x28: 4 + 4 + strSz + idxSz([]int{0, 0x23, 0x26, 0x01}, 2),
		0x29: tblIdx(2) + tblIdx(2),
		0x2a: 2 + 2 + idxSz([]int{2, 6}, 1) + strSz,
		0x2b: idxSz([]int{6, 10}, 1) + blobSz,
		0x2c: tblIdx(0x2a) + idxSz([]int{2, 1, 0x1b}, 2),
	}
	offs := map[int]int{}
	q := p
	for tid := 0; tid < 64; tid++ {
		if n, present := counts[tid]; present {
			sz, known := rowSz[tid]
			if !known {
				return nil, fmt.Errorf("unknown metadata table 0x%02x", tid)
			}
			offs[tid] = q
			q += n * sz
			if q > tblSt.off+tblSt.sz {
				return nil, fmt.Errorf("metadata tables overrun #~ stream at table 0x%02x q=%d limit=%d heaps=%d", tid, q, tblSt.off+tblSt.sz, heaps)
			}
		}
	}
	rd := func(off, sz int) int {
		v := 0
		for i := sz - 1; i >= 0; i-- {
			v = v<<8 | int(raw[off+i])
		}
		return v
	}

	// TypeDef ranges -> declaring type per MethodDef index (1-based).
	type typeRange struct {
		name       string
		methodList int
	}
	var types []typeRange
	for i := 0; i < counts[2]; i++ {
		r := offs[2] + i*rowSz[2]
		name, err := getStr(rd(r+4, strSz))
		if err != nil {
			return nil, err
		}
		ns, err := getStr(rd(r+4+strSz, strSz))
		if err != nil {
			return nil, err
		}
		if ns != "" {
			name = ns + "." + name
		}
		mlOff := r + 4 + 2*strSz + idxSz([]int{2, 1, 0x1b}, 2) + tblIdx(4)
		types = append(types, typeRange{name, rd(mlOff, tblIdx(6))})
	}
	declaring := func(methodIdx int) string {
		cur := ""
		for _, t := range types {
			if t.methodList <= methodIdx {
				cur = t.name
			} else {
				break
			}
		}
		return cur
	}

	meta := &assemblyMeta{cliOffset: cliOff}
	for i := 0; i < counts[6]; i++ {
		r := offs[6] + i*rowSz[6]
		rva := uint32(rd(r, 4))
		name, err := getStr(rd(r+8, strSz))
		if err != nil {
			return nil, err
		}
		sig, err := getBlob(rd(r+8+strSz, blobSz))
		if err != nil {
			return nil, err
		}
		md := methodDef{
			Token:         0x06000000 | uint32(i+1),
			Name:          name,
			DeclaringType: declaring(i + 1),
			Signature:     sig,
		}
		if rva != 0 {
			fo, ok := rva2off(rva)
			if !ok {
				return nil, fmt.Errorf("method %s RVA 0x%x unmappable", name, rva)
			}
			md.HeaderOffset = fo
			hdr := raw[fo]
			if hdr&3 == 2 {
				md.TinyHeader = true
				md.ILLength = int(hdr >> 2)
				md.ILOffset = fo + 1
			} else {
				if fo+12 > len(raw) {
					return nil, fmt.Errorf("truncated fat IL header for %s", name)
				}
				md.ILLength = int(binary.LittleEndian.Uint32(raw[fo+4 : fo+8]))
				md.ILOffset = fo + 12
			}
			if md.ILLength < 0 || md.ILOffset+md.ILLength > len(raw) {
				return nil, fmt.Errorf("method %s IL body out of bounds", name)
			}
		}
		meta.methods = append(meta.methods, md)
	}

	// Dynamic Nullable<bool> .ctor token: MemberRef ".ctor" with signature
	// 20 01 01 13 00 (instance, 1 param, void, VAR 0) whose parent TypeSpec
	// blob is GENERICINST VALUETYPE System.Nullable`1<bool>:
	// 15 11 <coded> 01 02. The coded token varies by version; match shape.
	for i := 0; i < counts[0x0a]; i++ {
		r := offs[0x0a] + i*rowSz[0x0a]
		clsSz := idxSz([]int{2, 1, 0x1a, 6, 0x1b}, 3)
		cls := rd(r, clsSz)
		if cls&7 != 4 { // MemberRefParent tag 4 = TypeSpec
			continue
		}
		name, err := getStr(rd(r+clsSz, strSz))
		if err != nil || name != ".ctor" {
			continue
		}
		sig, err := getBlob(rd(r+clsSz+strSz, blobSz))
		if err != nil || !bytes.Equal(sig, []byte{0x20, 0x01, 0x01, 0x13, 0x00}) {
			continue
		}
		tsIdx := cls >> 3
		if tsIdx < 1 || tsIdx > counts[0x1b] {
			continue
		}
		tsBlob, err := getBlob(rd(offs[0x1b]+(tsIdx-1)*rowSz[0x1b], blobSz))
		if err != nil {
			continue
		}
		// 15 11 <compressed coded token> 01 02 ; last two bytes: arg count 1, BOOLEAN.
		// The coded token must resolve to TypeRef System.Nullable`1.
		if len(tsBlob) >= 5 && tsBlob[0] == 0x15 && tsBlob[1] == 0x11 &&
			tsBlob[len(tsBlob)-2] == 0x01 && tsBlob[len(tsBlob)-1] == 0x02 &&
			isNullableTypeSpec(raw, tsBlob, offs, rowSz, counts, idxSz, strSz, getStr, rd) {
			// Several MemberRefs may name the same Nullable<bool> ctor
			// (distinct TypeSpec rows, same resolved type); any is valid.
			if meta.nullableToken == 0 {
				meta.nullableToken = 0x0a000000 | uint32(i+1)
			}
		}
	}
	return meta, nil
}

// isNullableTypeSpec decodes the TypeDefOrRef coded index inside a
// GENERICINST TypeSpec blob and checks it names System.Nullable`1.
func isNullableTypeSpec(raw []byte, blob []byte, offs, rowSz, counts map[int]int,
	idxSz func([]int, uint) int, strSz int,
	getStr func(int) (string, error), rd func(int, int) int) bool {
	// compressed unsigned int at blob[2:]
	if len(blob) < 4 {
		return false
	}
	b := blob[2]
	var coded int
	switch {
	case b&0x80 == 0:
		coded = int(b)
	case b&0xc0 == 0x80:
		if len(blob) < 5 {
			return false
		}
		coded = int(b&0x3f)<<8 | int(blob[3])
	default:
		if len(blob) < 7 {
			return false
		}
		coded = int(b&0x1f)<<24 | int(blob[3])<<16 | int(blob[4])<<8 | int(blob[5])
	}
	if coded&3 != 1 { // TypeDefOrRef tag 1 = TypeRef
		return false
	}
	idx := coded >> 2
	if idx < 1 || idx > counts[1] {
		return false
	}
	r := offs[1] + (idx-1)*rowSz[1]
	sc := idxSz([]int{0, 1, 0x1a, 0x23}, 2)
	name, err1 := getStr(rd(r+sc, strSz))
	ns, err2 := getStr(rd(r+sc+strSz, strSz))
	return err1 == nil && err2 == nil && ns == "System" && name == "Nullable`1"
}
