package main

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"github.com/cilium/ebpf/btf"
)

// buildTypes converts a BTF spec into the ISF's base_types, user_types and
// enums sections (plan phase 6), following dwarf2json's conventions so the
// output can be compared directly with a dwarf2json ISF.
//
// It relies on toISFType, compositeName and pendingTypes from btfconvertor.go.
// Call it AFTER filling in the symbols: descriptorFor may also have recorded
// typedef'd or anonymous types in pendingTypes, and those are emitted here too.
func buildTypes(spec *btf.Spec, order binary.ByteOrder, ptrSize int) (
	map[string]isfBaseType, map[string]isfUserType, map[string]isfEnum, error) {

	endian := "little"
	if order == binary.BigEndian {
		endian = "big"
	}

	baseTypes := make(map[string]isfBaseType)
	userTypes := make(map[string]isfUserType)
	enums := make(map[string]isfEnum)

	// ---------------------------------------------------------------
	// 1. base_types: every named Int and Float, plus "void" and "pointer".
	//
	// dwarf2json's signedness: unsigned ints and unsigned chars are
	// unsigned; everything else, including _Bool and floats, is signed.
	// ---------------------------------------------------------------
	baseTypes["void"] = isfBaseType{Size: 0, Signed: false, Kind: "void", Endian: endian}
	baseTypes["pointer"] = isfBaseType{Size: ptrSize, Signed: false, Kind: "int", Endian: endian}

	var named []btf.Type // named structs, unions and enums, handled in step 2
	for typ, err := range spec.All() {
		if err != nil {
			return nil, nil, nil, err
		}
		switch v := typ.(type) {
		case *btf.Int:
			if v.Name == "" {
				continue
			}
			// Kernel BTF doesn't reliably set the Char/Bool encoding flags
			// (pahole leaves them off), so also decide by name, like the
			// DWARF types dwarf2json reads: char, signed char, unsigned char
			// are kind char; _Bool is kind bool.
			bt := isfBaseType{Size: int(v.Size), Kind: "int", Endian: endian,
				Signed: v.Encoding&btf.Signed != 0}
			switch {
			case v.Encoding&btf.Bool != 0 || v.Name == "_Bool":
				bt.Kind, bt.Signed = "bool", true
			case v.Encoding&btf.Char != 0 || strings.Contains(v.Name, "char"):
				bt.Kind = "char"
			}
			baseTypes[v.Name] = bt
		case *btf.Float:
			if v.Name != "" {
				baseTypes[v.Name] = isfBaseType{Size: int(v.Size), Signed: true, Kind: "float", Endian: endian}
			}
		case *btf.Struct, *btf.Union, *btf.Enum:
			named = append(named, typ)
		}
	}

	// ---------------------------------------------------------------
	// 2. user_types and enums.
	//
	// Start with every named struct, union and enum, then keep emitting
	// whatever toISFType recorded in pendingTypes (anonymous types, and
	// structs/unions referred to by a typedef's name). Converting one
	// struct's members can record more, so loop until nothing new appears.
	// ---------------------------------------------------------------
	// A few struct names are defined more than once in the kernel (file-local
	// helper structs that share a name). dwarf2json does no duplicate check:
	// each definition overwrites the last, so the last one in DWARF order wins.
	// BTF keeps roughly the same order, so a plain overwrite matches it in
	// almost every case (Debian 6.12: 8 of 9; the exception is "console").
	for _, typ := range named {
		switch v := typ.(type) {
		case *btf.Struct:
			if v.Name != "" {
				userTypes[v.Name] = convertComposite(spec, "struct", v.Size, v.Members)
			}
		case *btf.Union:
			if v.Name != "" {
				userTypes[v.Name] = convertComposite(spec, "union", v.Size, v.Members)
			}
		case *btf.Enum:
			if v.Name != "" {
				enums[v.Name] = convertEnum(v, baseTypes)
			}
		}
	}

	done := make(map[string]bool)
	for {
		var todo []string
		for name := range pendingTypes {
			if !done[name] {
				todo = append(todo, name)
			}
		}
		if len(todo) == 0 {
			break
		}
		sort.Strings(todo) // deterministic order
		for _, name := range todo {
			done[name] = true
			switch v := pendingTypes[name].(type) {
			case *btf.Struct:
				userTypes[name] = convertComposite(spec, "struct", v.Size, v.Members)
			case *btf.Union:
				userTypes[name] = convertComposite(spec, "union", v.Size, v.Members)
			case *btf.Enum:
				enums[name] = convertEnum(v, baseTypes)
			default:
				return nil, nil, nil, fmt.Errorf("pending type %s has unexpected kind %T", name, v)
			}
		}
	}

	return baseTypes, userTypes, enums, nil
}

// convertComposite turns a struct's or union's members into ISF fields.
func convertComposite(spec *btf.Spec, kind string, size uint32, members []btf.Member) isfUserType {
	ut := isfUserType{
		Kind:   kind,
		Size:   int(size),
		Fields: make(map[string]isfField, len(members)),
	}
	anon := 0
	for _, m := range members {
		name := m.Name
		field := isfField{}
		if name == "" {
			// dwarf2json names unnamed members unnamed_field_<hex counter>
			name = fmt.Sprintf("unnamed_field_%x", anon)
			field.Anonymous = true
			anon++
		}

		if m.BitfieldSize > 0 {
			// BTF gives the bit offset from the start of the struct. The ISF
			// wants the byte holding the first bit, plus a bit position 0-7.
			// (Correct for little-endian; big-endian would need bits counted
			// from the other end.)
			pos := int(m.Offset % 8)
			length := int(m.BitfieldSize)
			inner := toISFType(spec, m.Type) // base or enum after unwrapping typedefs
			field.Offset = int(m.Offset / 8)
			field.Type = isfType{
				Kind:        "bitfield",
				BitPosition: &pos,
				BitLength:   &length,
				Type:        &inner,
			}
		} else {
			field.Offset = int(m.Offset / 8)
			field.Type = toISFType(spec, m.Type)
		}
		ut.Fields[name] = field
	}
	return ut
}

// convertEnum follows dwarf2json: the enum is signed if any value is
// negative, and its base is the first base type, in sorted name order, of
// kind int with the same size and signedness.
func convertEnum(e *btf.Enum, baseTypes map[string]isfBaseType) isfEnum {
	if len(e.Values) == 0 {
		// A forward-declared enum with no values: dwarf2json writes size 0
		// and base void (e.g. nf_nat_manip_type, x86_intercept_stage).
		return isfEnum{Size: 0, Base: "void", Constants: map[string]int64{}}
	}
	en := isfEnum{
		Size:      int(e.Size),
		Base:      "void", // replaced below if a match is found
		Constants: make(map[string]int64, len(e.Values)),
	}
	signed := false
	for _, v := range e.Values {
		val := int64(v.Value)
		if e.Size == 4 && e.Signed {
			val = int64(int32(v.Value)) // sign-extend 32-bit signed values
		}
		en.Constants[v.Name] = val
		if val < 0 {
			signed = true
		}
	}

	names := make([]string, 0, len(baseTypes))
	for n := range baseTypes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		bt := baseTypes[n]
		if bt.Kind == "int" && bt.Size == en.Size && bt.Signed == signed {
			en.Base = n
			break
		}
	}
	return en
}
