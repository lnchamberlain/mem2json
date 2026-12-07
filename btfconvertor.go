package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/cilium/ebpf/btf"
)

// pendingTypes records struct, union and enum definitions that toISFType
// referred to under a name phase 6 must also emit as a user_types / enums
// entry: anonymous ones ("unnamed_<id>") and typedef'd ones (named after the
// typedef, following dwarf2json). Named structs, unions and enums are emitted
// by phase 6 anyway, so they aren't recorded here.
var pendingTypes = map[string]btf.Type{}

// unnamedName gives an anonymous type a stable name: its BTF type ID, which is
// fixed for a given BTF blob, so the same capture always gives the same names.
func unnamedName(spec *btf.Spec, t btf.Type) string {
	id, err := spec.TypeID(t)
	if err != nil {
		return "unnamed_unknown"
	}
	return fmt.Sprintf("unnamed_%x", uint32(id))
}

// toISFType converts a BTF type into an ISF type descriptor, following
// dwarf2json's conventions:
//   - typedef of a struct/union (named or anonymous) -> struct/union named after the typedef
//   - any other typedef -> the underlying type
//   - const/volatile/restrict/type tags -> removed
//   - function prototypes -> {"kind":"function"}
//
// Bitfields aren't handled here: they belong to struct members (phase 6).
func toISFType(spec *btf.Spec, t btf.Type) isfType {
	switch v := t.(type) {
	case *btf.Void:
		return isfType{Kind: "base", Name: "void"}
	case *btf.Int:
		return isfType{Kind: "base", Name: v.Name}
	case *btf.Float:
		return isfType{Kind: "base", Name: v.Name}
	case *btf.Pointer:
		sub := toISFType(spec, v.Target)
		return isfType{Kind: "pointer", Subtype: &sub}
	case *btf.Array:
		n := int(v.Nelems)
		sub := toISFType(spec, v.Type)
		return isfType{Kind: "array", Count: &n, Subtype: &sub}
	case *btf.Struct:
		return isfType{Kind: "struct", Name: compositeName(spec, v, v.Name)}
	case *btf.Union:
		return isfType{Kind: "union", Name: compositeName(spec, v, v.Name)}
	case *btf.Enum:
		return isfType{Kind: "enum", Name: compositeName(spec, v, v.Name)}
	case *btf.Fwd:
		kind := "struct"
		if v.Kind == btf.FwdUnion {
			kind = "union"
		}
		return isfType{Kind: kind, Name: v.Name}
	case *btf.Typedef:
		switch target := v.Type.(type) {
		case *btf.Struct:
			pendingTypes[v.Name] = target
			return isfType{Kind: "struct", Name: v.Name}
		case *btf.Union:
			pendingTypes[v.Name] = target
			return isfType{Kind: "union", Name: v.Name}
		case *btf.Fwd:
			// typedef of an incomplete type: named after the typedef, no layout to emit
			kind := "struct"
			if target.Kind == btf.FwdUnion {
				kind = "union"
			}
			return isfType{Kind: kind, Name: v.Name}
		}
		return toISFType(spec, v.Type)
	case *btf.Const:
		return toISFType(spec, v.Type)
	case *btf.Volatile:
		return toISFType(spec, v.Type)
	case *btf.Restrict:
		return toISFType(spec, v.Type)
	case *btf.TypeTag:
		return toISFType(spec, v.Type)
	case *btf.FuncProto, *btf.Func:
		return isfType{Kind: "function"}
	default:
		return isfType{Kind: "base", Name: "void"}
	}
}

// compositeName returns the ISF name for a struct, union or enum, inventing
// and recording one for anonymous types.
func compositeName(spec *btf.Spec, t btf.Type, name string) string {
	if name != "" {
		return name
	}
	n := unnamedName(spec, t)
	pendingTypes[n] = t
	return n
}

// existsInBTF reports whether a named struct or union exists in the spec.
// Several types with the same name still count as existing.
func existsInBTF(spec *btf.Spec, kind, name string) bool {
	var err error
	if kind == "union" {
		var u *btf.Union
		err = spec.TypeByName(name, &u)
	} else {
		var s *btf.Struct
		err = spec.TypeByName(name, &s)
	}
	return err == nil || errors.Is(err, btf.ErrMultipleMatches)
}

// lookupNamed finds a base or typedef name. AnyTypeByName fails when several
// types share a name (for example a struct and a typedef), so look at all of
// them and prefer typedefs, then ints and floats.
func lookupNamed(spec *btf.Spec, name string) (btf.Type, bool) {
	types, err := spec.AnyTypesByName(name)
	if err != nil || len(types) == 0 {
		return nil, false
	}
	best := types[0]
	for _, t := range types {
		if namedRank(t) < namedRank(best) {
			best = t
		}
	}
	return best, true
}

// namedRank orders the types lookupNamed prefers: typedef, int, float, then anything else.
func namedRank(t btf.Type) int {
	switch t.(type) {
	case *btf.Typedef:
		return 0
	case *btf.Int:
		return 1
	case *btf.Float:
		return 2
	}
	return 3
}

// descriptorFor turns a symbolTypes expression into an ISF type descriptor.
// ok is false if any name in it doesn't resolve in this capture's BTF.
func descriptorFor(spec *btf.Spec, expr string) (isfType, bool) {
	switch {
	case strings.HasPrefix(expr, "*"):
		sub, ok := descriptorFor(spec, expr[1:])
		return isfType{Kind: "pointer", Subtype: &sub}, ok
	case strings.HasPrefix(expr, "["):
		end := strings.IndexByte(expr, ']')
		if end < 0 {
			return isfType{}, false
		}
		n, err := strconv.Atoi(expr[1:end])
		sub, ok := descriptorFor(spec, expr[end+1:])
		return isfType{Kind: "array", Count: &n, Subtype: &sub}, ok && err == nil
	case strings.HasPrefix(expr, "struct "), strings.HasPrefix(expr, "union "):
		kind, name, _ := strings.Cut(expr, " ")
		return isfType{Kind: kind, Name: name}, existsInBTF(spec, kind, name)
	default:
		t, ok := lookupNamed(spec, expr)
		if !ok {
			return isfType{}, false
		}
		return toISFType(spec, t), true
	}
}
