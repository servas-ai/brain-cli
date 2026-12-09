// Package aodigest implements accessone-digest/1 (RFC 8785 JCS).
// Exact integer conversion derives from servas-ai/accessone-spikes s3.
package aodigest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	MaxSafeInteger = 1<<53 - 1
	MaxDepth       = 32
	Prefix         = "sha256:"
)
const (
	ErrInvalidJSON      = "invalid_json"
	ErrInvalidUnicode   = "invalid_unicode"
	ErrDuplicateKey     = "duplicate_key"
	ErrNumberNotInteger = "number_not_integer"
	ErrNumberOutOfRange = "number_out_of_range"
	ErrInvalidShape     = "invalid_shape"
	ErrTooDeep          = "too_deep"
	ErrInvalidType      = "invalid_type"
)

type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string                 { return e.Code + ": " + e.Msg }
func fail(code, format string, a ...any) error { return &Error{code, fmt.Sprintf(format, a...)} }
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

type Call struct {
	Capability string `json:"capability"`
	Resource   string `json:"resource"`
	Args       any    `json:"args"`
}
type Parsed struct {
	Capability string
	Resource   string
	Canonical  []byte
	Digest     string
}

func Digest(c Call) (string, error) {
	p, e := ParseCall(c)
	if e != nil {
		return "", e
	}
	return p.Digest, nil
}
func ParseCall(c Call) (*Parsed, error) {
	if !validNative(reflect.ValueOf(c), 0) {
		return nil, fail(ErrInvalidUnicode, "invalid native UTF-8 or excessive depth")
	}
	b, e := json.Marshal(c)
	if e != nil {
		return nil, fail(ErrInvalidType, "unsupported value")
	}
	return ParseJSON(b)
}
func validNative(v reflect.Value, depth int) bool {
	if depth > 64 {
		return false
	}
	if !v.IsValid() {
		return true
	}
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		if v.IsNil() {
			return true
		}
		return validNative(v.Elem(), depth+1)
	case reflect.String:
		return utf8.ValidString(v.String())
	case reflect.Map:
		it := v.MapRange()
		for it.Next() {
			if !validNative(it.Key(), depth+1) || !validNative(it.Value(), depth+1) {
				return false
			}
		}
	case reflect.Slice, reflect.Array:
		for i := 0; i < v.Len(); i++ {
			if !validNative(v.Index(i), depth+1) {
				return false
			}
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if !validNative(v.Field(i), depth+1) {
				return false
			}
		}
	}
	return true
}
func DigestJSON(b []byte) (string, error) {
	p, e := ParseJSON(b)
	if e != nil {
		return "", e
	}
	return p.Digest, nil
}
func ParseJSON(b []byte) (*Parsed, error) {
	v, e := StrictJSON(b)
	if e != nil {
		return nil, e
	}
	m, ok := v.(map[string]any)
	if !ok || len(m) != 3 {
		return nil, fail(ErrInvalidShape, "expected capability, resource and args")
	}
	cap, cok := m["capability"].(string)
	res, rok := m["resource"].(string)
	_, aok := m["args"].(map[string]any)
	if !cok || !rok || !aok || cap == "" || res == "" {
		return nil, fail(ErrInvalidShape, "invalid operation")
	}
	norm := canonical(v)
	sum := sha256.Sum256(norm)
	return &Parsed{cap, res, norm, Prefix + hex.EncodeToString(sum[:])}, nil
}

// StrictJSON validates JSON without replacement characters or duplicate names.
// Numbers use the exact safe-integer profile; returned numbers are int64.
func StrictJSON(b []byte) (any, error) { return StrictJSONDepth(b, MaxDepth) }

// StrictJSONDepth validates an envelope with an explicit maximum container depth.
func StrictJSONDepth(b []byte, maxDepth int) (any, error) {
	if maxDepth < 1 || maxDepth > 128 {
		return nil, fail(ErrTooDeep, "invalid maximum depth")
	}
	if !utf8.Valid(b) {
		return nil, fail(ErrInvalidUnicode, "invalid UTF-8")
	}
	if e := checkSurrogates(b); e != nil {
		return nil, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, e := readValue(d, 0, true, maxDepth)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, fail(ErrInvalidJSON, "trailing content")
	}
	return v, nil
}
func readValue(d *json.Decoder, depth int, profile bool, maxDepth int) (any, error) {
	t, e := d.Token()
	if e != nil {
		return nil, fail(ErrInvalidJSON, "invalid JSON")
	}
	if delim, ok := t.(json.Delim); ok {
		depth++
		if depth > maxDepth {
			return nil, fail(ErrTooDeep, "nesting exceeds 32")
		}
		switch delim {
		case '{':
			m := map[string]any{}
			for d.More() {
				k, e := d.Token()
				if e != nil {
					return nil, fail(ErrInvalidJSON, "invalid key")
				}
				s, ok := k.(string)
				if !ok {
					return nil, fail(ErrInvalidJSON, "invalid key")
				}
				if _, ok = m[s]; ok {
					return nil, fail(ErrDuplicateKey, "duplicate object key")
				}
				v, e := readValue(d, depth, profile, maxDepth)
				if e != nil {
					return nil, e
				}
				m[s] = v
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return nil, fail(ErrInvalidJSON, "unclosed object")
			}
			return m, nil
		case '[':
			a := []any{}
			for d.More() {
				v, e := readValue(d, depth, profile, maxDepth)
				if e != nil {
					return nil, e
				}
				a = append(a, v)
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return nil, fail(ErrInvalidJSON, "unclosed array")
			}
			return a, nil
		default:
			return nil, fail(ErrInvalidJSON, "unexpected delimiter")
		}
	}
	if n, ok := t.(json.Number); ok {
		if profile {
			return ExactInt(string(n))
		}
		v, e := strconv.ParseFloat(string(n), 64)
		if e != nil {
			return nil, fail(ErrInvalidJSON, "invalid number")
		}
		return v, nil
	}
	return t, nil
}
func checkSurrogates(b []byte) error {
	in := false
	for i := 0; i < len(b); i++ {
		if b[i] == '"' {
			in = !in
			continue
		}
		if !in || b[i] != '\\' {
			continue
		}
		i++
		if i >= len(b) {
			return fail(ErrInvalidJSON, "unfinished escape")
		}
		if b[i] != 'u' {
			continue
		}
		if i+4 >= len(b) {
			return fail(ErrInvalidJSON, "unfinished Unicode escape")
		}
		u, e := strconv.ParseUint(string(b[i+1:i+5]), 16, 16)
		if e != nil {
			return fail(ErrInvalidJSON, "invalid Unicode escape")
		}
		i += 4
		if u >= 0xD800 && u <= 0xDBFF {
			if i+6 >= len(b) || b[i+1] != '\\' || b[i+2] != 'u' {
				return fail(ErrInvalidUnicode, "unpaired surrogate")
			}
			v, e := strconv.ParseUint(string(b[i+3:i+7]), 16, 16)
			if e != nil || v < 0xDC00 || v > 0xDFFF {
				return fail(ErrInvalidUnicode, "unpaired surrogate")
			}
			i += 6
		} else if u >= 0xDC00 && u <= 0xDFFF {
			return fail(ErrInvalidUnicode, "unpaired surrogate")
		}
	}
	return nil
}
func canonical(v any) []byte {
	var b bytes.Buffer
	var write func(any)
	write = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Slice(keys, func(i, j int) bool {
				a, c := utf16.Encode([]rune(keys[i])), utf16.Encode([]rune(keys[j]))
				for k := 0; k < len(a) && k < len(c); k++ {
					if a[k] != c[k] {
						return a[k] < c[k]
					}
				}
				return len(a) < len(c)
			})
			b.WriteByte('{')
			for i, k := range keys {
				if i > 0 {
					b.WriteByte(',')
				}
				quote(&b, k)
				b.WriteByte(':')
				write(x[k])
			}
			b.WriteByte('}')
		case []any:
			b.WriteByte('[')
			for i, y := range x {
				if i > 0 {
					b.WriteByte(',')
				}
				write(y)
			}
			b.WriteByte(']')
		case string:
			quote(&b, x)
		case int64:
			b.WriteString(strconv.FormatInt(x, 10))
		case float64:
			if x == 0 {
				b.WriteByte('0')
				break
			}
			raw, _ := json.Marshal(x)
			b.Write(raw)
		case bool:
			if x {
				b.WriteString("true")
			} else {
				b.WriteString("false")
			}
		case nil:
			b.WriteString("null")
		}
	}
	write(v)
	return b.Bytes()
}
func quote(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 32 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// ExactInt converts a JSON number token to an int64 if and only if its exact
// decimal value is an integer within +-(2^53-1). Purely textual: no float
// rounding, no big-number arithmetic (safe against 1e999999999).
func ExactInt(tok string) (int64, error) {
	s := tok
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	}
	mant, exp := s, ""
	if i := strings.IndexAny(s, "eE"); i >= 0 {
		mant, exp = s[:i], s[i+1:]
	}
	intPart, frac := mant, ""
	if i := strings.IndexByte(mant, '.'); i >= 0 {
		intPart, frac = mant[:i], mant[i+1:]
	}
	digits := intPart + frac
	// exponent, clamped: anything beyond +-10^6 behaves like infinity here.
	e := 0
	if exp != "" {
		esign := 1
		switch exp[0] {
		case '+':
			exp = exp[1:]
		case '-':
			esign = -1
			exp = exp[1:]
		}
		exp = strings.TrimLeft(exp, "0")
		if len(exp) > 7 {
			e = esign * 10_000_000
		} else if exp != "" {
			v, _ := strconv.Atoi(exp)
			e = esign * v
		}
	}
	point := len(intPart) + e // position of the decimal point within digits
	trimmed := strings.TrimLeft(digits, "0")
	point -= len(digits) - len(trimmed)
	trimmed = strings.TrimRight(trimmed, "0")
	if trimmed == "" {
		return 0, nil // zero, including -0 and 0e-999
	}
	if point < len(trimmed) {
		return 0, fail(ErrNumberNotInteger, "%s is not an integer", tok)
	}
	if point > 16 {
		return 0, fail(ErrNumberOutOfRange, "%s is outside +-(2^53-1)", tok)
	}
	n, _ := strconv.ParseInt(trimmed+strings.Repeat("0", point-len(trimmed)), 10, 64)
	if n > MaxSafeInteger {
		return 0, fail(ErrNumberOutOfRange, "%s is outside +-(2^53-1)", tok)
	}
	if neg {
		n = -n
	}
	return n, nil
}

// CanonicalizeRaw exposes RFC 8785 binary64 behavior for corpus diagnostics.
// It is not the AccessOne operation digest profile: use ParseJSON for security.
func CanonicalizeRaw(b []byte) ([]byte, error) {
	if !utf8.Valid(b) {
		return nil, fail(ErrInvalidUnicode, "invalid UTF-8")
	}
	if e := checkSurrogates(b); e != nil {
		return nil, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	v, e := readValue(d, 0, false, MaxDepth)
	if e != nil {
		return nil, e
	}
	if _, e = d.Token(); e != io.EOF {
		return nil, fail(ErrInvalidJSON, "trailing content")
	}
	return canonical(v), nil
}
