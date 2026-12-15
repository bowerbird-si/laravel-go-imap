package imap

import (
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/encoding/ianaindex"
)

// wireToken represents a single pre-validated IMAP command argument.
// When literal is true, data holds the raw literal octets to send after a "+ " continuation.
type wireToken struct {
	raw     string
	literal bool
	data    []byte
}

// ValidateAtom checks that s is a valid RFC 3501 atom (1+ ATOM-CHARs; no CR, LF, NUL, CTL, space,
// or atom-specials "(", ")", "{", "%", "*", "\"", "\\", "]").
func ValidateAtom(s string) error {
	if s == "" {
		return fmt.Errorf("%w: empty atom", ErrCommandInjection)
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b <= 0x20 || b >= 0x7f {
			return fmt.Errorf("%w: invalid byte 0x%02x in atom", ErrCommandInjection, b)
		}
		switch b {
		case '(', ')', '{', '%', '*', '"', '\\', ']':
			return fmt.Errorf("%w: disallowed atom-special %q", ErrCommandInjection, b)
		}
	}
	return nil
}

// ValidateFlag checks that s is a valid RFC 3501 flag (optional leading "\" followed by a valid atom).
func ValidateFlag(s string) error {
	if s == "" {
		return fmt.Errorf("%w: empty flag", ErrCommandInjection)
	}
	body := s
	if body[0] == '\\' {
		body = body[1:]
		if body == "*" {
			return nil
		}
	}
	return ValidateAtom(body)
}

// ValidateSequenceSet validates an RFC 3501 sequence-set (for example "1", "1:5", "1:*", "1,3,5:10", "*").
func ValidateSequenceSet(s string) error {
	if s == "" {
		return fmt.Errorf("%w: empty sequence set", ErrCommandInjection)
	}
	parts := strings.Split(s, ",")
	for _, part := range parts {
		if part == "" {
			return fmt.Errorf("%w: empty element in sequence set %q", ErrCommandInjection, s)
		}
		lo, hi, hasColon := strings.Cut(part, ":")
		if err := validateSeqNumber(lo); err != nil {
			return err
		}
		if hasColon {
			if strings.ContainsRune(hi, ':') {
				return fmt.Errorf("%w: invalid range %q in sequence set", ErrCommandInjection, part)
			}
			if err := validateSeqNumber(hi); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateSeqNumber(s string) error {
	if s == "*" {
		return nil
	}
	if s == "" {
		return fmt.Errorf("%w: empty sequence number", ErrCommandInjection)
	}
	if s[0] == '0' {
		return fmt.Errorf("%w: sequence number must be nz-number, got %q", ErrCommandInjection, s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return fmt.Errorf("%w: invalid sequence number %q", ErrCommandInjection, s)
		}
	}
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 {
		return fmt.Errorf("%w: sequence number out of uint32 range: %q", ErrCommandInjection, s)
	}
	return nil
}

// ValidateFetchItem validates an IMAP FETCH data item name such as "UID", "FLAGS",
// "RFC822.HEADER", "BODY.PEEK[TEXT]", "BODY.PEEK[HEADER.FIELDS (FROM SUBJECT)]",
// "BODYSTRUCTURE", or extension items like "X-GM-MSGID".
// Rejects CR, LF, NUL, and any control/unbalanced characters.
func ValidateFetchItem(item string) error {
	if item == "" {
		return fmt.Errorf("%w: empty fetch item", ErrCommandInjection)
	}
	depth := 0
	inBracket := false
	for i := 0; i < len(item); i++ {
		b := item[i]
		if b < 0x20 || b >= 0x7f {
			return fmt.Errorf("%w: invalid byte 0x%02x in fetch item", ErrCommandInjection, b)
		}
		switch b {
		case '"', '\\', '{', '}':
			return fmt.Errorf("%w: disallowed byte %q in fetch item", ErrCommandInjection, b)
		case '[':
			if inBracket {
				return fmt.Errorf("%w: nested '[' in fetch item", ErrCommandInjection)
			}
			inBracket = true
		case ']':
			if !inBracket || depth != 0 {
				return fmt.Errorf("%w: unexpected ']' in fetch item", ErrCommandInjection)
			}
			inBracket = false
		case '(':
			if !inBracket {
				return fmt.Errorf("%w: '(' outside section in fetch item", ErrCommandInjection)
			}
			depth++
		case ')':
			if depth == 0 {
				return fmt.Errorf("%w: unmatched ')' in fetch item", ErrCommandInjection)
			}
			depth--
		case ' ':
			if !inBracket {
				return fmt.Errorf("%w: space outside section in fetch item", ErrCommandInjection)
			}
		}
	}
	if inBracket || depth != 0 {
		return fmt.Errorf("%w: unbalanced brackets/parens in fetch item %q", ErrCommandInjection, item)
	}
	return nil
}

// EncodeString encodes an arbitrary IMAP string argument safely as either a quoted string
// or an RFC 3501 synchronized literal ({N}\r\n<N bytes>).
// NUL bytes (\x00) are rejected because RFC 3501 string/CHAR8 forbids NUL octets.
func EncodeString(s string) (wireToken, error) {
	if strings.IndexByte(s, 0) >= 0 {
		return wireToken{}, fmt.Errorf("%w: NUL byte in IMAP string", ErrCommandInjection)
	}
	if canQuoteASCII(s) {
		return wireToken{raw: quoteIMAP(s)}, nil
	}
	return wireToken{
		literal: true,
		data:    []byte(s),
	}, nil
}

// EncodeLiteral forces synchronized literal encoding ({N}\r\n<N bytes>), used for APPEND bodies
// or arbitrary payloads. Rejects NUL bytes per RFC 3501 CHAR8.
func EncodeLiteral(data []byte) (wireToken, error) {
	for _, b := range data {
		if b == 0 {
			return wireToken{}, fmt.Errorf("%w: NUL byte in IMAP literal", ErrCommandInjection)
		}
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	return wireToken{literal: true, data: cp}, nil
}

// canQuoteASCII returns true iff every byte in s is a printable 7-bit ASCII QUOTED-CHAR
// (no CR, LF, NUL, other CTLs, or high-bit bytes >= 0x80).
func canQuoteASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x20 || b >= 0x7f {
			return false
		}
	}
	return true
}

func quoteIMAP(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' || c == '"' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}

// FormatWireToken renders a single non-literal token or literal size marker for inspection/logging.
func formatWireTokens(tokens []wireToken) string {
	parts := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if tok.literal {
			parts = append(parts, fmt.Sprintf("{%d}", len(tok.data)))
		} else {
			parts = append(parts, tok.raw)
		}
	}
	return strings.Join(parts, " ")
}

// EncodeUTF7IMAP encodes a UTF-8 mailbox name into RFC 3501 §5.1.3 modified UTF-7.
var modifiedUTF7Encoding = base64.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,").WithPadding(base64.NoPadding)

// EncodeUTF7IMAP converts a UTF-8 mailbox name into RFC 3501 §5.1.3 modified UTF-7.
func EncodeUTF7IMAP(s string) string {
	var out strings.Builder
	out.Grow(len(s))

	var nonASCII []rune
	flush := func() {
		if len(nonASCII) == 0 {
			return
		}
		u16 := utf16.Encode(nonASCII)
		buf := make([]byte, len(u16)*2)
		for i, code := range u16 {
			buf[i*2] = byte(code >> 8)
			buf[i*2+1] = byte(code)
		}
		out.WriteByte('&')
		out.WriteString(modifiedUTF7Encoding.EncodeToString(buf))
		out.WriteByte('-')
		nonASCII = nonASCII[:0]
	}

	for _, r := range s {
		if r >= 0x20 && r <= 0x7e {
			flush()
			if r == '&' {
				out.WriteString("&-")
			} else {
				out.WriteRune(r)
			}
		} else {
			nonASCII = append(nonASCII, r)
		}
	}
	flush()
	return out.String()
}

// DecodeUTF7IMAP converts an RFC 3501 §5.1.3 modified UTF-7 mailbox name into UTF-8.
// Malformed escape sequences are returned with an error.
func DecodeUTF7IMAP(s string) (string, error) {
	if !strings.ContainsRune(s, '&') {
		return s, nil
	}
	var out strings.Builder
	out.Grow(len(s))

	for i := 0; i < len(s); {
		if s[i] != '&' {
			out.WriteByte(s[i])
			i++
			continue
		}
		end := strings.IndexByte(s[i+1:], '-')
		if end < 0 {
			return "", fmt.Errorf("%w: unterminated modified UTF-7 shift sequence", ErrResponse)
		}
		encoded := s[i+1 : i+1+end]
		i = i + 1 + end + 1
		if encoded == "" {
			out.WriteByte('&')
			continue
		}
		raw, err := modifiedUTF7Encoding.DecodeString(encoded)
		if err != nil || len(raw)%2 != 0 {
			return "", fmt.Errorf("%w: invalid modified UTF-7 payload", ErrResponse)
		}
		u16 := make([]uint16, len(raw)/2)
		for j := range u16 {
			u16[j] = uint16(raw[j*2])<<8 | uint16(raw[j*2+1])
		}
		for _, r := range utf16.Decode(u16) {
			if !utf8.ValidRune(r) {
				return "", fmt.Errorf("%w: invalid rune in modified UTF-7", ErrResponse)
			}
			out.WriteRune(r)
		}
	}
	return out.String(), nil
}

// ResolveEncodingAlias resolves a charset name or common IANA/RFC 3501 alias to its canonical
// charset identifier, returning fallback (or "UTF-8" when fallback is empty) for empty or
// unrecognized names.
func ResolveEncodingAlias(name, fallback string) string {
	if fallback == "" {
		fallback = "UTF-8"
	}
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return fallback
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "utf-7-imap", "utf7-imap", "utf7imap":
		return "UTF7-IMAP"
	case "us-ascii", "ascii", "ansi_x3.4-1968":
		return "us-ascii"
	case "utf-8", "utf8":
		return "UTF-8"
	case "gb2312", "gb-2312":
		return "GB2312"
	case "latin1", "latin-1", "iso88591", "iso-8859-1", "iso_8859-1":
		return "ISO-8859-1"
	case "cp1250", "windows-1250":
		return "windows-1250"
	case "cp1251", "windows-1251":
		return "windows-1251"
	case "cp1252", "windows-1252":
		return "windows-1252"
	case "cp1253", "windows-1253":
		return "windows-1253"
	case "cp1254", "windows-1254":
		return "windows-1254"
	case "cp1255", "windows-1255":
		return "windows-1255"
	case "cp1256", "windows-1256":
		return "windows-1256"
	case "cp1257", "windows-1257":
		return "windows-1257"
	case "cp1258", "windows-1258":
		return "windows-1258"
	}
	if enc, err := ianaindex.IANA.Encoding(trimmed); err == nil && enc != nil {
		if canon, err := ianaindex.IANA.Name(enc); err == nil && canon != "" {
			return canon
		}
	}
	return fallback
}
