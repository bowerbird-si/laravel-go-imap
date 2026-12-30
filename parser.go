package imap

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// nodeKind distinguishes tokens in a parsed IMAP S-expression response.
type nodeKind int

const (
	nodeAtom nodeKind = iota
	nodeString
	nodeNil
	nodeList
)

// sexpNode is a bounded node in a parsed IMAP response.
type sexpNode struct {
	kind  nodeKind
	value string
	list  []sexpNode
}

func (n sexpNode) isAtom(upper string) bool {
	return n.kind == nodeAtom && strings.EqualFold(n.value, upper)
}

func (n sexpNode) asString() (string, bool) {
	switch n.kind {
	case nodeAtom, nodeString:
		return n.value, true
	case nodeNil:
		return "", false
	default:
		return "", false
	}
}

func (n sexpNode) asUint32() (uint32, bool) {
	if n.kind != nodeAtom && n.kind != nodeString {
		return 0, false
	}
	v, err := strconv.ParseUint(n.value, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func (n sexpNode) asInt64() (int64, bool) {
	if n.kind != nodeAtom && n.kind != nodeString {
		return 0, false
	}
	v, err := strconv.ParseInt(n.value, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// BodyStructure represents a parsed RFC 3501 BODYSTRUCTURE (or BODY) tree.
type BodyStructure struct {
	// Multipart is true when this node is a multipart container (for example multipart/mixed).
	Multipart bool
	// Type is the primary MIME type in lowercase (for example "text", "multipart", "application").
	Type string
	// Subtype is the MIME subtype in lowercase (for example "plain", "html", "mixed", "pdf").
	Subtype string
	// Params holds Content-Type parameters (lowercase keys).
	Params map[string]string
	// ID is the Content-ID (if present).
	ID string
	// Description is the Content-Description (if present).
	Description string
	// Encoding is the Content-Transfer-Encoding (for example "base64", "quoted-printable", "7bit").
	Encoding string
	// Size is the body octet count reported by the server.
	Size int64
	// Lines is the line count for text/* or message/rfc822 parts.
	Lines int64
	// Disposition is the Content-Disposition value (for example "attachment", "inline").
	Disposition string
	// DispositionParams holds Content-Disposition parameters (lowercase keys).
	DispositionParams map[string]string
	// Parts holds child parts for multipart nodes or the embedded body for message/rfc822.
	Parts []*BodyStructure
	// Section is the RFC 3501 MIME part specifier (for example "1", "1.2", "2").
	Section string
}

// wireReader reads bounded IMAP response lines, literals, and S-expressions from an io.Reader.
type wireReader struct {
	streamLiteral func(int64) error
	nodesLeft     int
	remaining     int64
	linesLeft     int
	br            *bufio.Reader
	limits        Limits
	debug         func(direction, line string)
}

func newWireReader(r io.Reader, limits Limits, debug func(direction, line string)) *wireReader {
	lim := limits.withDefaults()
	bufSize := min(lim.MaxResponseLineBytes, 64*1024)
	if bufSize < 4096 {
		bufSize = 4096
	}
	return &wireReader{nodesLeft: lim.MaxResponseNodes,
		remaining: lim.MaxResponseBytes, linesLeft: lim.MaxResponseLines,
		br:     bufio.NewReaderSize(r, bufSize),
		limits: lim,
		debug:  debug,
	}
}

// readBoundedLine reads a single CRLF- or LF-terminated line up to limits.MaxResponseLineBytes
// without allocating unbounded memory. The returned slice excludes trailing \r\n or \n.
func (w *wireReader) readBoundedLine() ([]byte, error) {
	if w.linesLeft <= 0 {
		return nil, ErrResponseLimitExceeded
	}
	w.linesLeft--
	maxBytes := w.limits.MaxResponseLineBytes
	var line []byte
	for {
		frag, err := w.br.ReadSlice('\n')
		if int64(len(frag)) > w.remaining {
			return nil, ErrResponseLimitExceeded
		}
		w.remaining -= int64(len(frag))
		if len(frag) > maxBytes-len(line) {
			return nil, fmt.Errorf("%w (limit %d bytes)", ErrLineLimitExceeded, maxBytes)
		}
		line = append(line, frag...)
		if err == nil {
			break
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err == io.EOF {
			if len(line) == 0 {
				return nil, io.EOF
			}
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	line = bytes.TrimSuffix(line, []byte("\n"))
	line = bytes.TrimSuffix(line, []byte("\r"))
	if w.debug != nil {
		w.debug("<<", "[REDACTED]")
	}
	return line, nil
}

// readLiteralBytes reads exactly n bytes from the stream, enforcing limits.MaxLiteralBytes.
func (w *wireReader) readLiteralBytes(n int64) ([]byte, error) {
	if n < 0 || n > w.limits.MaxLiteralBytes {
		return nil, fmt.Errorf("%w: literal size %d exceeds limit %d", ErrLiteralLimitExceeded, n, w.limits.MaxLiteralBytes)
	}
	if n > w.remaining || int64(int(n)) != n {
		return nil, ErrResponseLimitExceeded
	}
	w.remaining -= n
	buf, err := io.ReadAll(io.LimitReader(w.br, n))
	if err == nil && int64(len(buf)) != n {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return nil, fmt.Errorf("%w: truncated literal: %w", ErrResponse, err)
	}
	return buf, nil
}

// streamLiteralTo copies exactly n literal bytes directly into dst while enforcing maxBytes.
func (w *wireReader) streamLiteralTo(n int64, maxBytes int64, dst io.Writer) (int64, error) {
	if n < 0 {
		return 0, fmt.Errorf("%w: negative literal size %d", ErrResponse, n)
	}
	limit := w.limits.MaxLiteralBytes
	if maxBytes > 0 && maxBytes < limit {
		limit = maxBytes
	}
	if n > limit {
		return 0, fmt.Errorf("%w: literal size %d exceeds limit %d", ErrLiteralLimitExceeded, n, limit)
	}
	if n > w.remaining {
		return 0, ErrResponseLimitExceeded
	}
	w.remaining -= n
	written, err := io.CopyN(dst, w.br, n)
	if err != nil {
		return written, fmt.Errorf("%w: literal stream failed: %w", ErrResponse, err)
	}
	return written, nil
}

// parsedLine holds a single IMAP server response (which may span multiple lines if it contains literals).
type parsedLine struct {
	ids      []uint32
	tag      string // "*", "+", or command tag
	raw      string // raw text after "<tag> " (for status/text responses)
	status   string // "OK", "NO", "BAD", "BYE", "PREAUTH" if applicable
	code     string // optional "[...]" response code content
	text     string // text following status/code
	tokens   []sexpNode
	isUntag  bool
	isCont   bool
	isStatus bool
	isTagged bool
}

// readResponseLine reads and parses a single complete IMAP response (including any inline literals).
func (w *wireReader) readResponseLine(parseTokens bool) (*parsedLine, error) {
	const prefix = "* SEARCH "
	for i := 1; i <= len(prefix); i++ {
		part, err := w.br.Peek(i)
		if err != nil || !strings.EqualFold(string(part), prefix[:i]) {
			break
		}
		if i == len(prefix) {
			return w.searchLine()
		}
	}
	raw, err := w.readBoundedLine()
	if err != nil {
		return nil, err
	}
	return w.parseLineBytes(raw, parseTokens)
}

func (w *wireReader) parseLineBytes(raw []byte, parseTokens bool) (*parsedLine, error) {
	s := string(raw)
	pl := &parsedLine{}

	if strings.HasPrefix(s, "+") {
		pl.tag = "+"
		pl.isCont = true
		pl.raw = strings.TrimPrefix(s, "+")
		pl.raw = strings.TrimPrefix(pl.raw, " ")
		pl.text = pl.raw
		return pl, nil
	}

	tag, rest, hasSpace := strings.Cut(s, " ")
	if !hasSpace || tag == "" {
		return nil, fmt.Errorf("%w: malformed response line %q", ErrResponse, truncateForErr(s))
	}
	pl.tag = tag
	pl.raw = rest
	if tag == "*" {
		pl.isUntag = true
	} else {
		pl.isTagged = true
	}

	// Check status responses: OK, NO, BAD, BYE, PREAUTH.
	firstWord, afterStatus, _ := strings.Cut(rest, " ")
	upperFirst := strings.ToUpper(firstWord)
	if upperFirst == "OK" || upperFirst == "NO" || upperFirst == "BAD" || upperFirst == "BYE" || upperFirst == "PREAUTH" {
		pl.isStatus = true
		pl.status = upperFirst
		afterStatus = strings.TrimLeft(afterStatus, " ")
		if strings.HasPrefix(afterStatus, "[") {
			if closeIdx := strings.IndexByte(afterStatus, ']'); closeIdx > 0 {
				pl.code = afterStatus[1:closeIdx]
				pl.text = strings.TrimSpace(afterStatus[closeIdx+1:])
			} else {
				pl.text = afterStatus
			}
		} else {
			pl.text = afterStatus
		}
		return pl, nil
	}

	if parseTokens || pl.isUntag {
		p := &sexpParser{
			wr:       w,
			cur:      raw[len(tag)+1:],
			maxDepth: w.limits.MaxBodyStructureDepth,
			maxNodes: w.limits.MaxBodyStructureNodes,
		}
		nodes, err := p.parseTopLevel()
		if err != nil {
			return nil, err
		}
		pl.tokens = nodes
	}
	return pl, nil
}

// ParseResponseLine parses a standalone IMAP response line (without streaming follow-up lines)
// using the supplied Limits. Useful for unit testing and fuzzing.
func ParseResponseLine(line []byte, limits Limits) ([]string, error) {
	wr := newWireReader(bytes.NewReader(nil), limits, nil)
	if len(line) > wr.limits.MaxResponseLineBytes {
		return nil, ErrLineLimitExceeded
	}
	if int64(len(line)) > wr.remaining {
		return nil, ErrResponseLimitExceeded
	}
	wr.remaining -= int64(len(line))
	pl, err := wr.parseLineBytes(line, true)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(pl.tokens))
	for _, tok := range pl.tokens {
		out = append(out, flattenNode(tok))
	}
	return out, nil
}

func flattenNode(n sexpNode) string {
	switch n.kind {
	case nodeNil:
		return "NIL"
	case nodeAtom, nodeString:
		return n.value
	case nodeList:
		parts := make([]string, len(n.list))
		for i, c := range n.list {
			parts[i] = flattenNode(c)
		}
		return "(" + strings.Join(parts, " ") + ")"
	default:
		return ""
	}
}

type sexpParser struct {
	wr       *wireReader
	cur      []byte
	pos      int
	depth    int
	nodes    int
	maxDepth int
	maxNodes int
}

func (p *sexpParser) addNode() error {
	if p.wr != nil {
		if p.wr.nodesLeft <= 0 {
			return ErrResponseLimitExceeded
		}
		p.wr.nodesLeft--
	}
	p.nodes++
	if p.nodes > p.maxNodes {
		return fmt.Errorf("%w: exceeded %d nodes", ErrBodyStructureDepthExceeded, p.maxNodes)
	}
	return nil
}

func (p *sexpParser) skipSpaces() {
	for p.pos < len(p.cur) && (p.cur[p.pos] == ' ' || p.cur[p.pos] == '\t') {
		p.pos++
	}
}

func (p *sexpParser) parseTopLevel() ([]sexpNode, error) {
	var out []sexpNode
	for {
		p.skipSpaces()
		if p.pos >= len(p.cur) {
			break
		}
		if p.cur[p.pos] == ')' {
			return nil, fmt.Errorf("%w: unexpected ')' in response", ErrResponse)
		}
		n, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func (p *sexpParser) parseValue() (sexpNode, error) {
	p.skipSpaces()
	if p.pos >= len(p.cur) {
		return sexpNode{}, fmt.Errorf("%w: unexpected end of response", ErrResponse)
	}
	if err := p.addNode(); err != nil {
		return sexpNode{}, err
	}
	ch := p.cur[p.pos]
	switch ch {
	case '(':
		return p.parseList()
	case '"':
		return p.parseQuoted()
	case '{':
		return p.parseLiteral()
	default:
		return p.parseAtom()
	}
}

func (p *sexpParser) parseList() (sexpNode, error) {
	p.depth++
	if p.depth > min(p.maxDepth, 128) {
		return sexpNode{}, fmt.Errorf("%w: nesting depth exceeded %d", ErrBodyStructureDepthExceeded, p.maxDepth)
	}
	defer func() { p.depth-- }()

	p.pos++ // consume '('
	var items []sexpNode
	for {
		p.skipSpaces()
		if p.pos >= len(p.cur) {
			return sexpNode{}, fmt.Errorf("%w: unterminated '(' in response", ErrResponse)
		}
		if p.cur[p.pos] == ')' {
			p.pos++
			return sexpNode{kind: nodeList, list: items}, nil
		}
		val, err := p.parseValue()
		if err != nil {
			return sexpNode{}, err
		}
		items = append(items, val)
	}
}

func (p *sexpParser) parseQuoted() (sexpNode, error) {
	p.pos++ // consume opening '"'
	var b strings.Builder
	for p.pos < len(p.cur) {
		c := p.cur[p.pos]
		p.pos++
		if c == '\\' {
			if p.pos >= len(p.cur) {
				return sexpNode{}, fmt.Errorf("%w: trailing backslash in quoted string", ErrResponse)
			}
			b.WriteByte(p.cur[p.pos])
			p.pos++
			continue
		}
		if c == '"' {
			return sexpNode{kind: nodeString, value: b.String()}, nil
		}
		b.WriteByte(c)
	}
	return sexpNode{}, fmt.Errorf("%w: unterminated quoted string", ErrResponse)
}

func (p *sexpParser) parseLiteral() (sexpNode, error) {
	p.pos++ // consume '{'
	start := p.pos
	for p.pos < len(p.cur) && p.cur[p.pos] != '}' {
		p.pos++
	}
	if p.pos >= len(p.cur) {
		return sexpNode{}, fmt.Errorf("%w: unterminated literal size", ErrResponse)
	}
	sizeStr := string(p.cur[start:p.pos])
	sizeStr = strings.TrimSuffix(sizeStr, "+") // RFC 2088 LITERAL+ tolerance
	p.pos++                                    // consume '}'
	if p.pos != len(p.cur) {
		return sexpNode{}, ErrResponse
	}
	n, err := strconv.ParseInt(sizeStr, 10, 64)
	if err != nil || n < 0 {
		return sexpNode{}, fmt.Errorf("%w: invalid literal size %q", ErrResponse, sizeStr)
	}
	if p.wr == nil {
		return sexpNode{}, fmt.Errorf("%w: literal requires stream reader", ErrResponse)
	}
	var data []byte
	if p.wr.streamLiteral != nil {
		err = p.wr.streamLiteral(n)
	} else {
		data, err = p.wr.readLiteralBytes(n)
	}
	if err != nil {
		return sexpNode{}, err
	}
	// After the literal octets, read the continuation of the current response line.
	nextLine, err := p.wr.readBoundedLine()
	if err != nil {
		return sexpNode{}, fmt.Errorf("%w: missing line after literal: %w", ErrResponse, err)
	}
	p.cur = nextLine
	p.pos = 0
	return sexpNode{kind: nodeString, value: string(data)}, nil
}

func (p *sexpParser) parseAtom() (sexpNode, error) {
	start := p.pos
	inBracket := false
	bracketParenDepth := 0
	for p.pos < len(p.cur) {
		c := p.cur[p.pos]
		if inBracket {
			if c == '(' {
				bracketParenDepth++
			} else if c == ')' {
				if bracketParenDepth > 0 {
					bracketParenDepth--
				}
			} else if c == ']' && bracketParenDepth == 0 {
				inBracket = false
			}
			p.pos++
			continue
		}
		if c == '[' {
			inBracket = true
			p.pos++
			continue
		}
		if c == ' ' || c == '\t' || c == '(' || c == ')' || c == '"' {
			break
		}
		p.pos++
	}
	val := string(p.cur[start:p.pos])
	if val == "" {
		return sexpNode{}, fmt.Errorf("%w: empty atom", ErrResponse)
	}
	if strings.EqualFold(val, "NIL") {
		return sexpNode{kind: nodeNil, value: "NIL"}, nil
	}
	return sexpNode{kind: nodeAtom, value: val}, nil
}

// ParseBodyStructure parses an RFC 3501 BODYSTRUCTURE (or BODY) S-expression string into a
// bounded BodyStructure tree, enforcing Limits.MaxBodyStructureDepth and Limits.MaxBodyStructureNodes.
func ParseBodyStructure(raw string, limits Limits) (*BodyStructure, error) {
	lim := limits.withDefaults()
	p := &sexpParser{
		cur:      []byte(strings.TrimSpace(raw)),
		maxDepth: lim.MaxBodyStructureDepth,
		maxNodes: lim.MaxBodyStructureNodes,
	}
	root, err := p.parseValue()
	if err != nil {
		return nil, err
	}
	p.skipSpaces()
	if p.pos < len(p.cur) {
		return nil, fmt.Errorf("%w: trailing bytes after BODYSTRUCTURE", ErrResponse)
	}
	return decodeBodyStructureNode(root, "", 0, lim.MaxBodyStructureDepth)
}

func decodeBodyStructureNode(node sexpNode, section string, depth, maxDepth int) (*BodyStructure, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("%w: BODYSTRUCTURE nesting depth exceeded %d", ErrBodyStructureDepthExceeded, maxDepth)
	}
	if node.kind != nodeList || len(node.list) == 0 {
		return nil, fmt.Errorf("%w: expected parenthesized BODYSTRUCTURE list", ErrResponse)
	}
	items := node.list

	// Multipart: starts with one or more nested body lists followed by subtype string.
	if items[0].kind == nodeList {
		bs := &BodyStructure{
			Multipart: true,
			Type:      "multipart",
			Section:   section,
		}
		i := 0
		for i < len(items) && items[i].kind == nodeList {
			childSec := strconv.Itoa(i + 1)
			if section != "" {
				childSec = section + "." + childSec
			}
			child, err := decodeBodyStructureNode(items[i], childSec, depth+1, maxDepth)
			if err != nil {
				return nil, err
			}
			bs.Parts = append(bs.Parts, child)
			i++
		}
		if i < len(items) {
			if sub, ok := items[i].asString(); ok {
				bs.Subtype = strings.ToLower(sub)
			}
			i++
		}
		if i < len(items) {
			bs.Params = parseBodyParams(items[i])
			i++
		}
		if i < len(items) {
			bs.Disposition, bs.DispositionParams = parseBodyDisposition(items[i])
		}
		return bs, nil
	}

	// Single-part body: type subtype params id desc encoding size [lines/envelope+body] [md5] [disposition]...
	if len(items) < 7 {
		return nil, fmt.Errorf("%w: BODYSTRUCTURE single part requires at least 7 fields, got %d", ErrResponse, len(items))
	}
	typ, _ := items[0].asString()
	sub, _ := items[1].asString()
	id, _ := items[3].asString()
	desc, _ := items[4].asString()
	enc, _ := items[5].asString()
	size, _ := items[6].asInt64()

	sec := section
	if sec == "" {
		sec = "1"
	}
	bs := &BodyStructure{
		Multipart:   false,
		Type:        strings.ToLower(typ),
		Subtype:     strings.ToLower(sub),
		Params:      parseBodyParams(items[2]),
		ID:          strings.Trim(id, "<>"),
		Description: desc,
		Encoding:    strings.ToLower(enc),
		Size:        size,
		Section:     sec,
	}

	idx := 7
	if bs.Type == "text" {
		if idx < len(items) {
			bs.Lines, _ = items[idx].asInt64()
			idx++
		}
	} else if bs.Type == "message" && bs.Subtype == "rfc822" {
		// envelope, embedded body structure, lines
		if idx < len(items) {
			idx++ // skip envelope list
		}
		if idx < len(items) && items[idx].kind == nodeList {
			embedded, err := decodeBodyStructureNode(items[idx], sec, depth+1, maxDepth)
			if err != nil {
				return nil, err
			}
			bs.Parts = append(bs.Parts, embedded)
			idx++
		}
		if idx < len(items) {
			bs.Lines, _ = items[idx].asInt64()
			idx++
		}
	}

	// Optional extension fields: md5, disposition, language, location.
	if idx < len(items) {
		idx++ // md5
	}
	if idx < len(items) {
		bs.Disposition, bs.DispositionParams = parseBodyDisposition(items[idx])
	}
	return bs, nil
}

func parseBodyParams(node sexpNode) map[string]string {
	if node.kind != nodeList || len(node.list) == 0 {
		return nil
	}
	out := make(map[string]string, len(node.list)/2)
	for i := 0; i+1 < len(node.list); i += 2 {
		k, okK := node.list[i].asString()
		v, _ := node.list[i+1].asString()
		if okK {
			out[strings.ToLower(k)] = v
		}
	}
	return out
}

func parseBodyDisposition(node sexpNode) (string, map[string]string) {
	if node.kind != nodeList || len(node.list) == 0 {
		return "", nil
	}
	disp, _ := node.list[0].asString()
	var params map[string]string
	if len(node.list) > 1 {
		params = parseBodyParams(node.list[1])
	}
	return strings.ToLower(disp), params
}

func truncateForErr(s string) string {
	if len(s) <= 80 {
		return s
	}
	return s[:80] + "..."
}

// SEARCH is a flat list of decimal IDs and does not need an S-expression tree.
func (w *wireReader) searchLine() (*parsedLine, error) {
	if w.linesLeft <= 0 || w.remaining < 9 {
		return nil, ErrResponseLimitExceeded
	}
	w.linesLeft--
	w.remaining -= 9
	if _, err := w.br.Discard(9); err != nil {
		return nil, err
	}
	line := &parsedLine{tag: "*", isUntag: true}
	var id uint64
	cr := false
	for w.remaining > 0 {
		b, err := w.br.ReadByte()
		if err != nil {
			return nil, err
		}
		w.remaining--
		if cr && b != '\n' {
			return nil, ErrResponse
		}
		switch {
		case b == '(' && id == 0:
			var suffix []byte
			for len(suffix) < 32 && w.remaining > 0 {
				next, err := w.br.ReadByte()
				if err != nil {
					return nil, err
				}
				w.remaining--
				if next == '\n' {
					v := strings.TrimSpace(strings.ToUpper(string(suffix)))
					if !strings.HasPrefix(v, "MODSEQ ") || !strings.HasSuffix(v, ")") {
						return nil, ErrResponse
					}
					if _, err := strconv.ParseUint(v[7:len(v)-1], 10, 64); err != nil {
						return nil, ErrResponse
					}
					return line, nil
				}
				suffix = append(suffix, next)
			}
			return nil, ErrResponse
		case b >= '0' && b <= '9':
			id = id*10 + uint64(b-'0')
			if id > 1<<32-1 {
				return nil, ErrResponse
			}
		case b == '\r':
			cr = true
		case b == ' ' || b == '\n':
			if id > 0 {
				line.ids = append(line.ids, uint32(id))
				id = 0
			}
			if b == '\n' {
				return line, nil
			}
		default:
			return nil, ErrResponse
		}
	}
	return nil, ErrResponseLimitExceeded
}
