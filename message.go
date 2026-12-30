package imap

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	mailmime "github.com/bowerbird-si/laravel-go-mail-mime"
)

// Message represents an IMAP email message with parsed headers, bodies, flags, and attachments
// (PHP equivalent: Webklex\PHPIMAP\Message).
type Message struct {
	origin       messageOrigin
	UID          uint32
	Msgn         uint32
	MsgList      int
	Size         int64
	FolderPath   string
	FetchOptions FetchOption
	Sequence     SequenceType
	Header       *Header
	Bodies       map[string]string
	Attachments  []*Attachment
	Flags        map[string]string
	RawBody      string
	InternalDate string

	client *Client
	config Config
	parsed *mailmime.Message
}

// MessageCollection holds an ordered list of fetched messages with keyed lookup
// (PHP equivalent: Webklex\PHPIMAP\Support\MessageCollection).
type MessageCollection struct {
	Items []*Message
	ByKey map[string]*Message
	Total int
}

// Len returns the number of messages in the collection.
func (c *MessageCollection) Len() int {
	if c == nil {
		return 0
	}
	return len(c.Items)
}

// First returns the first message or nil when empty.
func (c *MessageCollection) First() *Message {
	if c == nil || len(c.Items) == 0 {
		return nil
	}
	return c.Items[0]
}

// Last returns the last message or nil when empty.
func (c *MessageCollection) Last() *Message {
	if c == nil || len(c.Items) == 0 {
		return nil
	}
	return c.Items[len(c.Items)-1]
}

// MessagePage holds a single paginated slice of messages (framework-free;
// does not depend on go.laravel.com/pagination).
type MessagePage struct {
	Items       []*Message
	Total       int
	PerPage     int
	CurrentPage int
	LastPage    int
}

// ParseOption configures standalone message parsing (ParseMessage / ParseMessageReader / ParseMessageFile).
type ParseOption func(*Config)

// WithParseConfig overrides the Config used when parsing a raw message.
func WithParseConfig(cfg Config) ParseOption {
	return func(c *Config) {
		*c = cfg.Clone()
	}
}

// WithParseLimits overrides resource Limits used when parsing a raw message.
func WithParseLimits(lim Limits) ParseOption {
	return func(c *Config) {
		c.Limits = lim
	}
}

func newMailMimeParser(lim Limits) *mailmime.Parser {
	l := lim.withDefaults()
	return mailmime.NewParser(
		mailmime.WithMaxInputBytes(l.MaxMessageBytes),
		mailmime.WithMaxDecodedBytes(l.MaxAttachmentBytes),
		mailmime.WithMaxPartDepth(min(64, l.MaxBodyStructureDepth)),
		mailmime.WithStrictLimits(true),
		mailmime.WithMaxPartCount(l.MaxBodyStructureNodes),
	)
}

// ParseMessage parses a raw RFC 5322 message from bytes (PHP equivalent: Message::fromString()).
func ParseMessage(raw []byte, opts ...ParseOption) (*Message, error) {
	cfg := DefaultConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	lim := cfg.Limits.withDefaults()
	if int64(len(raw)) > lim.MaxMessageBytes {
		return nil, fmt.Errorf("%w: %d bytes exceeds limit %d", ErrMessageLimitExceeded, len(raw), lim.MaxMessageBytes)
	}
	return parseRawHeaderAndBody(raw, nil, nil, cfg)
}

// ParseMessageString parses a raw RFC 5322 message from a string (PHP equivalent: Message::fromString()).
func ParseMessageString(raw string, opts ...ParseOption) (*Message, error) {
	return ParseMessage([]byte(raw), opts...)
}

// ParseMessageReader reads up to Limits.MaxMessageBytes from r and parses an RFC 5322 message.
func ParseMessageReader(r io.Reader, opts ...ParseOption) (*Message, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: reader is nil", ErrMessageContentFetching)
	}
	cfg := DefaultConfig()
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	lim := cfg.Limits.withDefaults()
	limit := lim.MaxMessageBytes
	if limit < 1<<63-1 {
		limit++
	}
	data, err := io.ReadAll(io.LimitReader(r, limit))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMessageContentFetching, err)
	}
	if int64(len(data)) > lim.MaxMessageBytes {
		return nil, fmt.Errorf("%w: input exceeds limit %d", ErrMessageLimitExceeded, lim.MaxMessageBytes)
	}
	return parseRawHeaderAndBody(data, nil, nil, cfg)
}

// ParseMessageFile reads and parses a raw .eml file bounded by Limits.MaxMessageBytes
// (PHP equivalent: Message::fromFile()).
func ParseMessageFile(path string, opts ...ParseOption) (*Message, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMessageContentFetching, err)
	}
	defer f.Close()
	return ParseMessageReader(f, opts...)
}

// parseRawHeaderAndBody parses either a full RFC 5322 blob (when rawBody == nil) or
// separate rawHeader + rawBody fetched from IMAP.
func parseRawHeaderAndBody(rawHeader, rawBody []byte, rawFlags []string, cfg Config) (*Message, error) {
	lim := cfg.Limits.withDefaults()
	var full []byte
	var headerStr, bodyStr string

	if rawBody == nil {
		normalized := normalizeMessageLineEndings(rawHeader)
		if idx := bytes.Index(normalized, []byte("\r\n\r\n")); idx >= 0 {
			headerStr = string(normalized[:idx])
			bodyStr = string(normalized[idx+4:])
		} else {
			headerStr = string(normalized)
			bodyStr = ""
		}
		full = normalized
	} else {
		headerStr = string(bytes.TrimRight(rawHeader, "\r\n"))
		bodyStr = string(rawBody)
		full = make([]byte, 0, len(headerStr)+4+len(rawBody))
		full = append(full, headerStr...)
		full = append(full, "\r\n\r\n"...)
		full = append(full, rawBody...)
	}

	if int64(len(full)) > lim.MaxMessageBytes {
		return nil, fmt.Errorf("%w: %d bytes exceeds limit %d", ErrMessageLimitExceeded, len(full), lim.MaxMessageBytes)
	}

	parser := newMailMimeParser(lim)
	mm, err := parser.ParseBytes(full)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMessageContentFetching, err)
	}

	hdr, err := headerFromMailMime(mm.Part, headerStr, cfg)
	if err != nil {
		return nil, err
	}

	msg := &Message{
		FetchOptions: cfg.Options.Fetch,
		Sequence:     cfg.Options.Sequence,
		Header:       hdr,
		Bodies:       make(map[string]string),
		Flags:        make(map[string]string),
		RawBody:      bodyStr,
		config:       cfg,
		parsed:       mm,
	}
	msg.parseRawFlags(rawFlags)

	if err := msg.extractParts(mm, cfg); err != nil {
		return nil, err
	}
	return msg, nil
}

func normalizeMessageLineEndings(raw []byte) []byte {
	if bytes.Contains(raw, []byte("\r\n")) {
		return raw
	}
	return bytes.ReplaceAll(raw, []byte("\n"), []byte("\r\n"))
}

func (m *Message) parseRawFlags(rawFlags []string) {
	m.Flags = make(map[string]string)
	allowed := m.config.Options.AvailableFlags
	acceptAll := m.config.Options.AcceptAllFlags || allowed == nil
	for _, f := range rawFlags {
		trimmed := strings.TrimPrefix(strings.TrimSpace(f), `\`)
		if trimmed == "" {
			continue
		}
		key := strings.ToLower(trimmed)
		if acceptAll || slices.Contains(allowed, key) {
			m.Flags[key] = trimmed
		}
	}
}

func (m *Message) extractParts(mm *mailmime.Message, cfg Config) error {
	if mm == nil || mm.Part == nil {
		return nil
	}
	lim := cfg.Limits.withDefaults()
	dispositions := cfg.Options.Dispositions
	if len(dispositions) == 0 {
		dispositions = []string{"attachment", "inline"}
	}

	var leafParts []*mailmime.Part
	collectLeafParts(mm.Part, &leafParts, 0, lim.MaxBodyStructureDepth)

	bodyParts := make(map[string][]string)
	var totalAttachBytes int64
	partNum := 0
	for _, p := range leafParts {
		ct := strings.ToLower(p.ContentType())
		primary, subtype, _ := strings.Cut(ct, "/")
		disp := strings.ToLower(strings.TrimSpace(p.ContentDisposition()))
		filename := p.Filename()
		name := p.HeaderParameter(mailmime.HeaderContentType, "name")
		cid := strings.Trim(strings.TrimSpace(p.ContentID()), "<>")
		hasCID := cid != ""

		isAtt := classifyPartAsAttachment(primary, subtype, disp, filename, name, hasCID, dispositions)
		if isAtt {
			if !p.HasContent() {
				partNum++
				continue
			}
			data, err := p.BinaryContent()
			if err != nil {
				return fmt.Errorf("%w: %w", ErrMessageContentFetching, err)
			}
			size := int64(len(data))
			if size == 0 {
				partNum++
				continue
			}
			if size > lim.MaxAttachmentBytes {
				return fmt.Errorf("%w: attachment %q is %d bytes (limit %d)", ErrAttachmentLimitExceeded, filename, size, lim.MaxAttachmentBytes)
			}
			totalAttachBytes += size
			if totalAttachBytes > lim.MaxTotalAttachmentsBytes {
				return fmt.Errorf("%w: total attachments %d bytes exceeds limit %d", ErrAttachmentLimitExceeded, totalAttachBytes, lim.MaxTotalAttachmentsBytes)
			}
			hash := crc32cHex(data)
			id := cid
			if id == "" {
				id = hash
			}
			decodedFilename := filename
			decodedName := name
			if cfg.Security.SanitizeFilenames {
				if decodedFilename != "" {
					decodedFilename = SanitizeFilename(decodedFilename)
				}
				if decodedName != "" {
					decodedName = SanitizeFilename(decodedName)
				}
			}
			if decodedFilename == "" {
				if decodedName != "" {
					decodedFilename = decodedName
				} else {
					decodedFilename = hash
				}
			}
			if decodedName == "" {
				decodedName = decodedFilename
			}
			att := &Attachment{
				PartNumber:  partNum,
				ID:          id,
				Hash:        hash,
				Type:        primaryTypeName(ct),
				ContentType: ct,
				Disposition: disp,
				Description: p.HeaderValue(mailmime.HeaderContentDescription),
				Name:        decodedName,
				Filename:    decodedFilename,
				Size:        size,
				content:     data,
				limits:      lim,
				part:        p,
			}
			m.Attachments = append(m.Attachments, att)
		} else {
			var text string
			if p.HasContent() {
				var err error
				if cs := strings.ToLower(p.Charset()); cs == "utf-8" || cs == "utf8" || cs == "us-ascii" {
					var decoded []byte
					decoded, err = p.BinaryContent()
					text = decodeText(decoded)
				} else {
					text, err = p.Content()
				}
				if err != nil {
					return fmt.Errorf("%w: %w", ErrMessageContentFetching, err)
				}
			}
			key := subtype
			if key == "" || key == "plain" {
				key = "text"
			}
			text = strings.TrimRight(text, "\r\n")
			if text != "" {
				bodyParts[key] = append(bodyParts[key], text)
			} else if _, ok := bodyParts[key]; !ok {
				bodyParts[key] = nil
			}
		}
		partNum++
	}
	for key, parts := range bodyParts {
		m.Bodies[key] = strings.Join(parts, "\n")
	}
	return nil
}

func collectLeafParts(p *mailmime.Part, out *[]*mailmime.Part, depth, maxDepth int) {
	if p == nil || depth > maxDepth {
		return
	}
	if p.IsMultiPart() {
		for _, child := range p.ChildParts(nil) {
			collectLeafParts(child, out, depth+1, maxDepth)
		}
		return
	}
	if p.HasContent() || p.ContentType() != "" {
		*out = append(*out, p)
	}
}

// classifyPartAsAttachment mirrors webklex/php-imap Part::isAttachment().
func classifyPartAsAttachment(primary, subtype, disp, filename, name string, hasCID bool, allowedDispositions []string) bool {
	validDisp := disp != "" && slices.Contains(allowedDispositions, disp)
	if (primary == "" || primary == "text") && (disp == "" || !validDisp) {
		if (subtype == "" || subtype == "plain" || subtype == "html") && filename == "" && name == "" {
			return false
		}
	}
	if disp == "inline" && filename == "" && name == "" && !hasCID {
		return false
	}
	return true
}

// Subject returns the decoded message subject (PHP equivalent: Message::getSubject()).
func (m *Message) Subject() string {
	if m == nil || m.Header == nil {
		return ""
	}
	return m.Header.Subject
}

// MessageID returns the stripped Message-ID (PHP equivalent: Message::getMessageId()).
func (m *Message) MessageID() string {
	if m == nil || m.Header == nil {
		return ""
	}
	return m.Header.MessageID
}

// Date returns the parsed message Date header or nil (PHP equivalent: Message::getDate()).
func (m *Message) Date() *time.Time {
	if m == nil || m.Header == nil {
		return nil
	}
	return m.Header.Date
}

// From returns the From addresses.
func (m *Message) From() []Address {
	if m == nil || m.Header == nil {
		return nil
	}
	return m.Header.From
}

// To returns the To addresses.
func (m *Message) To() []Address {
	if m == nil || m.Header == nil {
		return nil
	}
	return m.Header.To
}

// Cc returns the Cc addresses.
func (m *Message) Cc() []Address {
	if m == nil || m.Header == nil {
		return nil
	}
	return m.Header.Cc
}

// Bcc returns the Bcc addresses.
func (m *Message) Bcc() []Address {
	if m == nil || m.Header == nil {
		return nil
	}
	return m.Header.Bcc
}

// HasTextBody reports whether a non-empty plain-text body is present (PHP equivalent: Message::hasTextBody()).
func (m *Message) HasTextBody() bool {
	return m != nil && m.Bodies["text"] != ""
}

// TextBody returns the plain-text body, or "" (PHP equivalent: Message::getTextBody()).
func (m *Message) TextBody() string {
	if m == nil {
		return ""
	}
	return m.Bodies["text"]
}

// HasHTMLBody reports whether a non-empty HTML body is present (PHP equivalent: Message::hasHTMLBody()).
func (m *Message) HasHTMLBody() bool {
	return m != nil && m.Bodies["html"] != ""
}

// HTMLBody returns the HTML body, or "" (PHP equivalent: Message::getHTMLBody()).
func (m *Message) HTMLBody() string {
	if m == nil {
		return ""
	}
	return m.Bodies["html"]
}

// CustomHTMLBody runs transform across every attachment on the HTML body
// (PHP equivalent: MessageMask::getCustomHTMLBody()).
func (m *Message) CustomHTMLBody(transform func(body string, att *Attachment) string) string {
	body := m.HTMLBody()
	if body == "" || transform == nil {
		return body
	}
	for _, att := range m.Attachments {
		body = transform(body, att)
	}
	return body
}

// HTMLBodyWithEmbeddedBase64Images replaces cid:<id> references in the HTML body with
// inline base64 data URIs (PHP equivalent: MessageMask::getHTMLBodyWithEmbeddedBase64Images()).
func (m *Message) HTMLBodyWithEmbeddedBase64Images() string {
	return m.CustomHTMLBody(func(body string, att *Attachment) string {
		if att == nil || att.ID == "" {
			return body
		}
		needle := "cid:" + att.ID
		count := strings.Count(body, needle)
		limit := m.config.Limits.withDefaults().MaxEmbeddedBytes
		if count == 0 || len(body) > limit {
			return body
		}
		data, err := att.Content()
		if err != nil {
			return body
		}
		if len(data) > limit {
			return body
		}
		b64Len := ((len(data) + 2) / 3) * 4
		ct := att.ContentType
		if ct == "" {
			ct = "application/octet-stream"
		}
		if len("data:;base64, ")+len(ct)+b64Len > len(needle)+(limit-len(body))/count {
			return body
		}
		b64, err := att.ContentBase64()
		if err != nil {
			return body
		}

		return strings.ReplaceAll(body, "cid:"+att.ID, "data:"+ct+";base64, "+b64)
	})
}

// HasAttachments reports whether the message has one or more attachments.
func (m *Message) HasAttachments() bool {
	return m != nil && len(m.Attachments) > 0
}

// HasFlag reports whether flag is set on the message (case-insensitive, optional leading "\").
func (m *Message) HasFlag(flag string) bool {
	if m == nil || m.Flags == nil {
		return false
	}
	key := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(flag), `\`))
	_, ok := m.Flags[key]
	return ok
}

// SequenceID returns UID when Sequence == STUID, otherwise Msgn.
func (m *Message) SequenceID() uint32 {
	if m == nil {
		return 0
	}
	if m.Sequence == STMsgn {
		return m.Msgn
	}
	return m.UID
}

// Is compares two messages by UID, Message-ID, Subject, and Date (PHP equivalent: Message::is()).
func (m *Message) Is(other *Message) bool {
	if m == nil || other == nil {
		return false
	}
	if m.UID != other.UID || m.MessageID() != other.MessageID() || m.Subject() != other.Subject() {
		return false
	}
	d1, d2 := m.Date(), other.Date()
	if d1 == nil && d2 == nil {
		return true
	}
	if d1 == nil || d2 == nil {
		return false
	}
	return d1.Equal(*d2)
}

// SetFlag adds one or more flags to the message on the server (PHP equivalent: Message::setFlag()).
func (m *Message) SetFlag(ctx context.Context, flags ...string) error {
	return m.modifyFlags(ctx, "+", flags)
}

// AddFlag is an alias for SetFlag (PHP equivalent: Message::addFlag()).
func (m *Message) AddFlag(ctx context.Context, flags ...string) error {
	return m.SetFlag(ctx, flags...)
}

// UnsetFlag removes one or more flags from the message on the server (PHP equivalent: Message::unsetFlag()).
func (m *Message) UnsetFlag(ctx context.Context, flags ...string) error {
	return m.modifyFlags(ctx, "-", flags)
}

// RemoveFlag is an alias for UnsetFlag (PHP equivalent: Message::removeFlag()).
func (m *Message) RemoveFlag(ctx context.Context, flags ...string) error {
	return m.UnsetFlag(ctx, flags...)
}

func (m *Message) modifyFlags(ctx context.Context, mode string, flags []string) error {
	if m == nil || m.client == nil {
		return fmt.Errorf("%w: message is not bound to a connected client", ErrMessageFlag)
	}
	if len(flags) == 0 {
		return fmt.Errorf("%w: at least one flag is required", ErrMessageFlag)
	}
	if err := m.selectMessage(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrMessageFlag, err)
	}
	wireFlags := make([]string, len(flags))
	for i, f := range flags {
		f = strings.TrimSpace(f)
		if !strings.HasPrefix(f, `\`) && isSystemFlag(f) {
			f = `\` + f
		}
		if err := ValidateFlag(f); err != nil {
			return fmt.Errorf("%w: %w", ErrMessageFlag, err)
		}
		wireFlags[i] = f
	}
	idStr := strconv.FormatUint(uint64(m.UID), 10)
	if _, err := m.client.session().Store(m.commandContext(ctx), idStr, wireFlags, mode, true, STUID); err != nil {
		return fmt.Errorf("%w: %w", ErrMessageFlag, err)
	}
	// Refresh flags from server.
	res, err := m.client.session().Fetch(m.commandContext(ctx), idStr, []string{"FLAGS"}, STUID)
	if err == nil && len(res) > 0 {
		m.parseRawFlags(res[0].Flags)
	}
	evKind := EventFlagNew
	if mode == "-" {
		evKind = EventFlagDeleted
	}
	m.client.emit(Event{
		Kind:    evKind,
		Message: m,
		Flag:    strings.Join(wireFlags, " "),
	})
	return nil
}

func isSystemFlag(f string) bool {
	switch strings.ToLower(strings.TrimPrefix(f, `\`)) {
	case "seen", "answered", "flagged", "deleted", "draft", "recent":
		return true
	default:
		return false
	}
}

// FetchSize fetches RFC822.SIZE from the server and caches it in m.Size.
func (m *Message) FetchSize(ctx context.Context) (int64, error) {
	if m == nil || m.client == nil {
		return 0, fmt.Errorf("%w: message is not bound to a client", ErrMessageSizeFetching)
	}
	if err := m.selectMessage(ctx); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrMessageSizeFetching, err)
	}
	idStr := strconv.FormatUint(uint64(m.UID), 10)
	res, err := m.client.session().Fetch(m.commandContext(ctx), idStr, []string{"RFC822.SIZE"}, STUID)
	if err != nil || len(res) == 0 {
		return 0, fmt.Errorf("%w: %w", ErrMessageSizeFetching, err)
	}
	m.Size = res[0].Size
	return m.Size, nil
}

// FetchBody fetches and parses the message body if it was not fetched initially
// (PHP equivalent: Message::parseBody()).
func (m *Message) FetchBody(ctx context.Context) error {
	return m.fetchBodyWithItem(ctx, bodyFetchItem(m.FetchOptions, m.clientAccountRFC()))
}

// Peek fetches and parses the message body using BODY.PEEK[TEXT] so the \Seen flag is never
// mutated on the server (PHP equivalent: Message::peek()).
func (m *Message) Peek(ctx context.Context) error {
	return m.fetchBodyWithItem(ctx, "BODY.PEEK[TEXT]")
}

func (m *Message) clientAccountRFC() string {
	if m == nil || m.client == nil {
		return "RFC822"
	}
	return m.client.account.EffectiveRFC()
}

func (m *Message) fetchBodyWithItem(ctx context.Context, item string) error {
	if m == nil || m.client == nil {
		return fmt.Errorf("%w: message is not bound to a client", ErrMessageContentFetching)
	}
	if err := m.selectMessage(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrMessageContentFetching, err)
	}
	idStr := strconv.FormatUint(uint64(m.UID), 10)
	res, err := m.client.session().Fetch(m.commandContext(ctx), idStr, []string{item}, STUID)
	if err != nil || len(res) == 0 {
		return fmt.Errorf("%w: %w", ErrMessageContentFetching, err)
	}
	rawHeader := ""
	if m.Header != nil {
		rawHeader = m.Header.Raw
	}
	reparsed, err := parseRawHeaderAndBody([]byte(rawHeader), res[0].Body, nil, m.config)
	if err != nil {
		return err
	}
	m.RawBody = reparsed.RawBody
	m.Bodies = reparsed.Bodies
	m.Attachments = reparsed.Attachments
	m.parsed = reparsed.parsed
	return nil
}

// StreamBody streams the raw message body directly from the IMAP connection into dst
// bounded by Limits.MaxMessageBytes, avoiding full-message buffering in memory.
func (m *Message) StreamBody(ctx context.Context, dst io.Writer) (int64, error) {
	if m == nil || m.client == nil {
		return 0, fmt.Errorf("%w: message is not bound to a client", ErrMessageContentFetching)
	}
	if err := m.selectMessage(ctx); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrMessageContentFetching, err)
	}
	item := bodyFetchItem(m.FetchOptions, m.client.account.EffectiveRFC())
	return m.client.session().StreamFetchItem(m.commandContext(ctx), m.UID, item, STUID, m.config.Limits.withDefaults().MaxMessageBytes, dst)
}

// StreamPart streams a specific RFC 3501 MIME part (for example "1", "1.2", or "2") directly
// from the IMAP server into dst bounded by Limits.MaxAttachmentBytes.
func (m *Message) StreamPart(ctx context.Context, section string, dst io.Writer) (int64, error) {
	if m == nil || m.client == nil {
		return 0, fmt.Errorf("%w: message is not bound to a client", ErrMessageContentFetching)
	}
	if err := validatePartSection(section); err != nil {
		return 0, err
	}
	if err := m.selectMessage(ctx); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrMessageContentFetching, err)
	}
	item := "BODY.PEEK[" + section + "]"
	if m.FetchOptions == FTUID {
		item = "BODY[" + section + "]"
	}
	return m.client.session().StreamFetchItem(m.commandContext(ctx), m.UID, item, STUID, m.config.Limits.withDefaults().MaxAttachmentBytes, dst)
}

func validatePartSection(section string) error {
	if section == "" {
		return fmt.Errorf("%w: empty part section", ErrCommandInjection)
	}
	for _, seg := range strings.Split(section, ".") {
		if seg == "" {
			return fmt.Errorf("%w: invalid part section %q", ErrCommandInjection, section)
		}
		for i := 0; i < len(seg); i++ {
			if seg[i] < '0' || seg[i] > '9' {
				return fmt.Errorf("%w: non-numeric part section %q", ErrCommandInjection, section)
			}
		}
	}
	return nil
}

// Copy copies this message to destFolderPath (PHP equivalent: Message::copy()).
func (m *Message) Copy(ctx context.Context, destFolderPath string, expunge bool) error {
	if m == nil || m.client == nil {
		return ErrClosed
	}
	if err := m.selectMessage(ctx); err != nil {
		return err
	}
	idStr := strconv.FormatUint(uint64(m.UID), 10)
	wireDest := EncodeUTF7IMAP(destFolderPath)
	if err := m.client.session().Copy(m.commandContext(ctx), idStr, wireDest, STUID); err != nil {
		return err
	}

	m.client.emit(Event{Kind: EventMessageCopied, OldMessage: m})
	return nil
}

// Move moves this message to destFolderPath (PHP equivalent: Message::move()).
func (m *Message) Move(ctx context.Context, dest string, expunge bool) error {
	_, err := m.MoveWithResult(ctx, dest)
	return err
}

// Removal describes the original message after a move or delete.
type Removal string

const (
	// Removed means MOVE or UID EXPUNGE completed.
	Removed Removal = "removed"
	// Flagged means the original remains marked for deletion.
	Flagged Removal = "flagged"
)

// MoveWithResult reports whether the original remains in its mailbox.
func (m *Message) MoveWithResult(ctx context.Context, dest string) (Removal, error) {
	if m == nil || m.client == nil {
		return "", ErrClosed
	}
	if err := m.selectMessage(ctx); err != nil {
		return "", err
	}
	result, err := m.client.session().moveResult(m.commandContext(ctx), strconv.FormatUint(uint64(m.UID), 10), EncodeUTF7IMAP(dest), STUID)
	if err != nil {
		return "", err
	}
	m.client.emit(Event{Kind: EventMessageMoved, OldMessage: m})
	return result, nil
}

// Delete marks or moves the message.
func (m *Message) Delete(ctx context.Context, expunge bool, trashPath string, forceMove bool) error {
	_, err := m.DeleteWithResult(ctx, expunge, trashPath, forceMove)
	return err
}

// DeleteWithResult reports whether the original remains in its mailbox.
func (m *Message) DeleteWithResult(ctx context.Context, expunge bool, trashPath string, forceMove bool) (Removal, error) {
	if m == nil || m.client == nil {
		return "", ErrClosed
	}
	result := Flagged
	if forceMove {
		if trashPath == "" {
			trashPath = m.config.Options.CommonFolders.Trash
		}
		if trashPath == "" {
			return "", fmt.Errorf("%w: trash folder required", ErrInvalidConfig)
		}
		var err error
		result, err = m.MoveWithResult(ctx, trashPath)
		if err != nil {
			return "", err
		}
	} else {
		if err := m.SetFlag(ctx, `\Deleted`); err != nil {
			return "", err
		}
		if expunge && m.UID != 0 {
			p := m.client.session()
			p.mu.Lock()
			var err error
			result, err = p.expungeUIDLocked(m.commandContext(ctx), strconv.FormatUint(uint64(m.UID), 10))
			p.mu.Unlock()
			if err != nil {
				return "", err
			}
		}
	}
	m.client.emit(Event{Kind: EventMessageDeleted, Message: m})
	return result, nil
}

// Restore removes the \Deleted flag from this message (PHP equivalent: Message::restore()).
func (m *Message) Restore(ctx context.Context, expunge bool) error {
	if m == nil || m.client == nil {
		return ErrClosed
	}
	if err := m.UnsetFlag(ctx, `\Deleted`); err != nil {
		return err
	}

	m.client.emit(Event{Kind: EventMessageRestored, Message: m})
	return nil
}

// FetchBodyStructure fetches and parses the message's RFC 3501 BODYSTRUCTURE tree
// bounded by Limits.MaxBodyStructureDepth and Limits.MaxBodyStructureNodes.
func (m *Message) FetchBodyStructure(ctx context.Context) (*BodyStructure, error) {
	if m == nil || m.client == nil {
		return nil, fmt.Errorf("%w: message is not bound to a client", ErrMessageContentFetching)
	}
	if err := m.selectMessage(ctx); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMessageContentFetching, err)
	}
	idStr := strconv.FormatUint(uint64(m.UID), 10)
	res, err := m.client.session().Fetch(m.commandContext(ctx), idStr, []string{"BODYSTRUCTURE"}, STUID)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMessageContentFetching, err)
	}
	if len(res) == 0 || res[0].BodyStructure == nil {
		return nil, fmt.Errorf("%w: BODYSTRUCTURE not returned", ErrMessageContentFetching)
	}
	return res[0].BodyStructure, nil
}

// Thread collects all messages related to m by Message-ID and In-Reply-To across folder
// and sentFolder (PHP equivalent: Message::thread()).
func (m *Message) Thread(ctx context.Context, folder, sentFolder *Folder) ([]*Message, error) {
	if m == nil || m.client == nil {
		return nil, ErrClosed
	}
	if folder == nil && m.FolderPath != "" {
		f, err := m.client.GetFolderByPath(ctx, decodeFolderName(m.FolderPath, ""))
		if err == nil {
			folder = f
		}
	}
	if sentFolder == nil && m.config.Options.CommonFolders.Sent != "" {
		if sf, err := m.client.GetFolderByPath(ctx, m.config.Options.CommonFolders.Sent); err == nil {
			sentFolder = sf
		}
	}
	seen := make(map[string]bool)
	var out []*Message
	remaining := 32
	candidates := 100
	var walk func(cur *Message, depth int) error
	walk = func(cur *Message, depth int) error {
		if cur == nil || depth > 32 || remaining <= 0 || len(out) >= 100 || candidates <= 0 {
			return nil
		}
		mid := cur.MessageID()
		if mid != "" {
			if seen[mid] {
				return nil
			}
			seen[mid] = true
		}
		out = append(out, cur)

		searchFolders := []*Folder{}
		if folder != nil {
			searchFolders = append(searchFolders, folder)
		}
		if sentFolder != nil && (folder == nil || sentFolder.Path != folder.Path) {
			searchFolders = append(searchFolders, sentFolder)
		}

		if mid != "" {
			for _, sf := range searchFolders {
				if remaining <= 0 || candidates <= 0 {
					return nil
				}
				remaining--
				col, err := sf.Query().InReplyTo(mid).LeaveUnread().Limit(candidates).Get(ctx)
				if err != nil {
					continue
				}
				candidates -= len(col.Items)
				for _, child := range col.Items {
					if child.Header == nil || !slices.Contains(child.Header.InReplyTo, mid) {
						continue
					}
					if err := walk(child, depth+1); err != nil {
						return err
					}
				}
			}
		}
		if cur.Header != nil {
			for _, parentID := range cur.Header.InReplyTo {
				if parentID == "" || seen[parentID] {
					continue
				}
				for _, sf := range searchFolders {
					if remaining <= 0 || candidates <= 0 {
						return nil
					}
					remaining--
					col, err := sf.Query().MessageID(parentID).LeaveUnread().Limit(candidates).Get(ctx)
					if err != nil {
						continue
					}
					candidates -= len(col.Items)
					for _, parent := range col.Items {
						if parent.MessageID() != parentID {
							continue
						}
						if err := walk(parent, depth+1); err != nil {
							return err
						}
					}
				}
			}
		}
		return nil
	}
	if err := walk(m, 0); err != nil {
		return nil, err
	}
	return out, nil
}

// Save writes the raw RFC 5322 message (header + body) to path (PHP equivalent: Message::save()).
func (m *Message) Save(path string) error {
	if m == nil {
		return ErrMessageContentFetching
	}
	var buf bytes.Buffer
	if m.Header != nil {
		buf.WriteString(strings.TrimRight(m.Header.Raw, "\r\n"))
		buf.WriteString("\r\n\r\n")
	}
	buf.WriteString(m.RawBody)
	return os.WriteFile(path, buf.Bytes(), 0o600)
}

func bodyFetchItem(fetch FetchOption, rfc string) string {
	if fetch == FTPeek {
		return "BODY.PEEK[TEXT]"
	}
	if strings.EqualFold(rfc, "BODY") {
		return "BODY[TEXT]"
	}
	return "RFC822.TEXT"
}

func headerFetchItem(fetch FetchOption) string {
	if fetch == FTPeek {
		return "BODY.PEEK[HEADER]"
	}
	return "RFC822.HEADER"
}

type originKey struct{}
type messageOrigin struct {
	path, session         string
	validity, uid, number uint32
	sequence              SequenceType
}

func (m *Message) commandContext(ctx context.Context) context.Context {
	return context.WithValue(mailboxContext(ctx, m.FolderPath), originKey{}, m.origin)
}
func (m *Message) selectMessage(ctx context.Context) error {
	o := m.origin
	if o.uid == 0 || o.path == "" || o.path != m.FolderPath || o.uid != m.UID || o.number != m.Msgn || o.sequence != m.Sequence {
		return ErrMailboxChanged
	}
	return m.client.ensureFolderOpen(ctx, o.path)
}

// Consume a truncated UTF-8 prefix as a single replacement character.
func decodeText(data []byte) string {
	var b strings.Builder
	for len(data) > 0 {
		r, n := utf8.DecodeRune(data)
		if r == utf8.RuneError && n == 1 {
			for n < len(data) && !utf8.FullRune(data[:n+1]) {
				n++
			}
		}
		b.WriteRune(r)
		data = data[n:]
	}
	return b.String()
}
