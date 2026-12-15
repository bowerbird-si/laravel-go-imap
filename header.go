package imap

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	mailmime "github.com/bowerbird-si/laravel-go-mail-mime"
)

// Attribute wraps a named multi-value header or message attribute
// (PHP equivalent: Webklex\PHPIMAP\Attribute).
type Attribute struct {
	Name   string
	Values []string
}

// NewAttribute constructs an Attribute with optional initial values.
func NewAttribute(name string, values ...string) *Attribute {
	return &Attribute{
		Name:   name,
		Values: slices.Clone(values),
	}
}

// Add appends one or more values to the attribute.
func (a *Attribute) Add(values ...string) *Attribute {
	if a == nil {
		return nil
	}
	a.Values = append(a.Values, values...)
	return a
}

// All returns a copy of all values stored on the attribute.
func (a *Attribute) All() []string {
	if a == nil {
		return nil
	}
	return slices.Clone(a.Values)
}

// First returns the first value, or "" when empty.
func (a *Attribute) First() string {
	if a == nil || len(a.Values) == 0 {
		return ""
	}
	return a.Values[0]
}

// Last returns the last value, or "" when empty.
func (a *Attribute) Last() string {
	if a == nil || len(a.Values) == 0 {
		return ""
	}
	return a.Values[len(a.Values)-1]
}

// Count returns the number of values stored on the attribute.
func (a *Attribute) Count() int {
	if a == nil {
		return 0
	}
	return len(a.Values)
}

// Contains reports whether value is present in the attribute values.
func (a *Attribute) Contains(value string) bool {
	if a == nil {
		return false
	}
	return slices.Contains(a.Values, value)
}

// String formats all values joined by ", ".
func (a *Attribute) String() string {
	if a == nil || len(a.Values) == 0 {
		return ""
	}
	return strings.Join(a.Values, ", ")
}

// Header holds parsed RFC 5322 message headers and attributes (PHP equivalent: Webklex\PHPIMAP\Header).
type Header struct {
	// Raw is the raw header block before the body separator.
	Raw string
	// Subject is the RFC 2047-decoded Subject header.
	Subject string
	// MessageID is the Message-ID value stripped of surrounding angle brackets.
	MessageID string
	// InReplyTo holds In-Reply-To message IDs stripped of angle brackets.
	InReplyTo []string
	// References holds References message IDs stripped of angle brackets.
	References []string
	// Date is the parsed Date header (or Options.FallbackDate if configured).
	Date *time.Time
	// Priority is the numeric priority derived from X-Priority (PriorityUnknown..PriorityLowest).
	Priority int
	// Spoofed is set to true when Security.DetectSpoofing detects conflicting/multiple sender headers.
	Spoofed bool

	From         []Address
	To           []Address
	Cc           []Address
	Bcc          []Address
	ReplyTo      []Address
	Sender       []Address
	ReturnPath   []Address
	EnvelopeFrom []Address
	EnvelopeTo   []Address
	DeliveredTo  []Address

	// Attributes maps lowercased snake_case header names (matching PHP Header::get) to decoded values.
	Attributes map[string][]string
}

// Get returns all values for header name (case-insensitive, "-" and " " normalized to "_").
func (h *Header) Get(name string) []string {
	if h == nil || h.Attributes == nil {
		return nil
	}
	key := normalizeHeaderKey(name)
	return h.Attributes[key]
}

// First returns the first value for header name, or "".
func (h *Header) First(name string) string {
	vals := h.Get(name)
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// Has reports whether header name is present.
func (h *Header) Has(name string) bool {
	if h == nil || h.Attributes == nil {
		return false
	}
	_, ok := h.Attributes[normalizeHeaderKey(name)]
	return ok
}

// Set stores a header attribute value.
func (h *Header) Set(name, value string) {
	if h == nil {
		return
	}
	if h.Attributes == nil {
		h.Attributes = make(map[string][]string)
	}
	key := normalizeHeaderKey(name)
	h.Attributes[key] = append(h.Attributes[key], value)
}

// Attribute returns the named header wrapped as an *Attribute (empty when absent).
func (h *Header) Attribute(name string) *Attribute {
	key := normalizeHeaderKey(name)
	return NewAttribute(key, h.Get(name)...)
}

func normalizeHeaderKey(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.ReplaceAll(s, "-", "_")
	s = strings.ReplaceAll(s, " ", "_")
	return s
}

// ParseHeader parses a raw RFC 5322 header block using laravel-go-mail-mime and webklex/php-imap rules.
func ParseHeader(rawHeader string, cfg Config) (*Header, error) {
	parser := newMailMimeParser(cfg.Limits)
	// Ensure a blank line so mailmime parses the header block as a header-only message.
	raw := rawHeader
	if !strings.HasSuffix(raw, "\r\n\r\n") && !strings.HasSuffix(raw, "\n\n") {
		raw += "\r\n\r\n"
	}
	mm, err := parser.ParseString(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrMessageHeaderFetching, err)
	}
	return headerFromMailMime(mm.Part, rawHeader, cfg)
}

func headerFromMailMime(part *mailmime.Part, rawHeader string, cfg Config) (*Header, error) {
	h := &Header{
		Raw:        rawHeader,
		Attributes: make(map[string][]string),
	}
	if part == nil {
		return h, nil
	}

	// Copy all raw/decoded headers into snake_case attributes map.
	for _, hdr := range part.AllHeaders() {
		key := normalizeHeaderKey(hdr.Name())
		val := strings.TrimSpace(hdr.Value())
		if key == "" {
			continue
		}
		h.Attributes[key] = append(h.Attributes[key], val)
	}

	// Subject (RFC 2047 decoded by mailmime).
	if subj := part.HeaderValue(mailmime.HeaderSubject); subj != "" {
		h.Subject = subj
		h.Attributes["subject"] = []string{subj}
	}

	// Message-ID, In-Reply-To, References (angle brackets stripped as in PHP Header::parse).
	if mid := part.HeaderValue(mailmime.HeaderMessageID); mid != "" {
		clean := stripAngleBrackets(mid)
		h.MessageID = clean
		h.Attributes["message_id"] = []string{clean}
	}
	if irt := firstRawHeaderValue(part, "In-Reply-To"); irt != "" {
		ids := splitMessageIDs(irt)
		h.InReplyTo = ids
		h.Attributes["in_reply_to"] = ids
	} else if irt := part.HeaderValue(mailmime.HeaderInReplyTo); irt != "" {
		ids := splitMessageIDs(irt)
		h.InReplyTo = ids
		h.Attributes["in_reply_to"] = ids
	}
	if refs := firstRawHeaderValue(part, "References"); refs != "" {
		ids := splitMessageIDs(refs)
		h.References = ids
		h.Attributes["references"] = ids
	} else if refs := part.HeaderValue(mailmime.HeaderReferences); refs != "" {
		ids := splitMessageIDs(refs)
		h.References = ids
		h.Attributes["references"] = ids
	}

	// Address headers.
	h.From = extractAddresses(part, "From")
	h.To = extractAddresses(part, "To")
	h.Cc = extractAddresses(part, "Cc")
	h.Bcc = extractAddresses(part, "Bcc")
	h.ReplyTo = extractAddresses(part, "Reply-To")
	h.Sender = extractAddresses(part, "Sender")
	h.ReturnPath = extractAddresses(part, "Return-Path")
	h.EnvelopeFrom = extractAddresses(part, "Envelope-From")
	h.EnvelopeTo = extractAddresses(part, "Envelope-To")
	h.DeliveredTo = extractAddresses(part, "Delivered-To")

	// Date parsing with PHP fallback patterns.
	if rawDate := firstRawHeaderValue(part, "Date"); rawDate != "" {
		t, err := parseMessageDate(part, rawDate, cfg.Options.FallbackDate)
		if err != nil {
			return nil, err
		}
		h.Date = t
	}

	// Priority from X-Priority.
	h.Priority = parsePriority(h.First("x_priority"))

	// Spoofing detection (matching PHP Header::detectSpoofing).
	if cfg.Security.DetectSpoofing {
		senders := collectSpoofingSenders(h)
		if len(senders) > 1 {
			h.Spoofed = true
			if cfg.Security.DetectSpoofingError {
				return nil, fmt.Errorf("%w: message %q has multiple senders: %s", ErrSpoofingDetected, h.MessageID, strings.Join(senders, ", "))
			}
		}
	}

	return h, nil
}

func firstRawHeaderValue(part *mailmime.Part, name string) string {
	for _, rh := range part.RawHeaders() {
		if strings.EqualFold(rh.Name, name) {
			return strings.TrimSpace(rh.Value)
		}
	}
	return ""
}

func extractAddresses(part *mailmime.Part, headerName string) []Address {
	headers := part.AllHeadersByName(headerName)
	if len(headers) == 0 {
		return nil
	}
	var out []Address
	for _, hdr := range headers {
		ah, ok := hdr.(*mailmime.AddressHeader)
		if !ok {
			parsed := mailmime.ParseHeaderAs(hdr.Name(), hdr.RawValue(), mailmime.HeaderKindAddress)
			ah, ok = parsed.(*mailmime.AddressHeader)
		}
		if !ok || ah == nil {
			continue
		}
		for _, a := range ah.Addresses() {
			email := strings.TrimSpace(a.Email)
			if email == "" && strings.TrimSpace(a.Name) == "" {
				continue
			}
			mailbox, host, _ := strings.Cut(email, "@")
			out = append(out, NewAddress(a.Name, mailbox, host))
		}
	}
	return out
}

func stripAngleBrackets(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "<", "")
	s = strings.ReplaceAll(s, ">", "")
	return strings.TrimSpace(s)
}

func splitMessageIDs(s string) []string {
	fields := strings.Fields(s)
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		clean := stripAngleBrackets(f)
		if clean != "" {
			out = append(out, clean)
		}
	}
	return out
}

func parsePriority(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return PriorityUnknown
	}
	// X-Priority may be "1 (Highest)" or "3".
	fields := strings.Fields(raw)
	n, err := strconv.Atoi(fields[0])
	if err != nil {
		return PriorityUnknown
	}
	if n >= PriorityHighest && n <= PriorityLowest {
		return n
	}
	return PriorityUnknown
}

func collectSpoofingSenders(h *Header) []string {
	var senders []string
	for _, list := range [][]Address{h.From, h.ReplyTo, h.ReturnPath, h.Sender, h.EnvelopeFrom} {
		for _, addr := range list {
			if addr.Mailbox != "" || addr.Host != "" {
				senders = append(senders, addr.Mailbox+"@"+addr.Host)
			}
		}
	}
	return senders
}

var (
	reDottedDate    = regexp.MustCompile(`^(\d{4})\.(\d{1,2})\.(\d{1,2})-(\d{1,2})\.(\d{1,2})\.(\d{1,2})$`)
	reTrailingParen = regexp.MustCompile(`\s*\([^)]*\)\s*$`)
	reCommaAfterDay = regexp.MustCompile(`^([A-Za-z]{2,4}),\s*(\d{1,2}),\s+`)
)

// parseMessageDate parses standard RFC 5322 dates via mailmime and falls back to the
// webklex/php-imap malformed date patterns before using fallbackDate or ErrInvalidMessageDate.
func parseMessageDate(part *mailmime.Part, rawDate string, fallbackDate *time.Time) (*time.Time, error) {
	// Pre-normalize known malformed offsets matching PHP Header::parseDate().
	cleaned := strings.TrimSpace(rawDate)
	cleaned = strings.ReplaceAll(cleaned, "+0580", "+0530")
	cleaned = strings.ReplaceAll(cleaned, "&nbsp;", " ")
	cleaned = strings.ReplaceAll(cleaned, " UT ", " UTC ")
	if strings.HasSuffix(cleaned, " UT") {
		cleaned += "C"
	}

	// Handle "14 Sep 2019 00:10:08 UTC +0200" where both UTC and numeric offset appear:
	// PHP Carbon parses "UTC" as the zone and ignores the trailing offset.
	if idx := strings.Index(cleaned, " UTC "); idx > 0 {
		if t, ok := tryParseDateLayouts(cleaned[:idx+4]); ok {
			return &t, nil
		}
	}

	// Fast path: mailmime RFC 5322 DateHeader if unmodified.
	if cleaned == strings.TrimSpace(rawDate) {
		if dh := part.DateHeader("Date"); dh != nil {
			if t := dh.DateTime(); t != nil {
				cp := *t
				return &cp, nil
			}
		}
	}
	if dh, ok := mailmime.ParseHeaderAs("Date", cleaned, mailmime.HeaderKindDate).(*mailmime.DateHeader); ok && dh != nil {
		if t := dh.DateTime(); t != nil {
			cp := *t
			return &cp, nil
		}
	}

	// Handle duplicated slash dates such as "Di., 15 Feb. 2022 06:52:44 +0100 (MEZ)/Di., ..."
	// and localized German/French weekday/month abbreviations.
	candidate := cleaned
	if before, _, hasSlash := strings.Cut(candidate, "/"); hasSlash {
		candidate = strings.TrimSpace(before)
	}
	candidate = reTrailingParen.ReplaceAllString(candidate, "")
	candidate = strings.TrimSpace(candidate)
	candidate = reCommaAfterDay.ReplaceAllString(candidate, "$1, $2 ")

	// Strip non-English or non-standard weekday prefix like "Di., ", "Mi., ", "fr., ", "Thur, "
	// and stray commas after day ("10, Dec 2022").
	if _, afterComma, ok := strings.Cut(candidate, ","); ok {
		noWeekday := strings.TrimSpace(afterComma)
		noWeekday = strings.ReplaceAll(noWeekday, ",", "")
		noWeekday = normalizeLocalizedMonths(noWeekday)
		if t, ok := tryParseDateLayouts(noWeekday); ok {
			return &t, nil
		}
		fields := strings.Fields(noWeekday)
		if len(fields) >= 7 {
			if t, ok := tryParseDateLayouts(strings.Join(fields[:len(fields)-2], " ")); ok {
				return &t, nil
			}
		}
	}

	// Dotted format: "2022.02.15-06.52.44".
	if m := reDottedDate.FindStringSubmatch(candidate); m != nil {
		iso := fmt.Sprintf("%s-%02s-%02sT%02s:%02s:%02sZ", m[1], m[2], m[3], m[4], m[5], m[6])
		if t, err := time.Parse(time.RFC3339, iso); err == nil {
			return &t, nil
		}
	}

	// Duplicated trailing time+offset ("15 Feb 2022 06:52:44 +0100 06:52:44 +0100").
	fields := strings.Fields(candidate)
	if len(fields) >= 7 {
		trimmed := strings.Join(fields[:len(fields)-2], " ")
		if t, ok := tryParseDateLayouts(trimmed); ok {
			return &t, nil
		}
	}

	if t, ok := tryParseDateLayouts(normalizeLocalizedMonths(candidate)); ok {
		return &t, nil
	}

	if fallbackDate != nil {
		cp := *fallbackDate
		return &cp, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrInvalidMessageDate, rawDate)
}

func normalizeLocalizedMonths(s string) string {
	replacer := strings.NewReplacer(
		"Jan.", "Jan", "Feb.", "Feb", "Mär.", "Mar", "Mrz.", "Mar", "Apr.", "Apr",
		"Mai.", "May", "Mai", "May", "Jun.", "Jun", "Jul.", "Jul", "Aug.", "Aug",
		"Sep.", "Sep", "Sept.", "Sep", "Okt.", "Oct", "Okt", "Oct", "Nov.", "Nov", "Dez.", "Dec", "Dez", "Dec",
		"janv.", "Jan", "févr.", "Feb", "mars", "Mar", "avr.", "Apr", "juin", "Jun", "juil.", "Jul",
		"août", "Aug", "nov.", "Nov", "déc.", "Dec",
		"jan.", "Jan", "feb.", "Feb", "apr.", "Apr", "aug.", "Aug", "sep.", "Sep", "oct.", "Oct", "dec.", "Dec",
	)
	return replacer.Replace(s)
}

var extraDateLayouts = []string{
	time.RFC1123Z,
	time.RFC1123,
	"Mon, 2 Jan 2006 15:04:05 -0700",
	"Mon, 2 Jan 2006 15:04:05 MST",
	"2 Jan 2006 15:04:05 -0700",
	"2 Jan 2006 15:04:05 MST",
	"2 Jan 2006 15:04:05",
	"02 Jan 2006 15:04:05 -0700",
	"02 Jan 2006 15:04:05 MST",
	"2 Jan 06 15:04:05 -0700",
	"2 Jan 06 15:04:05 MST",
	"2 Jan 06 03:04:05 PM -07:00",
	"2 Jan 2006 03:04:05 PM -07:00",
	"2 Jan 06 03:04:05 PM -0700",
	"2 Jan 2006 03:04:05 PM -0700",
	"Mon, 2 Jan 06 15:04:05 -0700",
	"Mon, 2 Jan 06 15:04:05 MST",
	"2006-01-02 15:04:05 -0700",
	"2006-01-02 15:04:05",
	"02.01.2006 15:04:05",
	time.RFC3339,
}

func tryParseDateLayouts(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, layout := range extraDateLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}
