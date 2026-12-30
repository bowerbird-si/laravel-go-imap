package imap

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// searchCriterionKind identifies how a criterion's arguments are encoded on the IMAP wire.
type searchCriterionKind int

const (
	critUnary  searchCriterionKind = iota // ALL, SEEN, UNSEEN, FLAGGED, ...
	critString                            // FROM <str>, SUBJECT <str>, BODY <str>, ...
	critDate                              // SINCE <date>, BEFORE <date>, ON <date>
	critAtom                              // KEYWORD <atom>, UNKEYWORD <atom>
	critSeqSet                            // UID <sequence-set>
	critHeader                            // HEADER <field-name> <value>
	critUint64                            // LARGER <n>, SMALLER <n>
	critOp                                // OR, AND, NOT
)

type searchClause struct {
	keyword string
	kind    searchCriterionKind
	arg1    string
	arg2    string
}

var allowedSearchCriteria = map[string]searchCriterionKind{
	"ALL":        critUnary,
	"ANSWERED":   critUnary,
	"DELETED":    critUnary,
	"FLAGGED":    critUnary,
	"NEW":        critUnary,
	"OLD":        critUnary,
	"RECENT":     critUnary,
	"SEEN":       critUnary,
	"UNANSWERED": critUnary,
	"UNDELETED":  critUnary,
	"UNFLAGGED":  critUnary,
	"UNSEEN":     critUnary,
	"OR":         critOp,
	"AND":        critOp,
	"NOT":        critOp,
	"BCC":        critString,
	"BODY":       critString,
	"CC":         critString,
	"FROM":       critString,
	"SUBJECT":    critString,
	"TEXT":       critString,
	"TO":         critString,
	"BEFORE":     critDate,
	"ON":         critDate,
	"SINCE":      critDate,
	"KEYWORD":    critAtom,
	"UNKEYWORD":  critAtom,
	"UID":        critSeqSet,
	"HEADER":     critHeader,
	"LARGER":     critUint64,
	"SMALLER":    critUint64,
}

// WhereQuery builds and executes injection-safe RFC 3501 IMAP SEARCH and FETCH queries
// (PHP equivalent: Webklex\PHPIMAP\Query\WhereQuery and Webklex\PHPIMAP\Query\Query).
type WhereQuery struct {
	client               *Client
	folderPath           string
	clauses              []searchClause
	buildErr             error
	extensions           []string
	limit                int
	page                 int
	fetchOptions         FetchOption
	fetchBody            bool
	fetchFlags           bool
	sequence             SequenceType
	fetchOrder           FetchOrder
	dateFormat           string
	unescapedSearchDates bool
	softFail             bool
	errors               map[uint32]error
}

// NewQuery creates a standalone WhereQuery bound to client (or nil for offline query building).
func NewQuery(client *Client, folderPath string, extensions ...string) *WhereQuery {
	cfg := DefaultConfig()
	if client != nil {
		cfg = client.config
	}
	q := NewQueryWithConfig(cfg, folderPath, extensions...)
	q.client = client
	return q
}

// NewQueryWithConfig creates an offline WhereQuery configured with cfg (date format, fetch defaults,
// and unescaped-search-date formatting).
func NewQueryWithConfig(cfg Config, folderPath string, extensions ...string) *WhereQuery {
	q := &WhereQuery{
		folderPath:           EncodeUTF7IMAP(folderPath),
		page:                 1,
		fetchOptions:         cfg.Options.Fetch,
		fetchBody:            cfg.Options.FetchBody,
		fetchFlags:           cfg.Options.FetchFlags,
		sequence:             cfg.Options.Sequence,
		fetchOrder:           cfg.Options.FetchOrder,
		dateFormat:           phpDateFormatToGo(cfg.DateFormat),
		unescapedSearchDates: cfg.Options.UnescapedSearchDates,
		softFail:             cfg.Options.SoftFail,
		errors:               make(map[uint32]error),
	}
	if q.fetchOptions == 0 {
		q.fetchOptions = FTPeek
	}
	if q.sequence == 0 {
		q.sequence = STUID
	}
	if q.fetchOrder == "" {
		q.fetchOrder = FetchOrderAsc
	}
	if len(extensions) > 0 {
		q.SetExtensions(extensions...)
	}
	return q
}

func (q *WhereQuery) recordErr(err error) {
	if q.buildErr == nil && err != nil {
		q.buildErr = err
	}
}

// AvailableCriteria returns the sorted list of RFC 3501 criteria accepted by Where
// (PHP equivalent: WhereQuery::getAvailableCriteria()).
func AvailableCriteria() []string {
	out := make([]string, 0, len(allowedSearchCriteria))
	for k := range allowedSearchCriteria {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Where appends a validated IMAP search criterion (PHP equivalent: WhereQuery::where()).
func (q *WhereQuery) Where(criteria string, values ...string) *WhereQuery {
	upper := strings.ToUpper(strings.TrimSpace(criteria))
	kind, ok := allowedSearchCriteria[upper]
	if !ok {
		q.recordErr(fmt.Errorf("%w: %q", ErrInvalidSearchCriteria, criteria))
		return q
	}
	var arg1, arg2 string
	if len(values) > 0 {
		arg1 = values[0]
	}
	if len(values) > 1 {
		arg2 = values[1]
	}
	switch kind {
	case critUnary, critOp:
		q.clauses = append(q.clauses, searchClause{keyword: upper, kind: kind})
	case critString:
		q.clauses = append(q.clauses, searchClause{keyword: upper, kind: kind, arg1: arg1})
	case critDate:
		formatted, err := parseSearchDate(arg1, q.dateFormat)
		if err != nil {
			q.recordErr(fmt.Errorf("%w: %s: %w", ErrMessageSearchValidation, upper, err))
			return q
		}
		q.clauses = append(q.clauses, searchClause{keyword: upper, kind: kind, arg1: formatted})
	case critAtom:
		if err := ValidateAtom(arg1); err != nil {
			q.recordErr(fmt.Errorf("%w: %s: %w", ErrInvalidSearchCriteria, upper, err))
			return q
		}
		q.clauses = append(q.clauses, searchClause{keyword: upper, kind: kind, arg1: arg1})
	case critSeqSet:
		if err := ValidateSequenceSet(arg1); err != nil {
			q.recordErr(fmt.Errorf("%w: UID: %w", ErrInvalidSearchCriteria, err))
			return q
		}
		q.clauses = append(q.clauses, searchClause{keyword: upper, kind: kind, arg1: arg1})
	case critHeader:
		if err := validateHeaderFieldName(arg1); err != nil {
			q.recordErr(err)
			return q
		}
		q.clauses = append(q.clauses, searchClause{keyword: upper, kind: kind, arg1: arg1, arg2: arg2})
	case critUint64:
		n, err := strconv.ParseUint(strings.TrimSpace(arg1), 10, 64)
		if err != nil {
			q.recordErr(fmt.Errorf("%w: %s requires an unsigned integer", ErrInvalidSearchCriteria, upper))
			return q
		}
		q.clauses = append(q.clauses, searchClause{keyword: upper, kind: kind, arg1: strconv.FormatUint(n, 10)})
	}
	return q
}

func parseSearchDate(raw, targetLayout string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty search date")
	}
	layouts := []string{
		targetLayout,
		"02-Jan-2006",
		"2-Jan-2006",
		"02 Jan 2006",
		"2 Jan 2006",
		"2006-01-02",
		time.RFC3339,
	}
	for _, layout := range layouts {
		if layout == "" {
			continue
		}
		if t, err := time.Parse(layout, s); err == nil {
			return t.Format(targetLayout), nil
		}
	}
	return "", fmt.Errorf("invalid date %q", raw)
}

func validateHeaderFieldName(name string) error {
	if name == "" {
		return fmt.Errorf("%w: empty header field name", ErrCommandInjection)
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		// RFC 5322 field-name = 1*(%d33-57 / %d59-126) (printable ASCII excluding colon and spaces).
		if b < 33 || b > 126 || b == ':' {
			return fmt.Errorf("%w: invalid byte 0x%02x in header name %q", ErrCommandInjection, b, name)
		}
	}
	return nil
}

// All matches all messages (PHP equivalent: whereAll / all).
func (q *WhereQuery) All() *WhereQuery { return q.Where("ALL") }

// Answered matches messages with the \Answered flag.
func (q *WhereQuery) Answered() *WhereQuery { return q.Where("ANSWERED") }

// Deleted matches messages with the \Deleted flag.
func (q *WhereQuery) Deleted() *WhereQuery { return q.Where("DELETED") }

// Flagged matches messages with the \Flagged flag.
func (q *WhereQuery) Flagged() *WhereQuery { return q.Where("FLAGGED") }

// New matches messages with \Recent set and \Seen unset.
func (q *WhereQuery) New() *WhereQuery { return q.Where("NEW") }

// Old matches messages without the \Recent flag.
func (q *WhereQuery) Old() *WhereQuery { return q.Where("OLD") }

// Recent matches messages with the \Recent flag.
func (q *WhereQuery) Recent() *WhereQuery { return q.Where("RECENT") }

// Seen matches messages with the \Seen flag.
func (q *WhereQuery) Seen() *WhereQuery { return q.Where("SEEN") }

// Unanswered matches messages without the \Answered flag.
func (q *WhereQuery) Unanswered() *WhereQuery { return q.Where("UNANSWERED") }

// Undeleted matches messages without the \Deleted flag.
func (q *WhereQuery) Undeleted() *WhereQuery { return q.Where("UNDELETED") }

// Unflagged matches messages without the \Flagged flag.
func (q *WhereQuery) Unflagged() *WhereQuery { return q.Where("UNFLAGGED") }

// Unseen matches messages without the \Seen flag.
func (q *WhereQuery) Unseen() *WhereQuery { return q.Where("UNSEEN") }

// Not negates the following search criterion.
func (q *WhereQuery) Not() *WhereQuery { return q.Where("NOT") }

// From matches messages whose From header contains value.
func (q *WhereQuery) From(value string) *WhereQuery { return q.Where("FROM", value) }

// To matches messages whose To header contains value.
func (q *WhereQuery) To(value string) *WhereQuery { return q.Where("TO", value) }

// Cc matches messages whose Cc header contains value.
func (q *WhereQuery) Cc(value string) *WhereQuery { return q.Where("CC", value) }

// Bcc matches messages whose Bcc header contains value.
func (q *WhereQuery) Bcc(value string) *WhereQuery { return q.Where("BCC", value) }

// Subject matches messages whose Subject header contains value.
func (q *WhereQuery) Subject(value string) *WhereQuery { return q.Where("SUBJECT", value) }

// Body matches messages whose body contains value.
func (q *WhereQuery) Body(value string) *WhereQuery { return q.Where("BODY", value) }

// Text matches messages whose header or body contains value.
func (q *WhereQuery) Text(value string) *WhereQuery { return q.Where("TEXT", value) }

// Keyword matches messages with the given keyword flag atom.
func (q *WhereQuery) Keyword(flag string) *WhereQuery { return q.Where("KEYWORD", flag) }

// Unkeyword matches messages without the given keyword flag atom.
func (q *WhereQuery) Unkeyword(flag string) *WhereQuery { return q.Where("UNKEYWORD", flag) }

// Since matches messages with internal date on or after date.
func (q *WhereQuery) Since(date time.Time) *WhereQuery {
	return q.Where("SINCE", date.Format(q.dateFormat))
}

// Before matches messages with internal date earlier than date.
func (q *WhereQuery) Before(date time.Time) *WhereQuery {
	return q.Where("BEFORE", date.Format(q.dateFormat))
}

// On matches messages with internal date equal to date.
func (q *WhereQuery) On(date time.Time) *WhereQuery {
	return q.Where("ON", date.Format(q.dateFormat))
}

// Larger matches messages with an RFC822.SIZE strictly larger than bytes (RFC 3501 LARGER).
func (q *WhereQuery) Larger(bytes uint64) *WhereQuery {
	return q.Where("LARGER", strconv.FormatUint(bytes, 10))
}

// Smaller matches messages with an RFC822.SIZE strictly smaller than bytes (RFC 3501 SMALLER).
func (q *WhereQuery) Smaller(bytes uint64) *WhereQuery {
	return q.Where("SMALLER", strconv.FormatUint(bytes, 10))
}

// Header matches messages where header field name contains value (RFC 3501 HEADER).
func (q *WhereQuery) Header(fieldName, value string) *WhereQuery {
	return q.Where("HEADER", fieldName, value)
}

// MessageID matches messages with Message-ID containing id.
func (q *WhereQuery) MessageID(id string) *WhereQuery {
	return q.Header("Message-ID", id)
}

// InReplyTo matches messages with In-Reply-To containing id.
func (q *WhereQuery) InReplyTo(id string) *WhereQuery {
	return q.Header("In-Reply-To", id)
}

// Language matches messages with Content-Language containing code.
func (q *WhereQuery) Language(code string) *WhereQuery {
	return q.Header("Content-Language", code)
}

// NoXSpam matches messages with header X-Spam-Flag NO.
func (q *WhereQuery) NoXSpam() *WhereQuery {
	return q.Header("X-Spam-Flag", "NO")
}

// IsXSpam matches messages with header X-Spam-Flag YES.
func (q *WhereQuery) IsXSpam() *WhereQuery {
	return q.Header("X-Spam-Flag", "YES")
}

// UID matches a single UID or RFC 3501 UID sequence set (for example "1:100").
func (q *WhereQuery) UID(uidSet string) *WhereQuery {
	return q.Where("UID", uidSet)
}

// UIDIn matches messages whose UID is in uids.
func (q *WhereQuery) UIDIn(uids []uint32) *WhereQuery {
	if len(uids) == 0 {
		q.recordErr(fmt.Errorf("%w: UIDIn requires at least one UID", ErrInvalidSearchCriteria))
		return q
	}
	parts := make([]string, len(uids))
	for i, u := range uids {
		parts[i] = strconv.FormatUint(uint64(u), 10)
	}
	return q.Where("UID", strings.Join(parts, ","))
}

// OrWhere emits an RFC 3501 OR prefix operator and optionally invokes fn on q.
func (q *WhereQuery) OrWhere(fn func(*WhereQuery)) *WhereQuery {
	q.Where("OR")
	if fn != nil {
		fn(q)
	}
	return q
}

// AndWhere optionally groups clauses with fn (RFC 3501 conjunction is implicit).
func (q *WhereQuery) AndWhere(fn func(*WhereQuery)) *WhereQuery {
	if fn != nil {
		fn(q)
	}
	return q
}

// When applies fn to q when cond is true (PHP equivalent: WhereQuery::when()).
func (q *WhereQuery) When(cond bool, fn func(*WhereQuery)) *WhereQuery {
	if cond && fn != nil {
		fn(q)
	}
	return q
}

// Unless applies fn to q when cond is false (PHP equivalent: WhereQuery::unless()).
func (q *WhereQuery) Unless(cond bool, fn func(*WhereQuery)) *WhereQuery {
	if !cond && fn != nil {
		fn(q)
	}
	return q
}

// LeaveUnread configures fetching to use BODY.PEEK so \Seen is not set.
func (q *WhereQuery) LeaveUnread() *WhereQuery {
	q.fetchOptions = FTPeek
	return q
}

// MarkAsRead configures fetching to mark messages \Seen.
func (q *WhereQuery) MarkAsRead() *WhereQuery {
	q.fetchOptions = FTUID
	return q
}

// SetFetchBody enables or disables fetching message bodies during Get.
func (q *WhereQuery) SetFetchBody(fetch bool) *WhereQuery {
	q.fetchBody = fetch
	return q
}

// SetFetchFlags enables or disables fetching flags during Get.
func (q *WhereQuery) SetFetchFlags(fetch bool) *WhereQuery {
	q.fetchFlags = fetch
	return q
}

// SetSequence sets STUID or STMsgn.
func (q *WhereQuery) SetSequence(seq SequenceType) *WhereQuery {
	q.sequence = seq
	return q
}

// SetFetchOrder sets ascending or descending fetch order.
func (q *WhereQuery) SetFetchOrder(order FetchOrder) *WhereQuery {
	if order == FetchOrderDesc {
		q.fetchOrder = FetchOrderDesc
	} else {
		q.fetchOrder = FetchOrderAsc
	}
	return q
}

// SetFetchOrderAsc orders fetched messages ascending.
func (q *WhereQuery) SetFetchOrderAsc() *WhereQuery { return q.SetFetchOrder(FetchOrderAsc) }

// SetFetchOrderDesc orders fetched messages descending.
func (q *WhereQuery) SetFetchOrderDesc() *WhereQuery { return q.SetFetchOrder(FetchOrderDesc) }

// Limit restricts Get to limit messages on 1-based page.
func (q *WhereQuery) Limit(limit int, page ...int) *WhereQuery {
	q.limit = limit
	if len(page) > 0 && page[0] >= 1 {
		q.page = page[0]
	}
	return q
}

// FetchOptions returns the configured FetchOption (FTPeek or FTUID).
func (q *WhereQuery) FetchOptions() FetchOption { return q.fetchOptions }

// FetchBody reports whether Get fetches message bodies.
func (q *WhereQuery) FetchBody() bool { return q.fetchBody }

// FetchFlags reports whether Get fetches message flags.
func (q *WhereQuery) FetchFlags() bool { return q.fetchFlags }

// FetchOrder returns the configured ascending or descending fetch order.
func (q *WhereQuery) FetchOrder() FetchOrder { return q.fetchOrder }

// LimitValue returns the configured page limit (0 when unlimited).
func (q *WhereQuery) LimitValue() int { return q.limit }

// PageValue returns the configured 1-based page number.
func (q *WhereQuery) PageValue() int { return q.page }

// Sequence returns the configured sequence mode (STUID or STMsgn).
func (q *WhereQuery) Sequence() SequenceType { return q.sequence }

// SetSoftFail ignores per-message parse errors during bulk Get and records them in Errors().
func (q *WhereQuery) SetSoftFail(soft bool) *WhereQuery {
	q.softFail = soft
	return q
}

// SetExtensions adds extra FETCH data items (for example "X-GM-MSGID").
func (q *WhereQuery) SetExtensions(exts ...string) *WhereQuery {
	q.extensions = nil
	for _, ext := range exts {
		if err := ValidateFetchItem(ext); err != nil {
			q.recordErr(err)
			return q
		}
		q.extensions = append(q.extensions, ext)
	}
	return q
}

// Errors returns any per-message errors captured when SoftFail is enabled.
func (q *WhereQuery) Errors() map[uint32]error {
	out := make(map[uint32]error, len(q.errors))
	for k, v := range q.errors {
		out[k] = v
	}
	return out
}

// buildWireTokens encodes all accumulated search clauses into injection-safe IMAP wire tokens.
func (q *WhereQuery) buildWireTokens() ([]wireToken, error) {
	if q.buildErr != nil {
		return nil, q.buildErr
	}
	if len(q.clauses) == 0 {
		return []wireToken{{raw: "ALL"}}, nil
	}

	unescapedDates := q.unescapedSearchDates || (q.client != nil && q.client.config.Options.UnescapedSearchDates)
	var tokens []wireToken
	for _, cl := range q.clauses {
		switch cl.kind {
		case critUnary, critOp:
			if cl.keyword == "AND" {
				// RFC 3501 SEARCH conjunction is implicit whitespace; omit bare AND atom.
				continue
			}
			tokens = append(tokens, wireToken{raw: cl.keyword})
		case critAtom:
			if err := ValidateAtom(cl.arg1); err != nil {
				return nil, err
			}
			tokens = append(tokens, wireToken{raw: cl.keyword}, wireToken{raw: cl.arg1})
		case critSeqSet:
			if err := ValidateSequenceSet(cl.arg1); err != nil {
				return nil, err
			}
			tokens = append(tokens, wireToken{raw: cl.keyword}, wireToken{raw: cl.arg1})
		case critUint64:
			tokens = append(tokens, wireToken{raw: cl.keyword}, wireToken{raw: cl.arg1})
		case critDate:
			if unescapedDates && (cl.keyword == "SINCE" || cl.keyword == "BEFORE") {
				if err := ValidateAtom(cl.arg1); err != nil {
					return nil, err
				}
				tokens = append(tokens, wireToken{raw: cl.keyword}, wireToken{raw: cl.arg1})
			} else {
				dt, err := EncodeString(cl.arg1)
				if err != nil {
					return nil, err
				}
				tokens = append(tokens, wireToken{raw: cl.keyword}, dt)
			}
		case critString:
			vt, err := EncodeString(cl.arg1)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, wireToken{raw: cl.keyword}, vt)
		case critHeader:
			if err := validateHeaderFieldName(cl.arg1); err != nil {
				return nil, err
			}
			ft, err := EncodeString(cl.arg1)
			if err != nil {
				return nil, err
			}
			vt, err := EncodeString(cl.arg2)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, wireToken{raw: "HEADER"}, ft, vt)
		}
	}
	if len(tokens) == 0 {
		return []wireToken{{raw: "ALL"}}, nil
	}
	return tokens, nil
}

// RawQuery returns the formatted wire representation of the query (with literal lengths for
// multi-line/non-ASCII values) for diagnostics and testing (PHP equivalent: Query::generate_query()).
func (q *WhereQuery) RawQuery() (string, error) {
	tokens, err := q.buildWireTokens()
	if err != nil {
		return "", err
	}
	return formatWireTokens(tokens), nil
}

// Search executes IMAP SEARCH and returns the matching message UIDs or sequence numbers
// (PHP equivalent: Query::search()).
func (q *WhereQuery) Search(ctx context.Context) ([]uint32, error) {
	if q.client == nil {
		return nil, fmt.Errorf("%w: query is not bound to a client", ErrGetMessagesFailed)
	}
	tokens, err := q.buildWireTokens()
	if err != nil {
		return nil, err
	}
	if err := q.client.ensureFolderOpen(ctx, q.folderPath); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGetMessagesFailed, err)
	}
	ids, err := q.client.session().Search(mailboxContext(ctx, q.folderPath), tokens, q.sequence)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGetMessagesFailed, err)
	}
	return ids, nil
}

// Count returns the number of messages matching the query (PHP equivalent: Query::count()).
func (q *WhereQuery) Count(ctx context.Context) (int, error) {
	ids, err := q.Search(ctx)
	if err != nil {
		return 0, err
	}
	return len(ids), nil
}

// Get executes the search and fetches matching messages (PHP equivalent: Query::get()).
func (q *WhereQuery) Get(ctx context.Context) (*MessageCollection, error) {
	ids, err := q.Search(ctx)
	if err != nil {
		return nil, err
	}
	return q.curateMessages(ctx, ids)
}

func (q *WhereQuery) curateMessages(ctx context.Context, ids []uint32) (*MessageCollection, error) {
	col := &MessageCollection{
		ByKey: make(map[string]*Message),
		Total: len(ids),
	}
	if len(ids) == 0 {
		return col, nil
	}
	ordered := slices.Clone(ids)
	if q.fetchOrder == FetchOrderDesc {
		slices.Reverse(ordered)
	}

	pageIDs := ordered
	if q.limit > 0 {
		start := (q.page - 1) * q.limit
		if start >= len(ordered) {
			return col, nil
		}
		end := min(start+q.limit, len(ordered))
		pageIDs = ordered[start:end]
	}

	return q.fetchIDs(ctx, pageIDs, len(ids))
}

func (q *WhereQuery) fetchIDs(ctx context.Context, ids []uint32, total int) (*MessageCollection, error) {
	col := &MessageCollection{
		ByKey: make(map[string]*Message, len(ids)),
		Total: total,
	}
	if len(ids) == 0 {
		return col, nil
	}
	setParts := make([]string, len(ids))
	for i, id := range ids {
		setParts[i] = strconv.FormatUint(uint64(id), 10)
	}
	seqSet := strings.Join(setParts, ",")

	items := []string{"UID", headerFetchItem(q.fetchOptions)}
	if q.fetchFlags {
		items = append(items, "FLAGS")
	}
	if q.fetchBody {
		items = append(items, bodyFetchItem(q.fetchOptions, q.client.account.EffectiveRFC()))
	}
	for _, ext := range q.extensions {
		if !slices.Contains(items, ext) {
			items = append(items, ext)
		}
	}

	if err := q.client.ensureFolderOpen(ctx, q.folderPath); err != nil {
		return nil, err
	}
	fetched, err := q.client.session().Fetch(mailboxContext(ctx, q.folderPath), seqSet, items, q.sequence)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGetMessagesFailed, err)
	}

	// Index fetched results by ID so we preserve pageIDs order (important for FetchOrderDesc).
	byID := make(map[uint32]FetchItemResult, len(fetched))
	for _, res := range fetched {
		key := res.SeqNum
		if q.sequence == STUID {
			key = res.UID
		}
		byID[key] = res
	}
	msgKeyMode := q.client.config.Options.MessageKey
	if msgKeyMode == "" {
		msgKeyMode = MessageKeyList
	}

	msglist := 0
	for _, id := range ids {
		res, ok := byID[id]
		if !ok {
			continue
		}
		var bodyBytes []byte
		if q.fetchBody {
			bodyBytes = res.Body
		}
		msg, parseErr := parseRawHeaderAndBody(res.Header, bodyBytes, res.Flags, q.client.config)
		if parseErr != nil {
			q.errors[id] = parseErr
			if q.softFail && !errors.Is(parseErr, ErrMessageLimitExceeded) && !errors.Is(parseErr, ErrAttachmentLimitExceeded) && !errors.Is(parseErr, ErrMessageContentFetching) {
				continue
			}
			return nil, fmt.Errorf("%w: message %d: %w", ErrGetMessagesFailed, id, parseErr)
		}
		msg.origin = res.origin
		msg.UID = res.UID
		msg.Msgn = res.SeqNum
		msg.MsgList = msglist
		msg.Size = res.Size
		msg.InternalDate = res.InternalDate
		msg.FolderPath = q.folderPath
		msg.FetchOptions = q.fetchOptions
		msg.Sequence = q.sequence
		msg.client = q.client
		for k, v := range res.Extensions {
			msg.Header.Set(k, v)
		}
		key := messageCollectionKey(msgKeyMode, msglist, msg)
		col.Items = append(col.Items, msg)
		col.ByKey[key] = msg
		msglist++
	}
	return col, nil
}

func messageCollectionKey(mode MessageKey, msglist int, msg *Message) string {
	switch mode {
	case MessageKeyNumber:
		return strconv.FormatUint(uint64(msg.Msgn), 10)
	case MessageKeyUID:
		return strconv.FormatUint(uint64(msg.UID), 10)
	case MessageKeyID:
		return msg.MessageID()
	default:
		return strconv.Itoa(msglist)
	}
}

// Chunked fetches matching messages in batches of chunkSize starting at 1-based startChunk
// (PHP equivalent: Query::chunked()).
func (q *WhereQuery) Chunked(ctx context.Context, chunkSize, startChunk int, fn func(batch *MessageCollection, page int) error) error {
	if chunkSize < 1 {
		chunkSize = 10
	}
	if startChunk < 1 {
		startChunk = 1
	}
	ids, err := q.Search(ctx)
	if err != nil {
		return err
	}
	ordered := slices.Clone(ids)
	if q.fetchOrder == FetchOrderDesc {
		slices.Reverse(ordered)
	}
	for page := startChunk; ; page++ {
		start := (page - 1) * chunkSize
		if start >= len(ordered) {
			break
		}
		end := min(start+chunkSize, len(ordered))
		batch, err := q.fetchIDs(ctx, ordered[start:end], len(ordered))
		if err != nil {
			return err
		}
		if fn != nil {
			if err := fn(batch, page); err != nil {
				return err
			}
		}
	}
	return nil
}

// Paginate fetches a single page of messages (PHP equivalent: Query::paginate()).
func (q *WhereQuery) Paginate(ctx context.Context, perPage, page int) (*MessagePage, error) {
	if perPage < 1 {
		perPage = 5
	}
	if page < 1 {
		page = 1
	}
	q.limit = perPage
	q.page = page
	col, err := q.Get(ctx)
	if err != nil {
		return nil, err
	}
	lastPage := 1
	if col.Total > 0 {
		lastPage = (col.Total + perPage - 1) / perPage
	}
	return &MessagePage{
		Items:       col.Items,
		Total:       col.Total,
		PerPage:     perPage,
		CurrentPage: page,
		LastPage:    lastPage,
	}, nil
}

// GetMessage fetches a single message by ID using the query's SequenceType.
func (q *WhereQuery) GetMessage(ctx context.Context, id uint32) (*Message, error) {
	return q.getMessageWithSeq(ctx, id, q.sequence)
}

// GetMessageByUID fetches a single message by UID (PHP equivalent: Query::getMessageByUid()).
func (q *WhereQuery) GetMessageByUID(ctx context.Context, uid uint32) (*Message, error) {
	return q.getMessageWithSeq(ctx, uid, STUID)
}

// GetMessageByMsgn fetches a single message by 1-based sequence number (PHP equivalent: Query::getMessageByMsgn()).
func (q *WhereQuery) GetMessageByMsgn(ctx context.Context, msgn uint32) (*Message, error) {
	return q.getMessageWithSeq(ctx, msgn, STMsgn)
}

func (q *WhereQuery) getMessageWithSeq(ctx context.Context, id uint32, seq SequenceType) (*Message, error) {
	if q.client == nil {
		return nil, ErrClosed
	}
	if err := q.client.ensureFolderOpen(ctx, q.folderPath); err != nil {
		return nil, err
	}
	origSeq := q.sequence
	q.sequence = seq
	defer func() { q.sequence = origSeq }()

	col, err := q.fetchIDs(ctx, []uint32{id}, 1)
	if err != nil {
		return nil, err
	}
	if col.Len() == 0 {
		return nil, fmt.Errorf("%w: id %d", ErrMessageNotFound, id)
	}
	return col.First(), nil
}

// Filter fetches messages whose UID satisfies pred (PHP equivalent: Query::filter()).
func (q *WhereQuery) Filter(ctx context.Context, pred func(uid uint32) bool) (*MessageCollection, error) {
	if q.client == nil {
		return nil, ErrClosed
	}
	if err := q.client.ensureFolderOpen(ctx, q.folderPath); err != nil {
		return nil, err
	}
	uidMap, err := q.client.session().GetUIDMap(mailboxContext(ctx, q.folderPath))
	if err != nil {
		return nil, err
	}
	var matching []uint32
	for _, u := range uidMap {
		if pred == nil || pred(u) {
			matching = append(matching, u)
		}
	}
	slices.Sort(matching)
	return q.curateMessages(ctx, matching)
}

// GetByUIDGreater fetches messages with UID > uid.
func (q *WhereQuery) GetByUIDGreater(ctx context.Context, uid uint32) (*MessageCollection, error) {
	return q.Filter(ctx, func(u uint32) bool { return u > uid })
}

// GetByUIDGreaterOrEqual fetches messages with UID >= uid.
func (q *WhereQuery) GetByUIDGreaterOrEqual(ctx context.Context, uid uint32) (*MessageCollection, error) {
	return q.Filter(ctx, func(u uint32) bool { return u >= uid })
}

// GetByUIDLower fetches messages with UID < uid.
func (q *WhereQuery) GetByUIDLower(ctx context.Context, uid uint32) (*MessageCollection, error) {
	return q.Filter(ctx, func(u uint32) bool { return u < uid })
}

// GetByUIDLowerOrEqual fetches messages with UID <= uid.
func (q *WhereQuery) GetByUIDLowerOrEqual(ctx context.Context, uid uint32) (*MessageCollection, error) {
	return q.Filter(ctx, func(u uint32) bool { return u <= uid })
}
