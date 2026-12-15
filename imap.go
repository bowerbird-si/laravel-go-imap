package imap

// Version is the semantic version of this module.
const Version = "0.1.0-dev"

// Message MIME primary types (PHP equivalent: Webklex\PHPIMAP\IMAP::MESSAGE_TYPE_*).
const (
	MessageTypeText      = 0
	MessageTypeMultipart = 1
)

// Content transfer encodings (PHP equivalent: Webklex\PHPIMAP\IMAP::MESSAGE_ENC_*).
const (
	Enc7Bit            = 0
	Enc8Bit            = 1
	EncBinary          = 2
	EncBase64          = 3
	EncQuotedPrintable = 4
	EncOther           = 5
)

// Message priorities derived from X-Priority (PHP equivalent: Webklex\PHPIMAP\IMAP::MESSAGE_PRIORITY_*).
const (
	PriorityUnknown = 0
	PriorityHighest = 1
	PriorityHigh    = 2
	PriorityNormal  = 3
	PriorityLow     = 4
	PriorityLowest  = 5
)

// Attachment MIME primary types (PHP equivalent: Webklex\PHPIMAP\IMAP::ATTACHMENT_TYPE_*).
const (
	AttachmentTypeText        = 0
	AttachmentTypeMultipart   = 1
	AttachmentTypeMessage     = 2
	AttachmentTypeApplication = 3
	AttachmentTypeAudio       = 4
	AttachmentTypeImage       = 5
	AttachmentTypeVideo       = 6
	AttachmentTypeModel       = 7
	AttachmentTypeOther       = 8
)

// FetchOption controls whether fetching a message body marks it as \Seen
// (PHP equivalent: Webklex\PHPIMAP\IMAP::FT_*).
type FetchOption int

const (
	// FTUID fetches message bodies using RFC822/BODY, which sets the \Seen flag.
	FTUID FetchOption = 1
	// FTPeek fetches message bodies using BODY.PEEK, leaving the \Seen flag unchanged.
	FTPeek FetchOption = 2
	// FTNot negates a fetch flag (PHP compatibility constant).
	FTNot FetchOption = 4
	// FTInternal requests un-canonicalized internal format (PHP compatibility constant).
	FTInternal FetchOption = 8
	// FTPrefetchText prefetches message text (PHP compatibility constant).
	FTPrefetchText FetchOption = 32
)

// SequenceType selects whether commands address messages by UID or sequence number
// (PHP equivalent: Webklex\PHPIMAP\IMAP::ST_*).
type SequenceType int

const (
	// STUID addresses messages by unique identifier (UID commands).
	STUID SequenceType = 1
	// STSilent suppresses untagged flag updates on STORE.
	STSilent SequenceType = 2
	// STMsgn addresses messages by 1-based mailbox sequence number.
	STMsgn SequenceType = 3
	// STSet marks a sequence set (PHP compatibility constant).
	STSet SequenceType = 4
)

// Folder list attribute bit flags (PHP equivalent: Webklex\PHPIMAP\IMAP::LATT_*).
const (
	LAttNoInferiors   = 1
	LAttNoSelect      = 2
	LAttMarked        = 4
	LAttUnmarked      = 8
	LAttReferral      = 16
	LAttHasChildren   = 32
	LAttHasNoChildren = 64
)

// Sort criteria constants (PHP equivalent: Webklex\PHPIMAP\IMAP::SORT*).
const (
	SortDate    = 0
	SortArrival = 1
	SortFrom    = 2
	SortSubject = 3
	SortTo      = 4
	SortCC      = 5
	SortSize    = 6
)
