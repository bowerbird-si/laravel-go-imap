package imap

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"strings"
	"time"
)

// Default security and resource bounds for IMAP sessions and message parsing.
const (
	DefaultTimeout                = 30 * time.Second
	DefaultIdleTimeout            = 5 * time.Minute
	DefaultMaxIdleTimeout         = 29 * time.Minute // RFC 2177 §3 recommends <= 29 minutes
	DefaultMaxResponseLineBytes   = 64 * 1024        // 64 KiB
	DefaultMaxLiteralBytes        = 25 * 1024 * 1024 // 25 MiB
	DefaultMaxResponseLines       = 100_000
	DefaultMaxMessageBytes        = 25 * 1024 * 1024 // 25 MiB
	DefaultMaxAttachmentBytes     = 25 * 1024 * 1024 // 25 MiB
	DefaultMaxTotalAttachmentSize = 50 * 1024 * 1024 // 50 MiB
	DefaultMaxBodyStructureDepth  = 32
	DefaultMaxBodyStructureNodes  = 4096
)

// Encryption selects the transport encryption mode for an IMAP account
// (PHP equivalent: accounts.<name>.encryption).
type Encryption string

const (
	// EncryptionSSL uses implicit TLS on connect (default port 993).
	EncryptionSSL Encryption = "ssl"
	// EncryptionTLS is an alias for implicit TLS on connect (default port 993).
	EncryptionTLS Encryption = "tls"
	// EncryptionSTARTTLS connects over TCP (default port 143) and upgrades with STARTTLS.
	EncryptionSTARTTLS Encryption = "starttls"
	// EncryptionNone connects over plain TCP with no TLS. Plaintext login is still refused
	// unless SecurityOptions.UnsafeAllowPlaintextLogin is explicitly enabled.
	EncryptionNone Encryption = "none"
	// EncryptionNoTLS is an alias for EncryptionNone (matching webklex/php-imap "notls").
	EncryptionNoTLS Encryption = "notls"
)

// Authentication selects the IMAP authentication mechanism
// (PHP equivalent: accounts.<name>.authentication).
type Authentication string

const (
	// AuthLogin authenticates using IMAP LOGIN (default).
	AuthLogin Authentication = ""
	// AuthOAuth authenticates using SASL AUTHENTICATE XOAUTH2 with Password as the bearer token.
	AuthOAuth Authentication = "oauth"
)

// FetchOrder controls ordering of fetched messages (PHP equivalent: options.fetch_order).
type FetchOrder string

const (
	// FetchOrderAsc returns messages in ascending search order (default).
	FetchOrderAsc FetchOrder = "asc"
	// FetchOrderDesc reverses the search result order before paging/fetching.
	FetchOrderDesc FetchOrder = "desc"
)

// MessageKey selects the map/index key used in a MessageCollection
// (PHP equivalent: options.message_key).
type MessageKey string

const (
	MessageKeyList   MessageKey = "list"
	MessageKeyID     MessageKey = "id"
	MessageKeyNumber MessageKey = "number"
	MessageKeyUID    MessageKey = "uid"
)

// DialFunc establishes a network connection to an IMAP server (used for proxies or testing).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Limits bounds wire framing, BODYSTRUCTURE nesting, message/attachment memory, and IDLE duration.
type Limits struct {
	// MaxResponseNodes limits protocol values per command, excluding numeric SEARCH results.
	MaxResponseNodes int
	// MaxEmbeddedBytes bounds HTML after inserting inline images.
	MaxEmbeddedBytes int
	// MaxResponseBytes caps combined line and literal bytes per command (default 50 MiB).
	MaxResponseBytes int64
	// MaxResponseLineBytes caps a single IMAP response line (default 64 KiB).
	MaxResponseLineBytes int
	// MaxLiteralBytes caps a single IMAP literal payload {N} (default 25 MiB).
	MaxLiteralBytes int64
	// MaxResponseLines caps total lines read for a single IMAP command (default 100,000).
	MaxResponseLines int
	// MaxMessageBytes caps total raw RFC 5322 message size buffered during parsing (default 25 MiB).
	MaxMessageBytes int64
	// MaxAttachmentBytes caps decoded bytes per attachment (default 25 MiB).
	MaxAttachmentBytes int64
	// MaxTotalAttachmentsBytes caps combined decoded attachment bytes per message (default 50 MiB).
	MaxTotalAttachmentsBytes int64
	// MaxBodyStructureDepth caps nesting depth for S-expressions and BODYSTRUCTURE trees (default 32).
	MaxBodyStructureDepth int
	// MaxBodyStructureNodes caps total nodes parsed in a single S-expression or BODYSTRUCTURE (default 4096).
	MaxBodyStructureNodes int
	// DefaultIdleTimeout is the timeout used when Folder.Idle is called without an explicit timeout (default 5m).
	DefaultIdleTimeout time.Duration
	// MaxIdleTimeout is the hard upper bound on any IDLE wait duration (default 29m per RFC 2177 §3).
	MaxIdleTimeout time.Duration
}

// DefaultLimits returns conservative production security limits.
func DefaultLimits() Limits {
	return Limits{
		MaxResponseNodes:         1 << 20,
		MaxEmbeddedBytes:         25 << 20,
		MaxResponseBytes:         50 << 20,
		MaxResponseLineBytes:     DefaultMaxResponseLineBytes,
		MaxLiteralBytes:          DefaultMaxLiteralBytes,
		MaxResponseLines:         DefaultMaxResponseLines,
		MaxMessageBytes:          DefaultMaxMessageBytes,
		MaxAttachmentBytes:       DefaultMaxAttachmentBytes,
		MaxTotalAttachmentsBytes: DefaultMaxTotalAttachmentSize,
		MaxBodyStructureDepth:    DefaultMaxBodyStructureDepth,
		MaxBodyStructureNodes:    DefaultMaxBodyStructureNodes,
		DefaultIdleTimeout:       DefaultIdleTimeout,
		MaxIdleTimeout:           DefaultMaxIdleTimeout,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxResponseNodes <= 0 {
		l.MaxResponseNodes = d.MaxResponseNodes
	}
	if l.MaxEmbeddedBytes <= 0 {
		l.MaxEmbeddedBytes = d.MaxEmbeddedBytes
	}
	if l.MaxResponseBytes <= 0 {
		l.MaxResponseBytes = d.MaxResponseBytes
	}
	if l.MaxResponseLineBytes <= 0 {
		l.MaxResponseLineBytes = d.MaxResponseLineBytes
	}
	if l.MaxLiteralBytes <= 0 {
		l.MaxLiteralBytes = d.MaxLiteralBytes
	}
	if l.MaxResponseLines <= 0 {
		l.MaxResponseLines = d.MaxResponseLines
	}
	if l.MaxMessageBytes <= 0 {
		l.MaxMessageBytes = d.MaxMessageBytes
	}
	if l.MaxAttachmentBytes <= 0 {
		l.MaxAttachmentBytes = d.MaxAttachmentBytes
	}
	if l.MaxTotalAttachmentsBytes <= 0 {
		l.MaxTotalAttachmentsBytes = d.MaxTotalAttachmentsBytes
	}
	if l.MaxBodyStructureDepth <= 0 {
		l.MaxBodyStructureDepth = d.MaxBodyStructureDepth
	}
	if l.MaxBodyStructureNodes <= 0 {
		l.MaxBodyStructureNodes = d.MaxBodyStructureNodes
	}
	if l.DefaultIdleTimeout <= 0 {
		l.DefaultIdleTimeout = d.DefaultIdleTimeout
	}
	if l.MaxIdleTimeout <= 0 {
		l.MaxIdleTimeout = d.MaxIdleTimeout
	}
	return l
}

// Validate checks that all configured bounds are positive and consistent.
func (l Limits) Validate() error {
	if l.MaxResponseNodes <= 0 || l.MaxEmbeddedBytes <= 0 {
		return fmt.Errorf("%w: MaxResponseNodes and MaxEmbeddedBytes must be positive", ErrInvalidConfig)
	}
	if l.MaxResponseBytes <= 0 {
		return fmt.Errorf("%w: MaxResponseBytes must be positive", ErrInvalidConfig)
	}
	if l.MaxResponseLineBytes <= 0 {
		return fmt.Errorf("%w: MaxResponseLineBytes must be positive", ErrInvalidConfig)
	}
	if l.MaxLiteralBytes <= 0 {
		return fmt.Errorf("%w: MaxLiteralBytes must be positive", ErrInvalidConfig)
	}
	if l.MaxResponseLines <= 0 {
		return fmt.Errorf("%w: MaxResponseLines must be positive", ErrInvalidConfig)
	}
	if l.MaxMessageBytes <= 0 {
		return fmt.Errorf("%w: MaxMessageBytes must be positive", ErrInvalidConfig)
	}
	if l.MaxAttachmentBytes <= 0 {
		return fmt.Errorf("%w: MaxAttachmentBytes must be positive", ErrInvalidConfig)
	}
	if l.MaxTotalAttachmentsBytes <= 0 {
		return fmt.Errorf("%w: MaxTotalAttachmentsBytes must be positive", ErrInvalidConfig)
	}
	if l.MaxBodyStructureDepth <= 0 {
		return fmt.Errorf("%w: MaxBodyStructureDepth must be positive", ErrInvalidConfig)
	}
	if l.MaxBodyStructureNodes <= 0 {
		return fmt.Errorf("%w: MaxBodyStructureNodes must be positive", ErrInvalidConfig)
	}
	if l.DefaultIdleTimeout <= 0 || l.MaxIdleTimeout <= 0 {
		return fmt.Errorf("%w: IDLE timeouts must be positive", ErrInvalidConfig)
	}
	if l.DefaultIdleTimeout > l.MaxIdleTimeout {
		return fmt.Errorf("%w: DefaultIdleTimeout exceeds MaxIdleTimeout", ErrInvalidConfig)
	}
	return nil
}

// SecurityOptions configures security controls for TLS, authentication, spoofing detection,
// and attachment filename sanitization (PHP equivalent: security.*).
type SecurityOptions struct {
	// DetectSpoofing checks From, Reply-To, Return-Path, Sender, and Envelope-From headers
	// for multiple sender addresses and sets Header.Spoofed (default true).
	DetectSpoofing bool
	// DetectSpoofingError returns ErrSpoofingDetected when DetectSpoofing flags a message (default false).
	DetectSpoofingError bool
	// SanitizeFilenames sanitizes decoded attachment filenames (default true).
	// Attachment.Save always enforces safe path containment regardless of this setting.
	SanitizeFilenames bool
	// UnsafeDisableTLSVerification disables TLS certificate and hostname verification.
	// Leave false in production; opting out must be explicit.
	UnsafeDisableTLSVerification bool
	// UnsafeAllowPlaintextLogin allows sending LOGIN or AUTHENTICATE XOAUTH2 over an
	// unencrypted connection. Leave false in production; opting out must be explicit.
	UnsafeAllowPlaintextLogin bool
}

// DefaultSecurityOptions returns secure defaults matching webklex/php-imap security settings
// with strict TLS verification and no plaintext authentication.
func DefaultSecurityOptions() SecurityOptions {
	return SecurityOptions{
		DetectSpoofing:               true,
		DetectSpoofingError:          false,
		SanitizeFilenames:            true,
		UnsafeDisableTLSVerification: false,
		UnsafeAllowPlaintextLogin:    false,
	}
}

// CommonFolders maps well-known mailbox roles to paths (PHP equivalent: options.common_folders).
type CommonFolders struct {
	Root  string
	Junk  string
	Draft string
	Sent  string
	Trash string
}

// DefaultCommonFolders returns the webklex/php-imap default folder paths.
func DefaultCommonFolders() CommonFolders {
	return CommonFolders{
		Root:  "INBOX",
		Junk:  "INBOX/Junk",
		Draft: "INBOX/Drafts",
		Sent:  "INBOX/Sent",
		Trash: "INBOX/Trash",
	}
}

// Options holds IMAP client and message-parsing options (PHP equivalent: options.* and flags).
type Options struct {
	// Delimiter is the default mailbox hierarchy delimiter (default "/").
	Delimiter string
	// Fetch selects FTPeek (default, leaves unread) or FTUID (marks read).
	Fetch FetchOption
	// Sequence selects STUID (default) or STMsgn.
	Sequence SequenceType
	// FetchBody controls whether Query.Get fetches message bodies (default true).
	FetchBody bool
	// FetchFlags controls whether Query.Get fetches message flags (default true).
	FetchFlags bool
	// SoftFail ignores per-message parsing errors during bulk fetches and records them on the query (default false).
	SoftFail bool
	// Debug enables protocol trace callbacks when DebugFunc is configured (credentials are always redacted).
	Debug bool
	// DebugFunc receives redacted wire trace lines when Debug is true (direction ">>" or "<<").
	DebugFunc func(direction, line string)
	// UIDCache caches sequence-number-to-UID mappings per selected folder (default true).
	UIDCache bool
	// UnescapedSearchDates omits quotes around SINCE/BEFORE dates when formatting RawQuery (default false).
	UnescapedSearchDates bool
	// FallbackDate is used when a message Date header cannot be parsed. When nil, ErrInvalidMessageDate is returned.
	FallbackDate *time.Time
	// MessageKey selects the key used in MessageCollection (default MessageKeyList).
	MessageKey MessageKey
	// FetchOrder controls ascending or descending fetch order (default FetchOrderAsc).
	FetchOrder FetchOrder
	// Dispositions lists Content-Disposition values treated as attachments (default ["attachment", "inline"]).
	Dispositions []string
	// CommonFolders holds default folder paths for root, junk, draft, sent, and trash.
	CommonFolders CommonFolders
	// AvailableFlags restricts parsed message flags to this lowercase allowlist.
	// Nil accepts all server flags. Default: ["recent", "flagged", "answered", "deleted", "seen", "draft"].
	AvailableFlags []string
	// AcceptAllFlags accepts all flags returned by the server (equivalent to PHP flags = null).
	AcceptAllFlags bool
}

// DefaultOptions returns the webklex/php-imap default options.
func DefaultOptions() Options {
	return Options{
		Delimiter:      "/",
		Fetch:          FTPeek,
		Sequence:       STUID,
		FetchBody:      true,
		FetchFlags:     true,
		SoftFail:       false,
		Debug:          false,
		UIDCache:       true,
		MessageKey:     MessageKeyList,
		FetchOrder:     FetchOrderAsc,
		Dispositions:   []string{"attachment", "inline"},
		CommonFolders:  DefaultCommonFolders(),
		AvailableFlags: []string{"recent", "flagged", "answered", "deleted", "seen", "draft"},
	}
}

// AccountConfig holds connection and credential settings for a single IMAP account
// (PHP equivalent: accounts.<name>).
type AccountConfig struct {
	Host           string
	Port           int
	Protocol       string
	Encryption     Encryption
	Username       string
	Password       string
	Authentication Authentication
	// RFC selects "RFC822" (default) or "BODY" (for servers such as iCloud).
	RFC        string
	Timeout    time.Duration
	Extensions []string
	// TLSConfig optionally customizes TLS parameters (for example RootCAs or MinVersion).
	// Setting TLSConfig.InsecureSkipVerify without Security.UnsafeDisableTLSVerification is rejected.
	TLSConfig *tls.Config
	// Dial optionally overrides TCP dialing (for SOCKS/HTTP proxies or in-memory test servers).
	Dial DialFunc
	// Security overrides Config-level security options for this account when non-nil.
	Security *SecurityOptions
	// Limits overrides Config-level limits for this account when non-nil.
	Limits *Limits
}

// DefaultAccountConfig returns the default IMAP account configuration (TLS on port 993).
func DefaultAccountConfig() AccountConfig {
	return AccountConfig{
		Host:           "localhost",
		Port:           993,
		Protocol:       "imap",
		Encryption:     EncryptionSSL,
		Authentication: AuthLogin,
		RFC:            "RFC822",
		Timeout:        DefaultTimeout,
	}
}

// EffectivePort returns the configured port or the RFC 3501 default for the encryption mode
// (993 for ssl/tls, 143 for starttls/none/notls).
func (a AccountConfig) EffectivePort() int {
	if a.Port > 0 {
		return a.Port
	}
	switch normalizeEncryption(a.Encryption) {
	case EncryptionSSL, EncryptionTLS:
		return 993
	default:
		return 143
	}
}

// EffectiveTimeout returns the configured timeout or DefaultTimeout.
func (a AccountConfig) EffectiveTimeout() time.Duration {
	if a.Timeout > 0 {
		return a.Timeout
	}
	return DefaultTimeout
}

// EffectiveRFC returns "RFC822" or "BODY".
func (a AccountConfig) EffectiveRFC() string {
	if strings.EqualFold(strings.TrimSpace(a.RFC), "BODY") {
		return "BODY"
	}
	return "RFC822"
}

// EffectiveProtocol returns the normalized lowercase protocol name ("imap" by default).
func (a AccountConfig) EffectiveProtocol() string {
	p := strings.ToLower(strings.TrimSpace(a.Protocol))
	if p == "" {
		return "imap"
	}
	return p
}

// Validate checks account settings, TLS verification invariants, and protocol support.
func (a AccountConfig) Validate(sec SecurityOptions, lim Limits) error {
	if a.Security != nil {
		sec = *a.Security
	}
	if a.Limits != nil {
		lim = *a.Limits
	}
	if err := lim.withDefaults().Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(a.Host) == "" {
		return fmt.Errorf("%w: host must not be empty", ErrInvalidConfig)
	}
	if a.Port < 0 || a.Port > 65535 {
		return fmt.Errorf("%w: port %d out of range", ErrInvalidConfig, a.Port)
	}
	proto := a.EffectiveProtocol()
	switch proto {
	case "imap", "imap4", "imap4rev1":
	default:
		return fmt.Errorf("%w: %s", ErrProtocolNotSupported, proto)
	}
	switch normalizeEncryption(a.Encryption) {
	case EncryptionSSL, EncryptionTLS, EncryptionSTARTTLS, EncryptionNone, EncryptionNoTLS:
	default:
		return fmt.Errorf("%w: unsupported encryption %q", ErrInvalidConfig, a.Encryption)
	}
	switch strings.ToLower(strings.TrimSpace(string(a.Authentication))) {
	case "", "login", "oauth", "xoauth2":
	default:
		return fmt.Errorf("%w: unsupported authentication %q", ErrInvalidConfig, a.Authentication)
	}
	if a.TLSConfig != nil && a.TLSConfig.InsecureSkipVerify && !sec.UnsafeDisableTLSVerification {
		return ErrInsecureTLSRequired
	}
	if a.Timeout < 0 {
		return fmt.Errorf("%w: timeout must not be negative", ErrInvalidConfig)
	}
	for _, ext := range a.Extensions {
		if err := ValidateFetchItem(ext); err != nil {
			return fmt.Errorf("%w: invalid extension %q: %w", ErrInvalidConfig, ext, err)
		}
	}
	return nil
}

// Clone returns a copy of AccountConfig with cloned slices and TLSConfig.
func (a AccountConfig) Clone() AccountConfig {
	out := a
	out.Extensions = slices.Clone(a.Extensions)
	if a.TLSConfig != nil {
		out.TLSConfig = a.TLSConfig.Clone()
	}
	if a.Security != nil {
		s := *a.Security
		out.Security = &s
	}
	if a.Limits != nil {
		l := *a.Limits
		out.Limits = &l
	}
	return out
}

// String formats AccountConfig with the password redacted.
func (a AccountConfig) String() string {
	pw := ""
	if a.Password != "" {
		pw = "[REDACTED]"
	}
	return fmt.Sprintf(
		"imap.AccountConfig{Host:%q, Port:%d, Protocol:%q, Encryption:%q, Username:%q, Password:%q, Authentication:%q, Timeout:%s}",
		a.Host, a.EffectivePort(), a.EffectiveProtocol(), normalizeEncryption(a.Encryption), a.Username, pw, a.Authentication, a.EffectiveTimeout(),
	)
}

// GoString formats AccountConfig with the password redacted.
func (a AccountConfig) GoString() string { return a.String() }

// LogValue formats AccountConfig safely for log/slog without exposing credentials.
func (a AccountConfig) LogValue() slog.Value { return slog.StringValue(a.String()) }

// MarshalJSON serializes AccountConfig with Password redacted.
func (a AccountConfig) MarshalJSON() ([]byte, error) {
	pw := ""
	if a.Password != "" {
		pw = "[REDACTED]"
	}
	return json.Marshal(struct {
		Host           string         `json:"host"`
		Port           int            `json:"port"`
		Protocol       string         `json:"protocol"`
		Encryption     Encryption     `json:"encryption"`
		Username       string         `json:"username"`
		Password       string         `json:"password,omitempty"`
		Authentication Authentication `json:"authentication,omitempty"`
		RFC            string         `json:"rfc"`
		TimeoutSeconds float64        `json:"timeout_seconds"`
		Extensions     []string       `json:"extensions,omitempty"`
	}{
		Host:           a.Host,
		Port:           a.EffectivePort(),
		Protocol:       a.EffectiveProtocol(),
		Encryption:     normalizeEncryption(a.Encryption),
		Username:       a.Username,
		Password:       pw,
		Authentication: a.Authentication,
		RFC:            a.EffectiveRFC(),
		TimeoutSeconds: a.EffectiveTimeout().Seconds(),
		Extensions:     a.Extensions,
	})
}

// Config holds the full IMAP configuration for ClientManager and Client
// (PHP equivalent: Webklex\PHPIMAP\Config).
type Config struct {
	// DefaultAccount is the default account name resolved by ClientManager.Account("") (default "default").
	DefaultAccount string
	// DisableDefaultInherit prevents named accounts from inheriting zero-valued fields from the
	// default account (PHP equivalent: "default" => false).
	DisableDefaultInherit bool
	// DateFormat is the Go time layout used for search dates (default "02-Jan-2006", matching PHP "d-M-Y").
	DateFormat string
	// Accounts maps account names to their connection configuration.
	Accounts map[string]AccountConfig
	// Options holds client and parsing options.
	Options Options
	// Security holds global security defaults.
	Security SecurityOptions
	// Limits holds global memory, framing, nesting, and timeout bounds.
	Limits Limits
}

// DefaultConfig returns a Config populated with secure webklex/php-imap defaults.
func DefaultConfig() Config {
	return Config{
		DefaultAccount: "default",
		DateFormat:     "02-Jan-2006",
		Accounts: map[string]AccountConfig{
			"default": DefaultAccountConfig(),
		},
		Options:  DefaultOptions(),
		Security: DefaultSecurityOptions(),
		Limits:   DefaultLimits(),
	}
}

// Clone returns a deep copy of Config.
func (c Config) Clone() Config {
	out := c
	if c.Accounts != nil {
		out.Accounts = make(map[string]AccountConfig, len(c.Accounts))
		for k, v := range c.Accounts {
			out.Accounts[k] = v.Clone()
		}
	}
	out.Options.Dispositions = slices.Clone(c.Options.Dispositions)
	out.Options.AvailableFlags = slices.Clone(c.Options.AvailableFlags)
	if c.Options.FallbackDate != nil {
		t := *c.Options.FallbackDate
		out.Options.FallbackDate = &t
	}
	return out
}

// Validate validates global limits and every configured account.
func (c Config) Validate() error {
	if err := c.Limits.withDefaults().Validate(); err != nil {
		return err
	}
	for name := range c.Accounts {
		acct, err := c.AccountConfig(name)
		if err != nil {
			return fmt.Errorf("account %q: %w", name, err)
		}
		if err := acct.Validate(c.Security, c.Limits); err != nil {
			return fmt.Errorf("account %q: %w", name, err)
		}
	}
	return nil
}

// AccountConfig returns the resolved AccountConfig for name (falling back to DefaultAccount
// when name is empty). When DisableDefaultInherit is false, zero-valued fields on a named account
// inherit from the default account (or DefaultAccountConfig when no default account is present).
func (c Config) AccountConfig(name string) (AccountConfig, error) {
	defaultName := c.DefaultAccount
	if defaultName == "" {
		defaultName = "default"
	}
	if name == "" {
		name = defaultName
	}
	acct, ok := c.Accounts[name]
	if !ok {
		return AccountConfig{}, fmt.Errorf("%w: account %q not configured", ErrInvalidConfig, name)
	}
	out := acct.Clone()
	if !c.DisableDefaultInherit && name != defaultName {
		base := DefaultAccountConfig()
		if def, hasDef := c.Accounts[defaultName]; hasDef {
			base = def.Clone()
		}
		out = mergeAccountDefaults(out, base)
	}
	return out, nil
}

func mergeAccountDefaults(acct, base AccountConfig) AccountConfig {
	if acct.Host == "" {
		acct.Host = base.Host
	}
	if acct.Port == 0 && (acct.Encryption == "" || normalizeEncryption(acct.Encryption) == normalizeEncryption(base.Encryption)) {
		acct.Port = base.Port
	}
	if acct.Protocol == "" {
		acct.Protocol = base.Protocol
	}
	if acct.Encryption == "" {
		acct.Encryption = base.Encryption
	}
	if acct.Username == "" {
		acct.Username = base.Username
	}
	if acct.Password == "" {
		acct.Password = base.Password
	}
	if acct.Authentication == "" {
		acct.Authentication = base.Authentication
	}
	if acct.RFC == "" {
		acct.RFC = base.RFC
	}
	if acct.Timeout == 0 {
		acct.Timeout = base.Timeout
	}
	if len(acct.Extensions) == 0 && len(base.Extensions) > 0 {
		acct.Extensions = slices.Clone(base.Extensions)
	}
	if acct.TLSConfig == nil && base.TLSConfig != nil {
		acct.TLSConfig = base.TLSConfig.Clone()
	}
	if acct.Dial == nil && base.Dial != nil {
		acct.Dial = base.Dial
	}
	if acct.Security == nil && base.Security != nil {
		s := *base.Security
		acct.Security = &s
	}
	if acct.Limits == nil && base.Limits != nil {
		l := *base.Limits
		acct.Limits = &l
	}
	return acct
}

// String formats Config with account credentials redacted.
func (c Config) String() string {
	names := make([]string, 0, len(c.Accounts))
	for k := range c.Accounts {
		names = append(names, k)
	}
	slices.Sort(names)
	return fmt.Sprintf("imap.Config{DefaultAccount:%q, DateFormat:%q, Accounts:%v}", c.DefaultAccount, c.DateFormat, names)
}

// GoString formats Config safely without credentials.
func (c Config) GoString() string { return c.String() }

// LogValue formats Config safely for log/slog.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// normalizeEncryption canonicalizes Encryption values.
func normalizeEncryption(e Encryption) Encryption {
	switch strings.ToLower(strings.TrimSpace(string(e))) {
	case "", "ssl":
		return EncryptionSSL
	case "tls":
		return EncryptionTLS
	case "starttls":
		return EncryptionSTARTTLS
	case "none", "false":
		return EncryptionNone
	case "notls":
		return EncryptionNoTLS
	default:
		return Encryption(strings.ToLower(strings.TrimSpace(string(e))))
	}
}

// phpDateFormatToGo converts common PHP date formats used in webklex/php-imap ("d-M-Y", "d-M-y", "d M y")
// to Go time layouts; if the format already looks like a Go layout, it is returned unchanged.
func phpDateFormatToGo(layout string) string {
	switch strings.TrimSpace(layout) {
	case "", "d-M-Y", "02-Jan-2006":
		return "02-Jan-2006"
	case "d-M-y":
		return "02-Jan-06"
	case "d M y":
		return "02 Jan 06"
	case "d M Y":
		return "02 Jan 2006"
	case "j-M-Y":
		return "2-Jan-2006"
	default:
		return layout
	}
}
