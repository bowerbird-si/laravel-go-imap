package imap

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SelectStatus holds mailbox metadata returned by SELECT or EXAMINE.
type SelectStatus struct {
	Exists         int
	Recent         int
	Unseen         int
	UIDValidity    uint32
	UIDNext        uint32
	Flags          []string
	PermanentFlags []string
	ReadOnly       bool
}

// FolderStatus holds mailbox counters returned by STATUS.
type FolderStatus struct {
	Messages    int
	Recent      int
	Unseen      int
	UIDNext     uint32
	UIDValidity uint32
}

// ListEntry describes a mailbox returned by LIST or LSUB.
type ListEntry struct {
	Name       string
	Delimiter  string
	Attributes []string
}

// QuotaResource describes a single RFC 2087 quota resource (for example STORAGE or MESSAGE).
type QuotaResource struct {
	Name  string
	Usage int64
	Limit int64
}

// Quota holds parsed RFC 2087 GETQUOTA / GETQUOTAROOT results.
type Quota struct {
	Root      string
	Resources []QuotaResource
}

// IdleEvent represents an untagged mailbox notification received during IDLE.
type IdleEvent struct {
	// Kind is "EXISTS", "EXPUNGE", "FETCH", "BYE", or "OK".
	Kind string
	// Number is the message sequence number for EXISTS, EXPUNGE, or FETCH events.
	Number uint32
	// Raw is the raw untagged line text.
	Raw string
}

// Protocol implements an RFC 3501 IMAP4rev1 wire session over TCP, implicit TLS, or STARTTLS.
type Protocol struct {
	prefix            string
	selected          string
	validity          uint32
	authenticatedCaps bool
	mu                sync.Mutex
	conn              net.Conn
	wr                *wireReader
	bw                *bufio.Writer
	tagSeq            uint64
	encrypted         bool
	closed            bool
	account           AccountConfig
	security          SecurityOptions
	limits            Limits
	debug             bool
	debugFunc         func(direction, line string)
	uidCacheOn        bool
	uidCache          map[uint32]uint32 // msgn -> uid
	capabilities      []string
}

// NewProtocol constructs a disconnected Protocol configured with acct, sec, lim, and opts.
func NewProtocol(acct AccountConfig, sec SecurityOptions, lim Limits, opts Options) (*Protocol, error) {
	if acct.Security != nil {
		sec = *acct.Security
	}
	if acct.Limits != nil {
		lim = *acct.Limits
	}
	lim = lim.withDefaults()
	if err := acct.Validate(sec, lim); err != nil {
		return nil, err
	}
	return &Protocol{
		account:    acct.Clone(),
		security:   sec,
		limits:     lim,
		debug:      opts.Debug,
		debugFunc:  opts.DebugFunc,
		uidCacheOn: opts.UIDCache,
		uidCache:   make(map[uint32]uint32),
	}, nil
}

func (p *Protocol) trace(direction, line string) {
	if p.debug && p.debugFunc != nil {
		p.debugFunc(direction, line)
	}
}

func (p *Protocol) nextTag() string {
	p.tagSeq++
	return fmt.Sprintf("A%s%04d", p.prefix, p.tagSeq)
}

func (p *Protocol) tlsConfig() *tls.Config {
	var cfg *tls.Config
	if p.account.TLSConfig != nil {
		cfg = p.account.TLSConfig.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		cfg.ServerName = p.account.Host
	}
	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	// Never allow InsecureSkipVerify unless explicitly opted in via UnsafeDisableTLSVerification.
	cfg.InsecureSkipVerify = p.security.UnsafeDisableTLSVerification
	return cfg
}

// applyDeadline binds a per-operation deadline from ctx and AccountConfig.Timeout, and arms
// a context.AfterFunc cancellation trigger so blocked socket I/O unblocks immediately on ctx cancel.
func (p *Protocol) applyDeadline(ctx context.Context, timeout time.Duration) (func(), error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return func() {}, err
	}
	if timeout <= 0 {
		timeout = p.account.EffectiveTimeout()
	}
	deadline := time.Now().Add(timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	conn := p.conn
	if conn == nil {
		return func() {}, ErrClosed
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return func() {}, err
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = conn.SetDeadline(time.Now())
	})
	return func() {
		if !stop() {
			<-done
		}
		if p.conn == conn {
			_ = conn.SetDeadline(time.Time{})
		}
	}, nil
}

// Connect opens the TCP/TLS connection, reads the IMAP server greeting, and upgrades with
// STARTTLS when configured.
func (p *Protocol) Connect(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if ctx == nil {
		ctx = context.Background()
	}
	p.closeLocked()

	enc := normalizeEncryption(p.account.Encryption)
	port := p.account.EffectivePort()
	addr := net.JoinHostPort(p.account.Host, strconv.Itoa(port))
	timeout := p.account.EffectiveTimeout()

	dialCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var rawConn net.Conn
	var err error
	if p.account.Dial != nil {
		rawConn, err = p.account.Dial(dialCtx, "tcp", addr)
	} else {
		var d net.Dialer
		rawConn, err = d.DialContext(dialCtx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrConnectionFailed, err)
	}

	if enc == EncryptionSSL || enc == EncryptionTLS {
		tlsConn := tls.Client(rawConn, p.tlsConfig())
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = rawConn.Close()
			return fmt.Errorf("%w: TLS handshake failed: %w", ErrConnectionFailed, err)
		}
		p.conn = tlsConn
		p.encrypted = true
	} else {
		p.conn = rawConn
		p.encrypted = false
	}

	p.prefix = rand.Text()
	p.closed = false
	p.wr = newWireReader(p.conn, p.limits, p.trace)
	p.bw = bufio.NewWriter(p.conn)
	p.capabilities = nil
	p.uidCache = make(map[uint32]uint32)

	cleanup, err := p.applyDeadline(ctx, timeout)
	if err != nil {
		p.closeLocked()
		return fmt.Errorf("%w: %w", ErrConnectionFailed, err)
	}
	defer cleanup()

	// Read server greeting: must be "* OK" or "* PREAUTH".
	greeting, err := p.wr.readResponseLine(false)
	if err != nil {
		p.closeLocked()
		return fmt.Errorf("%w: failed reading greeting: %w", ErrConnectionFailed, err)
	}
	if !greeting.isUntag || (greeting.status != "OK" && greeting.status != "PREAUTH") {
		p.closeLocked()
		return fmt.Errorf("%w: unexpected greeting %q", ErrConnectionFailed, greeting.raw)
	}
	p.extractCapabilitiesFromCode(greeting.code)

	if enc == EncryptionSTARTTLS {
		if err := p.startTLSLocked(ctx); err != nil {
			p.closeLocked()
			return err
		}
	}

	return nil
}

func (p *Protocol) startTLSLocked(ctx context.Context) error {
	if p.encrypted {
		return nil
	}
	_, err := p.roundTripLocked(ctx, "STARTTLS", nil, false, false, false)
	if err != nil {
		return fmt.Errorf("%w: STARTTLS rejected: %w", ErrConnectionFailed, err)
	}
	tlsConn := tls.Client(p.conn, p.tlsConfig())
	hsCtx, cancel := context.WithTimeout(ctx, p.account.EffectiveTimeout())
	defer cancel()
	if err := tlsConn.HandshakeContext(hsCtx); err != nil {
		return fmt.Errorf("%w: STARTTLS handshake failed: %w", ErrConnectionFailed, err)
	}
	p.conn = tlsConn
	p.encrypted = true
	p.wr = newWireReader(p.conn, p.limits, p.trace)
	p.bw = bufio.NewWriter(p.conn)
	// Per RFC 3501 §6.2.1, discard pre-STARTTLS capabilities and refresh them over TLS.
	p.capabilities = nil
	caps, err := p.capabilitiesLocked(ctx)
	if err != nil {
		return err
	}
	p.capabilities = caps
	return nil
}

// IsEncrypted reports whether the current connection is protected by TLS.
func (p *Protocol) IsEncrypted() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.encrypted
}

// Connected reports whether the connection is open and responds to NOOP.
func (p *Protocol) Connected(ctx context.Context) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conn == nil || p.closed {
		return false
	}
	if _, err := p.roundTripLocked(ctx, "NOOP", nil, false, false, false); err != nil {
		return false
	}
	return true
}

// Close closes the underlying socket without sending LOGOUT.
func (p *Protocol) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closeLocked()
}

func (p *Protocol) closeLocked() error {
	p.selected = ""
	p.validity = 0
	p.closed = true
	p.encrypted = false
	p.uidCache = make(map[uint32]uint32)
	if p.conn != nil {
		err := p.conn.Close()
		p.conn = nil
		p.wr = nil
		p.bw = nil
		return err
	}
	return nil
}

// writeCommandLocked writes a single tagged IMAP command with synchronized literal handshakes.
// When redactArgs is true, trace output logs "<tag> <command> [REDACTED]".
func (p *Protocol) writeCommandLocked(ctx context.Context, command string, tokens []wireToken, redactArgs bool) (string, error) {
	if p.conn == nil || p.closed {
		return "", ErrClosed
	}
	if ctx != nil {
		if o, ok := ctx.Value(originKey{}).(messageOrigin); ok && (o.path != p.selected || o.validity != p.validity || (o.session != p.prefix && (o.validity == 0 || o.sequence == STMsgn))) {
			return "", ErrMailboxChanged
		}
		if path, _ := ctx.Value(mailboxKey{}).(string); path != "" && p.selected != path {
			return "", ErrClosed
		}
	}
	p.wr.nodesLeft = p.limits.MaxResponseNodes
	p.wr.remaining = p.limits.MaxResponseBytes
	p.wr.linesLeft = p.limits.MaxResponseLines
	for _, tok := range tokens {
		if !tok.literal && strings.ContainsAny(tok.raw, "\x00\r\n") {
			return "", ErrCommandInjection
		}
	}
	tag := p.nextTag()
	if redactArgs {
		p.trace(">>", tag+" "+command+" [REDACTED]")
	} else if len(tokens) > 0 {
		p.trace(">>", tag+" "+command+" "+formatWireTokens(tokens))
	} else {
		p.trace(">>", tag+" "+command)
	}

	var buf bytes.Buffer
	buf.WriteString(tag)
	buf.WriteByte(' ')
	buf.WriteString(command)

	for _, tok := range tokens {
		buf.WriteByte(' ')
		if !tok.literal {
			buf.WriteString(tok.raw)
			continue
		}
		fmt.Fprintf(&buf, "{%d}\r\n", len(tok.data))
		if _, err := p.bw.Write(buf.Bytes()); err != nil {
			return tag, fmt.Errorf("%w: write literal prefix: %w", ErrConnectionFailed, err)
		}
		if err := p.bw.Flush(); err != nil {
			return tag, fmt.Errorf("%w: flush literal prefix: %w", ErrConnectionFailed, err)
		}
		buf.Reset()

		// Wait for "+ " continuation response from server.
		if err := ctx.Err(); err != nil {
			return tag, err
		}
		cont, err := p.wr.readResponseLine(true)
		for err == nil && cont.isUntag {
			if cont.status == "BYE" {
				return tag, ErrClosed
			}
			cont, err = p.wr.readResponseLine(true)
		}
		if err != nil {
			return tag, fmt.Errorf("%w: waiting for literal continuation: %w", ErrResponse, err)
		}
		if !cont.isCont {
			if cont.isTagged && cont.tag == tag && cont.isStatus {
				return tag, &ServerError{Command: command, Status: cont.status, Code: cont.code, Message: cont.text}
			}
			return tag, fmt.Errorf("%w: expected '+' continuation, got %q", ErrResponse, cont.raw)
		}
		buf.Write(tok.data)
	}

	buf.WriteString("\r\n")
	if _, err := p.bw.Write(buf.Bytes()); err != nil {
		return tag, fmt.Errorf("%w: write command: %w", ErrConnectionFailed, err)
	}
	if err := p.bw.Flush(); err != nil {
		return tag, fmt.Errorf("%w: flush command: %w", ErrConnectionFailed, err)
	}
	return tag, nil
}

// roundTripLocked sends a command and collects all untagged response lines until the matching tag.
func (p *Protocol) roundTripLocked(ctx context.Context, command string, tokens []wireToken, parseTokens, redactArgs, allowBye bool) (result []*parsedLine, failure error) {
	defer func() { p.finish(failure) }()
	cleanup, err := p.applyDeadline(ctx, p.account.EffectiveTimeout())
	if err != nil {
		return nil, err
	}
	defer cleanup()

	tag, err := p.writeCommandLocked(ctx, command, tokens, redactArgs)
	if err != nil {
		return nil, err
	}

	var untagged []*parsedLine
	for lines := 0; lines < p.limits.MaxResponseLines; lines++ {
		pl, err := p.wr.readResponseLine(parseTokens)
		if err != nil {
			if allowBye && errors.Is(err, io.EOF) {
				return untagged, nil
			}
			return untagged, err
		}
		if ctx != nil && pl.status == "OK" && (pl.isUntag || pl.tag == tag) {
			if a, ok := ctx.Value(assignmentKey{}).(*assignment); ok {
				a.record(command, pl.code)
			}
		}
		if pl.isUntag {
			if command == "LOGIN" {
				p.extractCapabilitiesFromCode(pl.raw)
			}
			if pl.isStatus && pl.status == "BYE" && !allowBye {
				return untagged, &ServerError{Command: command, Status: "BYE", Code: pl.code, Message: pl.text}
			}
			if pl.code != "" {
				p.extractCapabilitiesFromCode(pl.code)
			}
			untagged = append(untagged, pl)
			continue
		}
		if !pl.isTagged || pl.tag != tag {
			return untagged, ErrResponse
		}
		if pl.isTagged && pl.tag == tag {
			if pl.code != "" {
				p.extractCapabilitiesFromCode(pl.code)
			}
			if pl.status == "OK" {
				return untagged, nil
			}
			return untagged, &ServerError{
				Command: command,
				Status:  pl.status,
				Code:    pl.code,
				Message: pl.text,
			}
		}
	}
	return untagged, fmt.Errorf("%w: exceeded %d lines for %s", ErrResponseLimitExceeded, p.limits.MaxResponseLines, command)
}

func (p *Protocol) extractCapabilitiesFromCode(code string) {
	fields := strings.Fields(code)
	if len(fields) > 1 && strings.EqualFold(fields[0], "CAPABILITY") {
		p.capabilities = append([]string(nil), fields[1:]...)
		p.authenticatedCaps = true
	}
}

// Login authenticates with IMAP LOGIN. Refuses plaintext connections unless
// SecurityOptions.UnsafeAllowPlaintextLogin is explicitly enabled.
func (p *Protocol) Login(ctx context.Context, username, password string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.encrypted && !p.security.UnsafeAllowPlaintextLogin {
		return ErrPlaintextLoginDisallowed
	}
	userTok, err := EncodeString(username)
	if err != nil {
		return fmt.Errorf("%w: username: %w", ErrAuthFailed, err)
	}
	passTok, err := EncodeString(password)
	if err != nil {
		return fmt.Errorf("%w: password: %w", ErrAuthFailed, err)
	}
	p.capabilities = nil
	p.authenticatedCaps = false
	if _, err := p.roundTripLocked(ctx, "LOGIN", []wireToken{userTok, passTok}, false, true, false); err != nil {
		return authError(err)
	}
	return nil
}

// AuthenticateXOAuth2 authenticates using SASL AUTHENTICATE XOAUTH2.
// Refuses plaintext connections unless SecurityOptions.UnsafeAllowPlaintextLogin is enabled.
func (p *Protocol) AuthenticateXOAuth2(ctx context.Context, username, token string) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.encrypted && !p.security.UnsafeAllowPlaintextLogin {
		return ErrPlaintextLoginDisallowed
	}
	if strings.ContainsAny(username, "\r\n\x00\x01") {
		return fmt.Errorf("%w: invalid control byte in XOAUTH2 username", ErrCommandInjection)
	}
	if strings.ContainsAny(token, "\r\n\x00\x01") {
		return fmt.Errorf("%w: invalid control byte in XOAUTH2 token", ErrCommandInjection)
	}
	payload := base64.StdEncoding.EncodeToString([]byte("user=" + username + "\x01auth=Bearer " + token + "\x01\x01"))

	cleanup, err := p.applyDeadline(ctx, p.account.EffectiveTimeout())
	if err != nil {
		return authError(err)
	}
	defer cleanup()

	completed := false
	defer func() {
		if !completed {
			p.closeLocked()
		}
	}()
	p.capabilities = nil
	p.authenticatedCaps = false
	tag, err := p.writeCommandLocked(ctx, "AUTHENTICATE", []wireToken{{raw: "XOAUTH2"}, {raw: payload}}, true)
	if err != nil {
		return authError(err)
	}

	for lines := 0; lines < 16; lines++ {
		pl, err := p.wr.readResponseLine(false)
		if err != nil {
			return authError(err)
		}
		p.extractCapabilitiesFromCode(pl.code)
		if pl.isUntag {
			p.extractCapabilitiesFromCode(pl.raw)
		}
		if pl.isCont {
			// Acknowledge XOAUTH2 error challenge with an empty line per RFC 7628 / Google XOAUTH2 spec.
			if _, err := p.bw.WriteString("\r\n"); err != nil {
				return authError(err)
			}
			if err := p.bw.Flush(); err != nil {
				return authError(err)
			}
			continue
		}
		if pl.isTagged {
			if pl.tag != tag {
				return ErrAuthFailed
			}
			completed = pl.status == "OK" || pl.status == "NO" || pl.status == "BAD"
			if pl.status == "OK" {
				return nil
			}
			return ErrAuthFailed
		}
	}
	return fmt.Errorf("%w: excessive SASL challenges", ErrAuthFailed)
}

// Logout sends LOGOUT and closes the connection.
func (p *Protocol) Logout(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.conn == nil || p.closed {
		return nil
	}
	_, err := p.roundTripLocked(ctx, "LOGOUT", nil, false, false, true)
	closeErr := p.closeLocked()
	if err != nil {
		return err
	}
	return closeErr
}

// Noop sends NOOP.
func (p *Protocol) Noop(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, err := p.roundTripLocked(ctx, "NOOP", nil, false, false, false)
	return err
}

// Capabilities queries CAPABILITY and returns the server's advertised capabilities.
func (p *Protocol) Capabilities(ctx context.Context) ([]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.capabilitiesLocked(ctx)
}

func (p *Protocol) capabilitiesLocked(ctx context.Context) ([]string, error) {
	untagged, err := p.roundTripLocked(ctx, "CAPABILITY", nil, true, false, false)
	if err != nil {
		return nil, err
	}
	p.authenticatedCaps = true
	var caps []string
	for _, pl := range untagged {
		if len(pl.tokens) > 0 && pl.tokens[0].isAtom("CAPABILITY") {
			for _, tok := range pl.tokens[1:] {
				if s, ok := tok.asString(); ok {
					caps = append(caps, s)
				}
			}
		}
	}
	if len(caps) > 0 {
		p.capabilities = append([]string(nil), caps...)
	}
	return append([]string(nil), p.capabilities...), nil
}

// Select selects a mailbox for read-write access.
func (p *Protocol) Select(ctx context.Context, mailbox string) (*SelectStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.uidCache = make(map[uint32]uint32)
	return p.selectOrExamineLocked(ctx, "SELECT", mailbox)
}

// Examine opens a mailbox in read-only mode.
func (p *Protocol) Examine(ctx context.Context, mailbox string) (*SelectStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.selectOrExamineLocked(ctx, "EXAMINE", mailbox)
}

func (p *Protocol) selectOrExamineLocked(ctx context.Context, cmd, mailbox string) (*SelectStatus, error) {
	p.selected = ""
	p.validity = 0
	p.uidCache = make(map[uint32]uint32)
	tok, err := EncodeString(mailbox)
	if err != nil {
		return nil, err
	}
	untagged, err := p.roundTripLocked(ctx, cmd, []wireToken{tok}, true, false, false)
	if err != nil {
		return nil, err
	}
	if cmd == "SELECT" {
		p.selected = mailbox
	}
	st := &SelectStatus{ReadOnly: cmd == "EXAMINE"}
	for _, pl := range untagged {
		if len(pl.tokens) >= 2 {
			if pl.tokens[0].isAtom("FLAGS") && pl.tokens[1].kind == nodeList {
				for _, f := range pl.tokens[1].list {
					if s, ok := f.asString(); ok {
						st.Flags = append(st.Flags, s)
					}
				}
				continue
			}
			if n, ok := pl.tokens[0].asInt64(); ok {
				if pl.tokens[1].isAtom("EXISTS") {
					st.Exists = int(n)
				} else if pl.tokens[1].isAtom("RECENT") {
					st.Recent = int(n)
				}
			}
		}
		if pl.code != "" {
			fields := strings.Fields(pl.code)
			if len(fields) >= 2 {
				switch strings.ToUpper(fields[0]) {
				case "UIDVALIDITY":
					if v, err := strconv.ParseUint(fields[1], 10, 32); err == nil {
						st.UIDValidity = uint32(v)
					}
				case "UIDNEXT":
					if v, err := strconv.ParseUint(fields[1], 10, 32); err == nil {
						st.UIDNext = uint32(v)
					}
				case "UNSEEN":
					if v, err := strconv.Atoi(fields[1]); err == nil {
						st.Unseen = v
					}
				}
			} else if len(fields) == 1 {
				switch strings.ToUpper(fields[0]) {
				case "READ-ONLY":
					st.ReadOnly = true
				case "READ-WRITE":
					st.ReadOnly = false
				}
			}
			if strings.HasPrefix(strings.ToUpper(pl.code), "PERMANENTFLAGS") {
				if start := strings.IndexByte(pl.code, '('); start >= 0 {
					if end := strings.IndexByte(pl.code[start+1:], ')'); end >= 0 {
						st.PermanentFlags = strings.Fields(pl.code[start+1 : start+1+end])
					}
				}
			}
		}
	}
	if cmd == "SELECT" {
		p.validity = st.UIDValidity
	}
	return st, nil
}

// Status queries RFC 3501 STATUS counters for mailbox.
func (p *Protocol) Status(ctx context.Context, mailbox string, items []string) (*FolderStatus, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if len(items) == 0 {
		items = []string{"MESSAGES", "UNSEEN", "RECENT", "UIDNEXT", "UIDVALIDITY"}
	}
	validated := make([]string, len(items))
	for i, it := range items {
		upper := strings.ToUpper(strings.TrimSpace(it))
		if err := ValidateAtom(upper); err != nil {
			return nil, err
		}
		validated[i] = upper
	}
	mbTok, err := EncodeString(mailbox)
	if err != nil {
		return nil, err
	}
	listTok := wireToken{raw: "(" + strings.Join(validated, " ") + ")"}
	untagged, err := p.roundTripLocked(ctx, "STATUS", []wireToken{mbTok, listTok}, true, false, false)
	if err != nil {
		return nil, err
	}
	st := &FolderStatus{}
	found := false
	for _, pl := range untagged {
		if len(pl.tokens) >= 3 && pl.tokens[0].isAtom("STATUS") && pl.tokens[2].kind == nodeList {
			found = true
			list := pl.tokens[2].list
			for i := 0; i+1 < len(list); i += 2 {
				k, okK := list[i].asString()
				v, okV := list[i+1].asInt64()
				if !okK || !okV {
					continue
				}
				switch strings.ToUpper(k) {
				case "MESSAGES":
					st.Messages = int(v)
				case "RECENT":
					st.Recent = int(v)
				case "UNSEEN":
					st.Unseen = int(v)
				case "UIDNEXT":
					st.UIDNext = uint32(v)
				case "UIDVALIDITY":
					st.UIDValidity = uint32(v)
				}
			}
		}
	}
	if !found {
		return nil, fmt.Errorf("%w: STATUS response missing mailbox counters", ErrResponse)
	}
	return st, nil
}

// List executes IMAP LIST reference pattern.
func (p *Protocol) List(ctx context.Context, reference, pattern string) ([]ListEntry, error) {
	return p.listCmd(ctx, "LIST", reference, pattern)
}

// Lsub executes IMAP LSUB reference pattern.
func (p *Protocol) Lsub(ctx context.Context, reference, pattern string) ([]ListEntry, error) {
	return p.listCmd(ctx, "LSUB", reference, pattern)
}

func (p *Protocol) listCmd(ctx context.Context, cmd, reference, pattern string) ([]ListEntry, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	refTok, err := EncodeString(reference)
	if err != nil {
		return nil, err
	}
	patTok, err := EncodeString(pattern)
	if err != nil {
		return nil, err
	}
	untagged, err := p.roundTripLocked(ctx, cmd, []wireToken{refTok, patTok}, true, false, false)
	if err != nil {
		return nil, err
	}
	var entries []ListEntry
	for _, pl := range untagged {
		if len(pl.tokens) < 4 || !pl.tokens[0].isAtom(cmd) {
			continue
		}
		var attrs []string
		if pl.tokens[1].kind == nodeList {
			for _, a := range pl.tokens[1].list {
				if s, ok := a.asString(); ok {
					attrs = append(attrs, s)
				}
			}
		}
		delim, _ := pl.tokens[2].asString()
		name, ok := pl.tokens[3].asString()
		if !ok {
			continue
		}
		entries = append(entries, ListEntry{
			Name:       name,
			Delimiter:  delim,
			Attributes: attrs,
		})
	}
	return entries, nil
}

// CreateFolder sends CREATE <mailbox>.
func (p *Protocol) CreateFolder(ctx context.Context, mailbox string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	tok, err := EncodeString(mailbox)
	if err != nil {
		return err
	}
	_, err = p.roundTripLocked(ctx, "CREATE", []wireToken{tok}, false, false, false)
	return err
}

// DeleteFolder sends DELETE <mailbox>.
func (p *Protocol) DeleteFolder(ctx context.Context, mailbox string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	tok, err := EncodeString(mailbox)
	if err != nil {
		return err
	}
	_, err = p.roundTripLocked(ctx, "DELETE", []wireToken{tok}, false, false, false)
	return err
}

// RenameFolder sends RENAME <oldName> <newName>.
func (p *Protocol) RenameFolder(ctx context.Context, oldName, newName string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	oldTok, err := EncodeString(oldName)
	if err != nil {
		return err
	}
	newTok, err := EncodeString(newName)
	if err != nil {
		return err
	}
	_, err = p.roundTripLocked(ctx, "RENAME", []wireToken{oldTok, newTok}, false, false, false)
	return err
}

// SubscribeFolder sends SUBSCRIBE <mailbox>.
func (p *Protocol) SubscribeFolder(ctx context.Context, mailbox string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	tok, err := EncodeString(mailbox)
	if err != nil {
		return err
	}
	_, err = p.roundTripLocked(ctx, "SUBSCRIBE", []wireToken{tok}, false, false, false)
	return err
}

// UnsubscribeFolder sends UNSUBSCRIBE <mailbox>.
func (p *Protocol) UnsubscribeFolder(ctx context.Context, mailbox string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	tok, err := EncodeString(mailbox)
	if err != nil {
		return err
	}
	_, err = p.roundTripLocked(ctx, "UNSUBSCRIBE", []wireToken{tok}, false, false, false)
	return err
}

// Expunge sends EXPUNGE and clears the UID cache.
func (p *Protocol) Expunge(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.uidCache = make(map[uint32]uint32)
	_, err := p.roundTripLocked(ctx, "EXPUNGE", nil, false, false, false)
	return err
}

// Append appends a raw RFC 5322 message to mailbox using an IMAP literal.
func (p *Protocol) Append(ctx context.Context, mailbox string, rawMessage []byte, flags []string, internalDate *time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if int64(len(rawMessage)) > p.limits.MaxLiteralBytes {
		return fmt.Errorf("%w: append payload %d exceeds limit %d", ErrLiteralLimitExceeded, len(rawMessage), p.limits.MaxLiteralBytes)
	}
	mbTok, err := EncodeString(mailbox)
	if err != nil {
		return err
	}
	tokens := []wireToken{mbTok}
	if len(flags) > 0 {
		cleanFlags := make([]string, len(flags))
		for i, f := range flags {
			if err := ValidateFlag(f); err != nil {
				return err
			}
			cleanFlags[i] = f
		}
		tokens = append(tokens, wireToken{raw: "(" + strings.Join(cleanFlags, " ") + ")"})
	}
	if internalDate != nil {
		dateTok, err := EncodeString(internalDate.Format("02-Jan-2006 15:04:05 -0700"))
		if err != nil {
			return err
		}
		tokens = append(tokens, dateTok)
	}
	litTok, err := EncodeLiteral(rawMessage)
	if err != nil {
		return err
	}
	tokens = append(tokens, litTok)
	_, err = p.roundTripLocked(ctx, "APPEND", tokens, false, false, false)
	return err
}

// Search executes SEARCH (or UID SEARCH) with pre-encoded wire tokens and returns matching IDs.
func (p *Protocol) Search(ctx context.Context, criteria []wireToken, seq SequenceType) ([]uint32, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	cmd := "SEARCH"
	if seq == STUID {
		cmd = "UID SEARCH"
	}
	if len(criteria) == 0 {
		criteria = []wireToken{{raw: "ALL"}}
	}
	untagged, err := p.roundTripLocked(ctx, cmd, criteria, true, false, false)
	if err != nil {
		return nil, err
	}
	var ids []uint32
	for _, pl := range untagged {
		ids = append(ids, pl.ids...)
		if len(pl.tokens) > 0 && pl.tokens[0].isAtom("SEARCH") {
			for _, tok := range pl.tokens[1:] {
				if id, ok := tok.asUint32(); ok {
					ids = append(ids, id)
				}
			}
		}
	}
	return ids, nil
}

// FetchItemResult holds parsed data items for a single fetched message.
type FetchItemResult struct {
	origin        messageOrigin
	SeqNum        uint32
	UID           uint32
	Flags         []string
	Size          int64
	InternalDate  string
	Header        []byte
	Body          []byte
	BodyStructure *BodyStructure
	Extensions    map[string]string
}

// Fetch executes FETCH or UID FETCH for sequenceSet and items, returning keyed results.
func (p *Protocol) Fetch(ctx context.Context, sequenceSet string, items []string, seq SequenceType) ([]FetchItemResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.fetchLocked(ctx, sequenceSet, items, seq)
}

func (p *Protocol) fetchLocked(ctx context.Context, sequenceSet string, items []string, seq SequenceType) ([]FetchItemResult, error) {
	if err := ValidateSequenceSet(sequenceSet); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, fmt.Errorf("%w: empty fetch item list", ErrBadRequest)
	}
	cleanItems := make([]string, len(items))
	for i, it := range items {
		if err := ValidateFetchItem(it); err != nil {
			return nil, err
		}
		cleanItems[i] = it
	}

	cmd := "FETCH"
	if seq == STUID {
		cmd = "UID FETCH"
	}
	tokens := []wireToken{
		{raw: sequenceSet},
		{raw: "(" + strings.Join(cleanItems, " ") + ")"},
	}
	untagged, err := p.roundTripLocked(ctx, cmd, tokens, true, false, false)
	if err != nil {
		return nil, err
	}

	positions := make(map[uint32]int)
	var results []FetchItemResult
	for _, pl := range untagged {
		if len(pl.tokens) < 3 || !pl.tokens[1].isAtom("FETCH") || pl.tokens[2].kind != nodeList {
			continue
		}
		seqNum, ok := pl.tokens[0].asUint32()
		if !ok {
			continue
		}
		res := FetchItemResult{
			SeqNum:     seqNum,
			Extensions: make(map[string]string),
		}
		list := pl.tokens[2].list
		for i := 0; i+1 < len(list); i += 2 {
			k, okK := list[i].asString()
			if !okK {
				continue
			}
			val := list[i+1]
			upper := strings.ToUpper(k)
			switch {
			case upper == "UID":
				if u, ok := val.asUint32(); ok {
					res.UID = u
				}
			case upper == "FLAGS":
				if val.kind == nodeList {
					res.Flags = []string{}
					for _, fn := range val.list {
						if fs, ok := fn.asString(); ok {
							res.Flags = append(res.Flags, fs)
						}
					}
				}
			case upper == "RFC822.SIZE":
				if sz, ok := val.asInt64(); ok {
					res.Size = sz
				}
			case upper == "INTERNALDATE":
				if ds, ok := val.asString(); ok {
					res.InternalDate = ds
				}
			case upper == "RFC822.HEADER" || upper == "BODY[HEADER]" || upper == "BODY.PEEK[HEADER]":
				if s, ok := val.asString(); ok {
					res.Header = []byte(s)
				}
			case upper == "RFC822.TEXT" || upper == "BODY[TEXT]" || upper == "BODY.PEEK[TEXT]" || upper == "RFC822" || upper == "BODY[]" || upper == "BODY.PEEK[]":
				if s, ok := val.asString(); ok {
					res.Body = []byte(s)
				}
			case upper == "BODYSTRUCTURE" || upper == "BODY":
				bs, err := decodeBodyStructureNode(val, "", 0, p.limits.MaxBodyStructureDepth)
				if err != nil {
					return nil, err
				}
				res.BodyStructure = bs
			default:
				if strings.HasPrefix(upper, "BODY[") {
					if s, ok := val.asString(); ok {
						res.Body = []byte(s)
					}
				} else {
					res.Extensions[k] = flattenNode(val)
				}
			}
		}
		if res.UID != 0 && p.uidCacheOn {
			p.uidCache[res.SeqNum] = res.UID
		}
		res.origin = messageOrigin{p.selected, p.prefix, p.validity, res.UID, res.SeqNum, seq}
		key := res.SeqNum
		if seq == STUID {
			if res.UID == 0 {
				continue
			}
			key = res.UID
		}
		if idx, ok := positions[key]; ok {
			prev := results[idx]
			if res.Header == nil {
				res.Header = prev.Header
			}
			if res.Body == nil {
				res.Body = prev.Body
			}
			if res.Flags == nil {
				res.Flags = prev.Flags
			}
			if res.Size == 0 {
				res.Size = prev.Size
			}
			if res.InternalDate == "" {
				res.InternalDate = prev.InternalDate
			}
			if res.UID == 0 {
				res.UID = prev.UID
			}
			if res.BodyStructure == nil {
				res.BodyStructure = prev.BodyStructure
			}
			for k, v := range prev.Extensions {
				if _, exists := res.Extensions[k]; !exists {
					res.Extensions[k] = v
				}
			}
			results[idx] = res
		} else {
			positions[key] = len(results)
			results = append(results, res)
		}
	}
	return results, nil
}

// StreamFetchItem fetches a single literal item (such as "BODY.PEEK[TEXT]" or "BODY.PEEK[2]")
// for a single message and streams its payload directly into dst without buffering the whole
// body in memory. Discard any partial output on error. maxBytes caps the streamed bytes (bounded by Limits.MaxLiteralBytes).
func (p *Protocol) StreamFetchItem(ctx context.Context, id uint32, item string, seq SequenceType, maxBytes int64, dst io.Writer) (count int64, failure error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer func() { p.finish(failure) }()

	if id == 0 {
		return 0, fmt.Errorf("%w: message id must be positive", ErrMessageNotFound)
	}
	if err := ValidateFetchItem(item); err != nil {
		return 0, err
	}
	if dst == nil {
		return 0, fmt.Errorf("%w: destination writer is nil", ErrInvalidConfig)
	}

	cleanup, err := p.applyDeadline(ctx, p.account.EffectiveTimeout())
	if err != nil {
		return 0, err
	}
	defer cleanup()

	cmd := "FETCH"
	if seq == STUID {
		cmd = "UID FETCH"
	}
	tag, err := p.writeCommandLocked(ctx, cmd, []wireToken{
		{raw: strconv.FormatUint(uint64(id), 10)},
		{raw: "(" + item + ")"},
	}, false)
	if err != nil {
		return 0, err
	}

	// A UID may follow the literal. Check the completed FETCH envelope
	// before reporting success, and never write a second payload.
	wr := p.wr
	found, streamed := false, false
	wr.streamLiteral = func(n int64) error {
		if found || streamed {
			return ErrResponse
		}
		streamed = true
		var err error
		count, err = wr.streamLiteralTo(n, maxBytes, dst)
		return err
	}
	defer func() { wr.streamLiteral = nil }()
	want := strings.Replace(strings.ToUpper(item), "BODY.PEEK[", "BODY[", 1)
	for {
		streamed = false
		pl, err := wr.readResponseLine(true)
		if err != nil {
			p.closeLocked()
			return count, err
		}
		if pl.isTagged {
			if pl.tag != tag {
				return count, ErrResponse
			}
			if pl.status != "OK" {
				return count, &ServerError{Command: cmd, Status: pl.status, Code: pl.code, Message: pl.text}
			}
			if !found {
				return count, ErrMessageNotFound
			}
			return count, nil
		}
		if !pl.isUntag || pl.status == "BYE" {
			return count, ErrResponse
		}
		if len(pl.tokens) < 3 || !pl.tokens[1].isAtom("FETCH") || pl.tokens[2].kind != nodeList {
			if streamed {
				return count, ErrResponse
			}
			continue
		}
		number, _ := pl.tokens[0].asUint32()
		if seq == STUID {
			number = 0
		}
		fields := pl.tokens[2].list
		var value string
		present := false
		for i := 0; i+1 < len(fields); i += 2 {
			key, _ := fields[i].asString()
			key = strings.Replace(strings.ToUpper(key), "BODY.PEEK[", "BODY[", 1)
			if key == "UID" && seq == STUID {
				number, _ = fields[i+1].asUint32()
			}
			if key == want {
				value, present = fields[i+1].asString()
			}
		}
		if !present && !streamed {
			continue
		}
		if !present || found || number != id {
			return count, ErrResponse
		}
		if !streamed {
			if maxBytes > 0 && int64(len(value)) > maxBytes {
				return count, ErrLiteralLimitExceeded
			}
			n, err := io.WriteString(dst, value)
			count = int64(n)
			if err != nil {
				p.closeLocked()
				return count, err
			}
			if n != len(value) {
				return count, io.ErrShortWrite
			}
		}
		found = true
	}
}

// GetUIDMap returns the msgn -> uid map for the currently selected mailbox (using the cache when enabled).
func (p *Protocol) GetUIDMap(ctx context.Context) (map[uint32]uint32, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.getUIDMapLocked(ctx)
}

func (p *Protocol) getUIDMapLocked(ctx context.Context) (map[uint32]uint32, error) {
	if p.uidCacheOn && len(p.uidCache) > 0 {
		out := make(map[uint32]uint32, len(p.uidCache))
		for k, v := range p.uidCache {
			out[k] = v
		}
		return out, nil
	}
	res, err := p.fetchLocked(ctx, "1:*", []string{"UID"}, STMsgn)
	if err != nil {
		// Empty mailbox returns NO/empty on some servers.
		var se *ServerError
		if errors.As(err, &se) {
			return map[uint32]uint32{}, nil
		}
		return nil, err
	}
	out := make(map[uint32]uint32, len(res))
	for _, item := range res {
		if item.SeqNum != 0 && item.UID != 0 {
			out[item.SeqNum] = item.UID
		}
	}
	if p.uidCacheOn {
		p.uidCache = out
	}
	cp := make(map[uint32]uint32, len(out))
	for k, v := range out {
		cp[k] = v
	}
	return cp, nil
}

// GetUID resolves a message sequence number to its UID.
func (p *Protocol) GetUID(ctx context.Context, msgn uint32) (uint32, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, err := p.getUIDMapLocked(ctx)
	if err != nil {
		return 0, err
	}
	if uid, ok := m[msgn]; ok {
		return uid, nil
	}
	if p.uidCacheOn && len(p.uidCache) > 0 {
		p.uidCache = make(map[uint32]uint32)
		m, err = p.getUIDMapLocked(ctx)
		if err != nil {
			return 0, err
		}
		if uid, ok := m[msgn]; ok {
			return uid, nil
		}
	}
	return 0, fmt.Errorf("%w: msgn %d", ErrMessageNotFound, msgn)
}

// GetMessageNumber resolves a UID to its 1-based sequence number.
func (p *Protocol) GetMessageNumber(ctx context.Context, uid uint32) (uint32, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, err := p.getUIDMapLocked(ctx)
	if err != nil {
		return 0, err
	}
	for msgn, u := range m {
		if u == uid {
			return msgn, nil
		}
	}
	if p.uidCacheOn && len(p.uidCache) > 0 {
		p.uidCache = make(map[uint32]uint32)
		m, err = p.getUIDMapLocked(ctx)
		if err != nil {
			return 0, err
		}
		for msgn, u := range m {
			if u == uid {
				return msgn, nil
			}
		}
	}
	return 0, fmt.Errorf("%w: uid %d", ErrMessageNotFound, uid)
}

// Store adds ("+"), removes ("-"), or replaces ("") flags on sequenceSet.
func (p *Protocol) Store(ctx context.Context, sequenceSet string, flags []string, mode string, silent bool, seq SequenceType) (map[uint32][]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.storeLocked(ctx, sequenceSet, flags, mode, silent, seq)
}

func (p *Protocol) storeLocked(ctx context.Context, sequenceSet string, flags []string, mode string, silent bool, seq SequenceType) (map[uint32][]string, error) {
	if err := ValidateSequenceSet(sequenceSet); err != nil {
		return nil, err
	}
	cleanFlags := make([]string, len(flags))
	for i, f := range flags {
		if err := ValidateFlag(f); err != nil {
			return nil, err
		}
		cleanFlags[i] = f
	}
	var item string
	switch mode {
	case "+":
		item = "+FLAGS"
	case "-":
		item = "-FLAGS"
	case "":
		item = "FLAGS"
	default:
		return nil, fmt.Errorf("%w: invalid STORE mode %q", ErrBadRequest, mode)
	}
	if silent {
		item += ".SILENT"
	}
	cmd := "STORE"
	if seq == STUID {
		cmd = "UID STORE"
	}
	tokens := []wireToken{
		{raw: sequenceSet},
		{raw: item},
		{raw: "(" + strings.Join(cleanFlags, " ") + ")"},
	}
	untagged, err := p.roundTripLocked(ctx, cmd, tokens, !silent, false, false)
	if err != nil {
		return nil, err
	}
	if silent {
		return nil, nil
	}
	out := make(map[uint32][]string)
	for _, pl := range untagged {
		if len(pl.tokens) < 3 || !pl.tokens[1].isAtom("FETCH") || pl.tokens[2].kind != nodeList {
			continue
		}
		id, ok := pl.tokens[0].asUint32()
		if !ok {
			continue
		}
		list := pl.tokens[2].list
		for i := 0; i+1 < len(list); i += 2 {
			if list[i].isAtom("FLAGS") && list[i+1].kind == nodeList {
				var fs []string
				for _, fn := range list[i+1].list {
					if s, ok := fn.asString(); ok {
						fs = append(fs, s)
					}
				}
				out[id] = fs
			}
		}
	}
	return out, nil
}

// Copy copies messages in sequenceSet to destMailbox.
func (p *Protocol) Copy(ctx context.Context, sequenceSet, destMailbox string, seq SequenceType) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.copyLocked(ctx, sequenceSet, destMailbox, seq)
}

// CopyMany copies the given message IDs to destMailbox (PHP equivalent: ImapProtocol::copyManyMessages()).
func (p *Protocol) CopyMany(ctx context.Context, ids []uint32, destMailbox string, seq SequenceType) error {
	if len(ids) == 0 {
		return nil
	}
	return p.Copy(ctx, joinUint32Set(ids), destMailbox, seq)
}

// MoveMany moves the given message IDs to destMailbox with RFC 4315 fallback
// (PHP equivalent: ImapProtocol::moveManyMessages()).
func (p *Protocol) MoveMany(ctx context.Context, ids []uint32, destMailbox string, seq SequenceType) error {
	if len(ids) == 0 {
		return nil
	}
	return p.Move(ctx, joinUint32Set(ids), destMailbox, seq)
}

func joinUint32Set(ids []uint32) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.FormatUint(uint64(id), 10)
	}
	return strings.Join(parts, ",")
}

func (p *Protocol) copyLocked(ctx context.Context, sequenceSet, destMailbox string, seq SequenceType) error {
	if err := ValidateSequenceSet(sequenceSet); err != nil {
		return err
	}
	destTok, err := EncodeString(destMailbox)
	if err != nil {
		return err
	}
	cmd := "COPY"
	if seq == STUID {
		cmd = "UID COPY"
	}
	_, err = p.roundTripLocked(ctx, cmd, []wireToken{{raw: sequenceSet}, destTok}, false, false, false)
	return err
}

// Move moves messages in sequenceSet to destMailbox using RFC 6851 MOVE, falling back
// to COPY and STORE +FLAGS.SILENT (\Deleted). UID moves use UID EXPUNGE with UIDPLUS.
func (p *Protocol) Move(ctx context.Context, sequenceSet, destMailbox string, seq SequenceType) error {
	_, err := p.moveResult(ctx, sequenceSet, destMailbox, seq)
	return err
}
func (p *Protocol) moveResult(ctx context.Context, sequenceSet, destMailbox string, seq SequenceType) (Removal, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if err := ValidateSequenceSet(sequenceSet); err != nil {
		return "", err
	}
	destTok, err := EncodeString(destMailbox)
	if err != nil {
		return "", err
	}
	cmd := "MOVE"
	if seq == STUID {
		cmd = "UID MOVE"
	}
	_, err = p.roundTripLocked(ctx, cmd, []wireToken{{raw: sequenceSet}, destTok}, false, false, false)
	if err == nil {
		p.uidCache = make(map[uint32]uint32)
		return Removed, nil
	}
	var se *ServerError
	if !errors.As(err, &se) || (se.Status != "BAD" && se.Status != "NO") {
		return "", err
	}
	// RFC 4315 fallback when MOVE is unsupported.
	if err := p.copyLocked(ctx, sequenceSet, destMailbox, seq); err != nil {
		return "", err
	}
	if _, err := p.storeLocked(ctx, sequenceSet, []string{`\Deleted`}, "+", true, seq); err != nil {
		return "", err
	}
	p.uidCache = make(map[uint32]uint32)
	if seq == STUID {
		return p.expungeUIDLocked(ctx, sequenceSet)
	}
	return Flagged, nil
}

// ID exchanges RFC 2971 client/server identification key-value pairs.
func (p *Protocol) ID(ctx context.Context, params map[string]string) (map[string]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	var tokens []wireToken
	if len(params) == 0 {
		tokens = []wireToken{{raw: "NIL"}}
	} else {
		var parts []string
		for k, v := range params {
			kt, err := EncodeString(k)
			if err != nil {
				return nil, err
			}
			vt, err := EncodeString(v)
			if err != nil {
				return nil, err
			}
			if kt.literal || vt.literal {
				return nil, fmt.Errorf("%w: RFC 2971 ID keys and values must be printable ASCII", ErrCommandInjection)
			}
			parts = append(parts, kt.raw, vt.raw)
		}
		tokens = []wireToken{{raw: "(" + strings.Join(parts, " ") + ")"}}
	}
	untagged, err := p.roundTripLocked(ctx, "ID", tokens, true, false, false)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string)
	for _, pl := range untagged {
		if len(pl.tokens) >= 2 && pl.tokens[0].isAtom("ID") && pl.tokens[1].kind == nodeList {
			list := pl.tokens[1].list
			for i := 0; i+1 < len(list); i += 2 {
				if k, ok := list[i].asString(); ok {
					v, _ := list[i+1].asString()
					out[k] = v
				}
			}
		}
	}
	return out, nil
}

// GetQuota queries RFC 2087 GETQUOTA for quotaRoot (encoded safely as an IMAP string).
func (p *Protocol) GetQuota(ctx context.Context, quotaRoot string) (*Quota, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	tok, err := EncodeString(quotaRoot)
	if err != nil {
		return nil, err
	}
	untagged, err := p.roundTripLocked(ctx, "GETQUOTA", []wireToken{tok}, true, false, false)
	if err != nil {
		return nil, err
	}
	return parseQuotaResponses(untagged), nil
}

// GetQuotaRoot queries RFC 2087 GETQUOTAROOT for mailbox.
func (p *Protocol) GetQuotaRoot(ctx context.Context, mailbox string) (*Quota, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if mailbox == "" {
		mailbox = "INBOX"
	}
	tok, err := EncodeString(mailbox)
	if err != nil {
		return nil, err
	}
	untagged, err := p.roundTripLocked(ctx, "GETQUOTAROOT", []wireToken{tok}, true, false, false)
	if err != nil {
		return nil, err
	}
	return parseQuotaResponses(untagged), nil
}

func parseQuotaResponses(untagged []*parsedLine) *Quota {
	q := &Quota{}
	for _, pl := range untagged {
		if len(pl.tokens) >= 3 && pl.tokens[0].isAtom("QUOTA") {
			if root, ok := pl.tokens[1].asString(); ok {
				q.Root = root
			}
			if pl.tokens[2].kind == nodeList {
				list := pl.tokens[2].list
				for i := 0; i+2 < len(list); i += 3 {
					name, _ := list[i].asString()
					usage, _ := list[i+1].asInt64()
					limit, _ := list[i+2].asInt64()
					q.Resources = append(q.Resources, QuotaResource{
						Name:  name,
						Usage: usage,
						Limit: limit,
					})
				}
			}
		}
	}
	return q
}

// Idle enters RFC 2177 IDLE mode until timeout expires, ctx is canceled, callback returns
// false or an error, or the server closes the connection. On exit, DONE is sent and the
// tagged completion response is drained cleanly.
func (p *Protocol) Idle(ctx context.Context, timeout time.Duration, onEvent func(IdleEvent) (bool, error)) (failure error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	defer func() { p.finish(failure) }()

	if ctx == nil {
		ctx = context.Background()
	}
	if p.conn == nil || p.closed {
		return ErrClosed
	}

	if timeout <= 0 {
		timeout = p.limits.DefaultIdleTimeout
	}
	if timeout > p.limits.MaxIdleTimeout {
		timeout = p.limits.MaxIdleTimeout
	}

	// Start IDLE with command timeout.
	startCleanup, err := p.applyDeadline(ctx, p.account.EffectiveTimeout())
	if err != nil {
		return err
	}
	tag, err := p.writeCommandLocked(ctx, "IDLE", nil, false)
	if err != nil {
		startCleanup()
		return err
	}
	// Deliver interleaved updates once IDLE is acknowledged.
	var pending []*parsedLine
	for {
		pl, err := p.wr.readResponseLine(false)
		if err != nil {
			startCleanup()
			return err
		}
		if pl.isCont {
			break
		}
		if pl.isUntag {
			pending = append(pending, pl)
		}
		if pl.isTagged {
			if pl.tag != tag {
				startCleanup()
				return ErrResponse
			}
			startCleanup()
			return &ServerError{Command: "IDLE", Status: pl.status, Code: pl.code, Message: pl.text}
		}
	}
	startCleanup()

	// Wait for untagged notifications bounded by timeout and ctx.
	idleCtx, cancelIdle := context.WithTimeout(ctx, timeout)
	defer cancelIdle()

	cleanup, err := p.applyDeadline(idleCtx, timeout)
	if err != nil {
		return err
	}
	var loopErr error
	timedOut := false
	for {
		var pl *parsedLine
		if len(pending) > 0 {
			pl = pending[0]
			pending = pending[1:]
		} else {
			pl, err = p.wr.readResponseLine(false)
		}
		if err != nil {
			if ctx.Err() != nil {
				loopErr = ctx.Err()
			} else if idleCtx.Err() != nil {
				timedOut = true
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				timedOut = true
			} else {
				loopErr = err
			}
			break
		}
		if pl.isTagged {
			cleanup()
			if pl.tag != tag {
				return ErrResponse
			}
			if pl.status == "OK" {
				return nil
			}
			return &ServerError{Command: "IDLE", Status: pl.status, Code: pl.code, Message: pl.text}
		}
		if pl.isUntag {
			ev := parseIdleEvent(pl)
			if ev.Kind == "BYE" {
				loopErr = &ServerError{Command: "IDLE", Status: "BYE", Code: pl.code, Message: pl.text}
				break
			}
			if onEvent != nil {
				cont, cbErr := onEvent(ev)
				if cbErr != nil {
					loopErr = cbErr
					break
				}
				if !cont {
					break
				}
			}
		}
	}
	cleanup()
	doneCleanup, err := p.applyDeadline(context.Background(), p.account.EffectiveTimeout())
	if err != nil {
		return err
	}
	defer doneCleanup()
	p.trace(">>", "DONE")
	if _, err := p.bw.WriteString("DONE\r\n"); err != nil {
		return err
	}
	if err := p.bw.Flush(); err != nil {
		return err
	}
	if loopErr != nil {
		p.closeLocked()
		return loopErr
	}
	if timedOut {
		return ErrIdleTimeout
	}
	for {
		pl, err := p.wr.readResponseLine(false)
		if err != nil {
			return err
		}
		if pl.isUntag && pl.status != "BYE" {
			continue
		}
		if !pl.isTagged || pl.tag != tag {
			return ErrResponse
		}
		if pl.status == "OK" {
			return nil
		}
		return &ServerError{Command: "IDLE", Status: pl.status, Code: pl.code, Message: pl.text}
	}
}

func parseIdleEvent(pl *parsedLine) IdleEvent {
	ev := IdleEvent{Raw: pl.raw}
	if pl.isStatus {
		ev.Kind = pl.status
		return ev
	}
	fields := strings.Fields(pl.raw)
	if len(fields) >= 2 {
		if n, err := strconv.ParseUint(fields[0], 10, 32); err == nil {
			ev.Number = uint32(n)
			ev.Kind = strings.ToUpper(fields[1])
			return ev
		}
	}
	ev.Kind = strings.ToUpper(fields[0])
	return ev
}

func authError(err error) error {
	for _, kind := range []error{context.Canceled, context.DeadlineExceeded, io.EOF, ErrClosed, ErrResponseLimitExceeded, ErrLineLimitExceeded, ErrLiteralLimitExceeded} {
		if errors.Is(err, kind) {
			return fmt.Errorf("%w: %w", ErrAuthFailed, kind)
		}
	}
	return ErrAuthFailed
}

func (p *Protocol) finish(err error) {
	if err == nil {
		return
	}
	var se *ServerError
	if errors.As(err, &se) && (se.Status == "NO" || se.Status == "BAD") {
		return
	}
	p.closeLocked()
}
func (p *Protocol) expungeUIDLocked(ctx context.Context, set string) (Removal, error) {
	if !p.authenticatedCaps {
		if _, err := p.capabilitiesLocked(ctx); err != nil {
			return "", err
		}
	}
	for _, capability := range p.capabilities {
		if strings.EqualFold(capability, "UIDPLUS") {
			_, err := p.roundTripLocked(ctx, "UID EXPUNGE", []wireToken{{raw: set}}, false, false, false)
			p.uidCache = make(map[uint32]uint32)
			if err != nil {
				return "", err
			}
			return Removed, nil
		}
	}
	return Flagged, nil
}
func (p *Protocol) mailbox() (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.selected, !p.closed && p.conn != nil
}
