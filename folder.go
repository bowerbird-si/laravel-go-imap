package imap

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Folder represents an IMAP mailbox folder (PHP equivalent: Webklex\PHPIMAP\Folder).
type Folder struct {
	// Path is the raw wire mailbox name (modified UTF-7 as returned by LIST).
	Path string
	// FullName is the UTF-8 decoded full mailbox path.
	FullName string
	// Name is the leaf mailbox name (after the last Delimiter).
	Name string
	// Delimiter is the hierarchy separator reported by the server (or Options.Delimiter fallback).
	Delimiter string
	// Children holds nested subfolders when listed hierarchically.
	Children []*Folder
	// Attributes holds raw LIST attributes (for example `\HasChildren`, `\Noselect`).
	Attributes []string

	NoInferiors bool
	NoSelect    bool
	Marked      bool
	HasChildren bool
	Referral    bool

	Status *SelectStatus

	client *Client
}

func newFolder(client *Client, wirePath, delimiter string, attrs []string) *Folder {
	if delimiter == "" {
		if client != nil && client.config.Options.Delimiter != "" {
			delimiter = client.config.Options.Delimiter
		} else {
			delimiter = "/"
		}
	}
	fullName := decodeFolderName(wirePath, delimiter)
	parts := strings.Split(fullName, delimiter)
	simpleName := parts[len(parts)-1]

	f := &Folder{
		Path:       wirePath,
		FullName:   fullName,
		Name:       simpleName,
		Delimiter:  delimiter,
		Attributes: slices.Clone(attrs),
		client:     client,
	}
	for _, attr := range attrs {
		switch strings.ToLower(attr) {
		case `\noinferiors`:
			f.NoInferiors = true
		case `\noselect`:
			f.NoSelect = true
		case `\marked`:
			f.Marked = true
		case `\referral`:
			f.Referral = true
		case `\haschildren`:
			f.HasChildren = true
		}
	}
	return f
}

func decodeFolderName(wirePath, delimiter string) string {
	if delimiter == "" {
		if decoded, err := DecodeUTF7IMAP(wirePath); err == nil {
			return decoded
		}
		return wirePath
	}
	segs := strings.Split(wirePath, delimiter)
	for i, seg := range segs {
		if decoded, err := DecodeUTF7IMAP(seg); err == nil {
			segs[i] = decoded
		}
	}
	return strings.Join(segs, delimiter)
}

// Query returns a WhereQuery scoped to this folder (PHP equivalent: Folder::query()).
func (f *Folder) Query(extensions ...string) *WhereQuery {
	exts := extensions
	if len(exts) == 0 && f.client != nil {
		exts = f.client.account.Extensions
	}
	q := NewQuery(f.client, f.FullName, exts...)
	// Some servers list names that are not modified UTF-7, so keep the name as listed.
	q.folderPath = f.Path
	return q
}

// Search is an alias for Query (PHP equivalent: Folder::search()).
func (f *Folder) Search(extensions ...string) *WhereQuery {
	return f.Query(extensions...)
}

// Messages is an alias for Query (PHP equivalent: Folder::messages()).
func (f *Folder) Messages(extensions ...string) *WhereQuery {
	return f.Query(extensions...)
}

// Select opens the folder in read-write mode (PHP equivalent: Folder::select()).
func (f *Folder) Select(ctx context.Context) (*SelectStatus, error) {
	if f == nil || f.client == nil {
		return nil, ErrClosed
	}
	st, err := f.client.openWire(ctx, f.Path, true)
	if err != nil {
		return nil, err
	}
	f.Status = st
	return st, nil
}

// Examine opens the folder in read-only mode (PHP equivalent: Folder::examine()).
func (f *Folder) Examine(ctx context.Context) (*SelectStatus, error) {
	if f == nil || f.client == nil {
		return nil, ErrClosed
	}
	st, err := f.client.checkWire(ctx, f.Path)
	if err != nil {
		return nil, err
	}
	f.Status = st
	return st, nil
}

// FolderStatus executes IMAP STATUS on this folder (PHP equivalent: Folder::status()).
func (f *Folder) FolderStatus(ctx context.Context) (*FolderStatus, error) {
	if f == nil || f.client == nil {
		return nil, ErrClosed
	}
	if err := f.client.CheckConnection(ctx); err != nil {
		return nil, err
	}
	return f.client.session().Status(ctx, f.Path, nil)
}

// LoadStatus populates f.Status via EXAMINE (PHP equivalent: Folder::loadStatus()).
func (f *Folder) LoadStatus(ctx context.Context) error {
	_, err := f.Examine(ctx)
	return err
}

// AppendMessage appends rawMessage to this folder (PHP equivalent: Folder::appendMessage()).
func (f *Folder) AppendMessage(ctx context.Context, rawMessage []byte, flags []string, internalDate *time.Time) error {
	if f == nil || f.client == nil {
		return ErrClosed
	}
	if err := f.client.CheckConnection(ctx); err != nil {
		return err
	}
	return f.client.session().Append(ctx, f.Path, rawMessage, flags, internalDate)
}

// Overview fetches parsed headers for messages in sequence (default "1:*")
// (PHP equivalent: Folder::overview()).
func (f *Folder) Overview(ctx context.Context, sequence string) (map[uint32]*Header, error) {
	if f == nil || f.client == nil {
		return nil, ErrClosed
	}
	if sequence == "" {
		sequence = "1:*"
	}
	if err := ValidateSequenceSet(sequence); err != nil {
		return nil, err
	}
	if err := f.client.ensureFolderOpen(ctx, f.Path); err != nil {
		return nil, err
	}
	seq := f.client.config.Options.Sequence
	if seq == 0 {
		seq = STUID
	}
	items, err := f.client.session().Fetch(mailboxContext(ctx, f.Path), sequence, []string{"UID", headerFetchItem(f.client.config.Options.Fetch)}, seq)
	if err != nil {
		return nil, err
	}
	out := make(map[uint32]*Header, len(items))
	for _, item := range items {
		hdr, err := ParseHeader(string(item.Header), f.client.config)
		if err != nil {
			return nil, err
		}
		key := item.SeqNum
		if seq == STUID && item.UID != 0 {
			key = item.UID
		}
		out[key] = hdr
	}
	return out, nil
}

// Rename renames or moves this folder (PHP equivalent: Folder::rename() / Folder::move()).
func (f *Folder) Rename(ctx context.Context, newName string, expunge bool) error {
	if f == nil || f.client == nil {
		return ErrClosed
	}
	if err := f.client.CheckConnection(ctx); err != nil {
		return err
	}
	wireNew := EncodeUTF7IMAP(newName)
	if err := f.client.session().RenameFolder(ctx, f.Path, wireNew); err != nil {
		return err
	}
	if expunge {
		_ = f.client.Expunge(ctx)
	}
	oldCopy := *f
	f.Path = wireNew
	f.FullName = decodeFolderName(wireNew, f.Delimiter)
	parts := strings.Split(f.FullName, f.Delimiter)
	f.Name = parts[len(parts)-1]
	f.client.emit(Event{Kind: EventFolderMoved, OldFolder: &oldCopy, NewFolder: f})
	return nil
}

// Move is an alias for Rename (PHP equivalent: Folder::move()).
func (f *Folder) Move(ctx context.Context, newName string, expunge bool) error {
	return f.Rename(ctx, newName, expunge)
}

// Delete deletes this folder (PHP equivalent: Folder::delete()).
func (f *Folder) Delete(ctx context.Context, expunge bool) error {
	if f == nil || f.client == nil {
		return ErrClosed
	}
	if err := f.client.CheckConnection(ctx); err != nil {
		return err
	}
	if err := f.client.session().DeleteFolder(ctx, f.Path); err != nil {
		return err
	}
	if f.client.ActiveFolder() == f.Path {
		f.client.SetActiveFolder("")
	}
	if expunge {
		_ = f.client.Expunge(ctx)
	}
	f.client.emit(Event{Kind: EventFolderDeleted, Folder: f})
	return nil
}

// Subscribe subscribes to this folder (PHP equivalent: Folder::subscribe()).
func (f *Folder) Subscribe(ctx context.Context) error {
	if f == nil || f.client == nil {
		return ErrClosed
	}
	if err := f.client.CheckConnection(ctx); err != nil {
		return err
	}
	return f.client.session().SubscribeFolder(ctx, f.Path)
}

// Unsubscribe unsubscribes from this folder (PHP equivalent: Folder::unsubscribe()).
func (f *Folder) Unsubscribe(ctx context.Context) error {
	if f == nil || f.client == nil {
		return ErrClosed
	}
	if err := f.client.CheckConnection(ctx); err != nil {
		return err
	}
	return f.client.session().UnsubscribeFolder(ctx, f.Path)
}

// IdleOption configures Folder.Idle behavior.
type IdleOption func(*idleOptions)

type idleOptions struct {
	timeout time.Duration
}

// WithIdleTimeout sets the IDLE wait timeout (clamped to Limits.MaxIdleTimeout, default 29m).
func WithIdleTimeout(d time.Duration) IdleOption {
	return func(o *idleOptions) {
		o.timeout = d
	}
}

// Idle enters RFC 2177 IDLE on this folder, invoking callback for each newly arrived message
// (when the server emits "* N EXISTS"). It checks the server's IDLE capability first, runs on a
// dedicated cloned connection so message fetches do not interrupt the IDLE stream, respects
// context cancellation and bounded timeouts, and sends DONE cleanly on exit
// (PHP equivalent: Folder::idle($callback, $timeout)).
//
// Return a non-nil error from callback (or cancel ctx) to stop idling.
func (f *Folder) Idle(ctx context.Context, callback func(*Message) error, opts ...IdleOption) error {
	if f == nil || f.client == nil {
		return ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := f.client.CheckConnection(ctx); err != nil {
		return err
	}

	caps, err := f.client.Capabilities(ctx)
	if err != nil {
		return err
	}
	hasIdle := false
	for _, c := range caps {
		if strings.EqualFold(c, "IDLE") {
			hasIdle = true
			break
		}
	}
	if !hasIdle {
		return fmt.Errorf("%w: server does not advertise IDLE", ErrNotSupportedCapability)
	}

	lim := f.client.config.Limits.withDefaults()
	cfg := idleOptions{timeout: lim.DefaultIdleTimeout}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.timeout <= 0 {
		cfg.timeout = lim.DefaultIdleTimeout
	}
	if cfg.timeout > lim.MaxIdleTimeout {
		cfg.timeout = lim.MaxIdleTimeout
	}

	idleClient := f.client.Clone()
	if err := idleClient.Connect(ctx); err != nil {
		return err
	}
	defer func() { _ = idleClient.Disconnect(context.Background()) }()

	st, err := idleClient.openWire(ctx, f.Path, true)
	if err != nil {
		return err
	}
	count := uint32(st.Exists)
	return idleClient.session().Idle(ctx, cfg.timeout, func(ev IdleEvent) (bool, error) {
		if ev.Kind == "EXPUNGE" && count > 0 {
			count--
			return true, nil
		}
		if ev.Kind != "EXISTS" || ev.Number <= count {
			return true, nil
		}
		if _, err := f.client.openWire(ctx, f.Path, true); err != nil {
			return false, err
		}
		for count < ev.Number {
			count++
			msg, err := f.Query().GetMessageByMsgn(ctx, count)
			if err != nil {
				return false, err
			}
			f.client.emit(Event{Kind: EventMessageNew, Message: msg})
			if callback != nil {
				if err := callback(msg); err != nil {
					return false, err
				}
			}
		}
		return true, nil
	})
}
