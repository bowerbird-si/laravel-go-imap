package imap

import (
	"context"
	"fmt"
	"strings"
	"sync"
)

// Client manages an authenticated IMAP4rev1 connection for a single account
// (PHP equivalent: Webklex\PHPIMAP\Client).
type Client struct {
	lifecycle    sync.Mutex
	mu           sync.Mutex
	config       Config
	account      AccountConfig
	proto        *Protocol
	activeFolder string
	eventHook    EventHook
}

// NewClient constructs a disconnected Client for the default account in cfg
// (or the single account passed via AccountConfig).
func NewClient(cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	acct, err := cfg.AccountConfig("")
	if err != nil {
		return nil, err
	}
	return newClientForAccount(cfg, acct)
}

func newClientForAccount(cfg Config, acct AccountConfig) (*Client, error) {
	sec := cfg.Security
	if acct.Security != nil {
		sec = *acct.Security
	}
	lim := cfg.Limits.withDefaults()
	if acct.Limits != nil {
		lim = acct.Limits.withDefaults()
	}
	if err := acct.Validate(sec, lim); err != nil {
		return nil, err
	}
	c := cfg.Clone()
	c.Security = sec
	c.Limits = lim
	return &Client{
		config:  c,
		account: acct.Clone(),
	}, nil
}

// SetEventHook registers a callback invoked on message, folder, and flag events.
func (c *Client) SetEventHook(hook EventHook) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.eventHook = hook
}

func (c *Client) emit(ev Event) {
	c.mu.Lock()
	hook := c.eventHook
	c.mu.Unlock()
	if hook != nil {
		hook(ev)
	}
}

// Config returns a copy of the client's Config.
func (c *Client) Config() Config {
	return c.config.Clone()
}

// AccountConfig returns a copy of the client's AccountConfig.
func (c *Client) AccountConfig() AccountConfig {
	return c.account.Clone()
}

// Clone returns a disconnected copy of Client with the same configuration and event hook
// (PHP equivalent: Client::clone()).
func (c *Client) Clone() *Client {
	c.mu.Lock()
	hook := c.eventHook
	c.mu.Unlock()
	return &Client{
		config:    c.config.Clone(),
		account:   c.account.Clone(),
		eventHook: hook,
	}
}

// Protocol returns the active low-level Protocol session (or nil if disconnected).
func (c *Client) Protocol() *Protocol {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.proto
}

// Connect opens the IMAP connection (including TLS/STARTTLS) and authenticates
// (PHP equivalent: Client::connect()).
func (c *Client) Connect(ctx context.Context) error {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	_ = c.disconnect(ctx)

	proto, err := NewProtocol(c.account, c.config.Security, c.config.Limits, c.config.Options)
	if err != nil {
		return err
	}
	if err := proto.Connect(ctx); err != nil {
		return err
	}

	auth := strings.ToLower(strings.TrimSpace(string(c.account.Authentication)))
	switch auth {
	case "oauth", "xoauth2":
		if err := proto.AuthenticateXOAuth2(ctx, c.account.Username, c.account.Password); err != nil {
			_ = proto.Close()
			return err
		}
	default:
		if err := proto.Login(ctx, c.account.Username, c.account.Password); err != nil {
			_ = proto.Close()
			return err
		}
	}

	c.mu.Lock()
	c.proto = proto
	c.activeFolder = ""
	c.mu.Unlock()
	return nil
}

// Disconnect logs out cleanly and closes the connection (PHP equivalent: Client::disconnect()).
func (c *Client) Disconnect(ctx context.Context) error {
	c.lifecycle.Lock()
	defer c.lifecycle.Unlock()
	return c.disconnect(ctx)
}

func (c *Client) disconnect(ctx context.Context) error {
	c.mu.Lock()
	proto := c.proto
	c.proto = nil
	c.activeFolder = ""
	c.mu.Unlock()

	if proto != nil {
		return proto.Logout(ctx)
	}
	return nil
}

// Reconnect disconnects if connected and establishes a fresh authenticated session.
func (c *Client) Reconnect(ctx context.Context) error {
	_ = c.Disconnect(ctx)
	return c.Connect(ctx)
}

// IsConnected reports whether the connection is alive (via NOOP) (PHP equivalent: Client::isConnected()).
func (c *Client) IsConnected(ctx context.Context) bool {
	c.mu.Lock()
	proto := c.proto
	c.mu.Unlock()
	return proto != nil && proto.Connected(ctx)
}

// CheckConnection connects if not already connected (PHP equivalent: Client::checkConnection()).
func (c *Client) CheckConnection(ctx context.Context) error {
	if _, alive := c.session().mailbox(); alive {
		return nil
	}
	return c.Connect(ctx)
}

// ActiveFolder returns the currently selected mailbox path.
func (c *Client) ActiveFolder() string {
	c.mu.Lock()
	session, active := c.sessionUnlocked(), c.activeFolder
	c.mu.Unlock()
	name, connected := session.mailbox()
	if !connected || name != active {
		return ""
	}
	return name
}

// SetActiveFolder updates the tracked active mailbox path.
func (c *Client) SetActiveFolder(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.activeFolder = path
}

func (c *Client) ensureFolderOpen(ctx context.Context, path string) error {
	if path == "" {
		return nil
	}
	if c.ActiveFolder() == path {
		return nil
	}
	_, err := c.openWire(ctx, path, false)
	return err
}

// Capabilities returns the server's IMAP capabilities.
func (c *Client) Capabilities(ctx context.Context) ([]string, error) {
	if err := c.CheckConnection(ctx); err != nil {
		return nil, err
	}
	return c.session().Capabilities(ctx)
}

// OpenFolder selects a mailbox for read-write access (PHP equivalent: Client::openFolder()).
func (c *Client) OpenFolder(ctx context.Context, path string, forceSelect bool) (*SelectStatus, error) {
	return c.openWire(ctx, EncodeUTF7IMAP(path), forceSelect)
}

func (c *Client) openWire(ctx context.Context, path string, forceSelect bool) (*SelectStatus, error) {
	if err := c.CheckConnection(ctx); err != nil {
		return nil, err
	}
	if !forceSelect && c.ActiveFolder() == path {
		return nil, nil
	}
	c.SetActiveFolder("")
	st, err := c.session().Select(ctx, path)
	if err != nil {
		return nil, err
	}
	c.SetActiveFolder(path)
	return st, nil
}

// CheckFolder examines a mailbox in read-only mode (PHP equivalent: Client::checkFolder()).
func (c *Client) CheckFolder(ctx context.Context, path string) (*SelectStatus, error) {
	return c.checkWire(ctx, EncodeUTF7IMAP(path))
}

func (c *Client) checkWire(ctx context.Context, path string) (*SelectStatus, error) {
	if err := c.CheckConnection(ctx); err != nil {
		return nil, err
	}
	c.SetActiveFolder("")
	return c.session().Examine(ctx, path)
}

// GetFolders lists folders either hierarchically or flat (PHP equivalent: Client::getFolders()).
func (c *Client) GetFolders(ctx context.Context, hierarchical bool, parent string, softFail bool) ([]*Folder, error) {
	remaining := c.config.Limits.withDefaults().MaxResponseLines
	return c.listFolders(ctx, hierarchical, EncodeUTF7IMAP(parent), softFail, false, 0, &remaining)
}

// GetFoldersWithStatus lists folders and loads EXAMINE status on each (PHP equivalent: Client::getFoldersWithStatus()).
func (c *Client) GetFoldersWithStatus(ctx context.Context, hierarchical bool, parent string, softFail bool) ([]*Folder, error) {
	remaining := c.config.Limits.withDefaults().MaxResponseLines
	return c.listFolders(ctx, hierarchical, EncodeUTF7IMAP(parent), softFail, true, 0, &remaining)
}

func (c *Client) listFolders(ctx context.Context, hierarchical bool, parent string, softFail, withStatus bool, depth int, remaining *int) ([]*Folder, error) {
	if err := c.CheckConnection(ctx); err != nil {
		return nil, err
	}
	if depth > min(64, c.config.Limits.withDefaults().MaxBodyStructureDepth) {
		return nil, ErrResponseLimitExceeded
	}
	wildcard := "*"
	if hierarchical {
		wildcard = "%"
	}
	pattern := parent + wildcard
	entries, err := c.session().List(ctx, "", pattern)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFolderFetching, err)
	}
	if len(entries) == 0 {
		if softFail {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: no folders returned", ErrFolderFetching)
	}
	if len(entries) > *remaining {
		return nil, ErrResponseLimitExceeded
	}
	*remaining -= len(entries)
	folders := make([]*Folder, 0, len(entries))
	for _, e := range entries {
		f := newFolder(c, e.Name, e.Delimiter, e.Attributes)
		if hierarchical && f.HasChildren {
			children, err := c.listFolders(ctx, true, f.Path+f.Delimiter, true, withStatus, depth+1, remaining)
			if err != nil {
				return nil, err
			}
			f.Children = children
		}
		if withStatus && !f.NoSelect {
			if err := f.LoadStatus(ctx); err != nil {
				return nil, err
			}
		}
		folders = append(folders, f)
	}
	return folders, nil
}

// GetFolder finds a folder by name or path (PHP equivalent: Client::getFolder()).
func (c *Client) GetFolder(ctx context.Context, name string) (*Folder, error) {
	delim := c.config.Options.Delimiter
	if delim == "" {
		delim = "/"
	}
	if strings.Contains(name, delim) {
		return c.GetFolderByPath(ctx, name)
	}
	return c.GetFolderByName(ctx, name)
}

// GetFolderByName finds a folder by its decoded leaf name (PHP equivalent: Client::getFolderByName()).
func (c *Client) GetFolderByName(ctx context.Context, name string) (*Folder, error) {
	folders, err := c.GetFolders(ctx, false, "", false)
	if err != nil {
		return nil, err
	}
	for _, f := range folders {
		if f.Name == name || strings.EqualFold(f.Name, name) && strings.EqualFold(name, "INBOX") {
			return f, nil
		}
	}
	return nil, fmt.Errorf("%w: %q", ErrFolderNotFound, name)
}

// GetFolderByPath finds a folder by its path (converting UTF-8 to modified UTF-7 once)
// (PHP equivalent: Client::getFolderByPath()).
func (c *Client) GetFolderByPath(ctx context.Context, path string) (*Folder, error) {
	folders, err := c.GetFolders(ctx, false, "", false)
	if err != nil {
		return nil, err
	}
	wirePath := EncodeUTF7IMAP(path)
	for _, f := range folders {
		if f.Path == wirePath || f.FullName == path {
			return f, nil
		}
	}
	return nil, fmt.Errorf("%w: %q", ErrFolderNotFound, path)
}

// CreateFolder creates a mailbox and returns the created Folder (PHP equivalent: Client::createFolder()).
func (c *Client) CreateFolder(ctx context.Context, path string, expunge bool) (*Folder, error) {
	if err := c.CheckConnection(ctx); err != nil {
		return nil, err
	}
	wirePath := EncodeUTF7IMAP(path)
	if err := c.session().CreateFolder(ctx, wirePath); err != nil {
		return nil, err
	}
	if expunge {
		_ = c.Expunge(ctx)
	}
	f, err := c.GetFolderByPath(ctx, path)
	if err != nil {
		f = newFolder(c, wirePath, c.config.Options.Delimiter, nil)
	}
	c.emit(Event{Kind: EventFolderNew, Folder: f})
	return f, nil
}

// DeleteFolder deletes a mailbox by path (PHP equivalent: Client::deleteFolder()).
func (c *Client) DeleteFolder(ctx context.Context, path string, expunge bool) error {
	if err := c.CheckConnection(ctx); err != nil {
		return err
	}
	wirePath := EncodeUTF7IMAP(path)
	if err := c.session().DeleteFolder(ctx, wirePath); err != nil {
		return err
	}
	if c.ActiveFolder() == wirePath || c.ActiveFolder() == path {
		c.SetActiveFolder("")
	}
	if expunge {
		_ = c.Expunge(ctx)
	}
	c.emit(Event{Kind: EventFolderDeleted, Folder: newFolder(c, wirePath, c.config.Options.Delimiter, nil)})
	return nil
}

// Expunge permanently removes messages marked \Deleted in the selected mailbox
// (PHP equivalent: Client::expunge()).
func (c *Client) Expunge(ctx context.Context) error {
	if err := c.CheckConnection(ctx); err != nil {
		return err
	}
	return c.session().Expunge(ctx)
}

// ID exchanges RFC 2971 identification parameters (PHP equivalent: Client::Id()).
func (c *Client) ID(ctx context.Context, params map[string]string) (map[string]string, error) {
	if err := c.CheckConnection(ctx); err != nil {
		return nil, err
	}
	return c.session().ID(ctx, params)
}

// GetQuota retrieves RFC 2087 quota for the current account username (PHP equivalent: Client::getQuota()).
func (c *Client) GetQuota(ctx context.Context) (*Quota, error) {
	if err := c.CheckConnection(ctx); err != nil {
		return nil, err
	}
	return c.session().GetQuota(ctx, "#user/"+c.account.Username)
}

// GetQuotaRoot retrieves RFC 2087 quota root for mailbox (default "INBOX") (PHP equivalent: Client::getQuotaRoot()).
func (c *Client) GetQuotaRoot(ctx context.Context, mailbox string) (*Quota, error) {
	if err := c.CheckConnection(ctx); err != nil {
		return nil, err
	}
	return c.session().GetQuotaRoot(ctx, EncodeUTF7IMAP(mailbox))
}

type mailboxKey struct{}

func mailboxContext(ctx context.Context, path string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, mailboxKey{}, path)
}
func (c *Client) sessionUnlocked() *Protocol {
	if c.proto == nil {
		return &Protocol{closed: true}
	}
	return c.proto
}
func (c *Client) session() *Protocol { c.mu.Lock(); defer c.mu.Unlock(); return c.sessionUnlocked() }
