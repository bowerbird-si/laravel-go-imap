package imap

import "sync"

// ClientManager manages named IMAP account clients from a shared Config
// (PHP equivalent: Webklex\PHPIMAP\ClientManager).
type ClientManager struct {
	mu        sync.Mutex
	config    Config
	accounts  map[string]*Client
	eventHook EventHook
}

// NewClientManager creates a ClientManager validated against cfg.
func NewClientManager(cfg Config) (*ClientManager, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &ClientManager{
		config:   cfg.Clone(),
		accounts: make(map[string]*Client),
	}, nil
}

// SetEventHook installs a default EventHook attached to every Client resolved by this manager.
func (m *ClientManager) SetEventHook(hook EventHook) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.eventHook = hook
	for _, c := range m.accounts {
		c.SetEventHook(hook)
	}
}

// Config returns a copy of the manager's Config.
func (m *ClientManager) Config() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.config.Clone()
}

// Account returns the lazily resolved Client for account name (or DefaultAccount when name == "")
// (PHP equivalent: ClientManager::account($name)).
func (m *ClientManager) Account(name string) (*Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if name == "" {
		name = m.config.DefaultAccount
		if name == "" {
			name = "default"
		}
	}
	if existing, ok := m.accounts[name]; ok {
		return existing, nil
	}
	acct, err := m.config.AccountConfig(name)
	if err != nil {
		return nil, err
	}
	c, err := newClientForAccount(m.config, acct)
	if err != nil {
		return nil, err
	}
	if m.eventHook != nil {
		c.SetEventHook(m.eventHook)
	}
	m.accounts[name] = c
	return c, nil
}

// DefaultAccount resolves the configured default account.
func (m *ClientManager) DefaultAccount() (*Client, error) {
	return m.Account("")
}

// Make constructs an ad-hoc Client not registered in Config.Accounts
// (PHP equivalent: ClientManager::make($config)).
func (m *ClientManager) Make(acct AccountConfig) (*Client, error) {
	m.mu.Lock()
	cfg := m.config.Clone()
	hook := m.eventHook
	m.mu.Unlock()

	c, err := newClientForAccount(cfg, acct)
	if err != nil {
		return nil, err
	}
	if hook != nil {
		c.SetEventHook(hook)
	}
	return c, nil
}
