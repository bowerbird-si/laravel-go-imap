package laravelimap

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.laravel.com/config"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

// Config holds Laravel for Go IMAP settings. [New] reads IMAP_* environment
// variables first and then applies any configure callbacks in order.
type Config struct {
	// DefaultAccount is the default account name (IMAP_DEFAULT_ACCOUNT, default "default").
	DefaultAccount string
	// DateFormat is the search date layout (default "02-Jan-2006").
	DateFormat string
	// Accounts holds named account configurations. "default" is populated from IMAP_* env vars.
	Accounts map[string]imap.AccountConfig
	// Options holds client and parsing options.
	Options imap.Options
	// Security holds global security controls.
	Security imap.SecurityOptions
	// Limits holds framing, nesting, memory, and IDLE bounds.
	Limits imap.Limits
	// Disk names the default Laravel storage disk used by StoreAttachment (IMAP_DISK).
	// Empty uses the application's default storage disk.
	Disk string
	// DispatchEvents enables dispatching Laravel events on message, folder, and flag operations (default true).
	DispatchEvents bool
	// RegisterIdleCommand registers the "imap:idle" console command on the application (default true).
	RegisterIdleCommand bool
	// rejectLegacyValidateCert records if IMAP_VALIDATE_CERT=false was set without the explicit unsafe opt-in.
	rejectLegacyValidateCert bool
}

// DefaultConfig returns a Config initialized with secure defaults.
func DefaultConfig() Config {
	core := imap.DefaultConfig()
	return Config{
		DefaultAccount:      core.DefaultAccount,
		DateFormat:          core.DateFormat,
		Accounts:            core.Accounts,
		Options:             core.Options,
		Security:            core.Security,
		Limits:              core.Limits,
		DispatchEvents:      true,
		RegisterIdleCommand: true,
	}
}

// ToCoreConfig converts c to a core [imap.Config].
func (c Config) ToCoreConfig() imap.Config {
	core := imap.Config{
		DefaultAccount: c.DefaultAccount,
		DateFormat:     c.DateFormat,
		Accounts:       make(map[string]imap.AccountConfig, len(c.Accounts)),
		Options:        c.Options,
		Security:       c.Security,
		Limits:         c.Limits,
	}
	for k, v := range c.Accounts {
		core.Accounts[k] = v.Clone()
	}
	return core
}

// Clone returns a deep copy of Config.
func (c Config) Clone() Config {
	out := c
	out.Accounts = make(map[string]imap.AccountConfig, len(c.Accounts))
	for k, v := range c.Accounts {
		out.Accounts[k] = v.Clone()
	}
	out.Options.Dispositions = slices.Clone(c.Options.Dispositions)
	out.Options.AvailableFlags = slices.Clone(c.Options.AvailableFlags)
	if c.Options.FallbackDate != nil {
		t := *c.Options.FallbackDate
		out.Options.FallbackDate = &t
	}
	return out
}

// Validate checks configuration invariants and fails closed on unsafe misconfiguration.
func (c Config) Validate() error {
	if c.rejectLegacyValidateCert && !c.Security.UnsafeDisableTLSVerification {
		return errors.New("IMAP_VALIDATE_CERT=false is not accepted silently; set IMAP_UNSAFE_DISABLE_TLS_VERIFICATION=true to disable TLS certificate verification explicitly")
	}
	return c.ToCoreConfig().Validate()
}

// String formats Config without leaking account passwords or tokens.
func (c Config) String() string {
	names := make([]string, 0, len(c.Accounts))
	for k := range c.Accounts {
		names = append(names, k)
	}
	slices.Sort(names)
	return fmt.Sprintf(
		"laravelimap.Config{DefaultAccount:%q, Accounts:%v, Disk:%q, DispatchEvents:%t}",
		c.DefaultAccount, names, c.Disk, c.DispatchEvents,
	)
}

// GoString formats Config safely without credentials.
func (c Config) GoString() string { return c.String() }

// LogValue formats Config safely for log/slog.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

func (c *Config) readFrom(env *config.Env) {
	if env == nil {
		return
	}
	c.DefaultAccount = env.String("IMAP_DEFAULT_ACCOUNT", c.DefaultAccount)
	c.Disk = env.String("IMAP_DISK", c.Disk)
	c.Options.Delimiter = env.String("IMAP_DELIMITER", c.Options.Delimiter)

	if order := strings.ToLower(strings.TrimSpace(env.String("IMAP_FETCH_ORDER", string(c.Options.FetchOrder)))); order == "desc" {
		c.Options.FetchOrder = imap.FetchOrderDesc
	} else {
		c.Options.FetchOrder = imap.FetchOrderAsc
	}
	c.Options.SoftFail = env.Value("IMAP_SOFT_FAIL", c.Options.SoftFail, parseEnvBool)

	// Security opt-outs require explicitly named unsafe environment variables.
	c.Security.UnsafeDisableTLSVerification = env.Value("IMAP_UNSAFE_DISABLE_TLS_VERIFICATION", c.Security.UnsafeDisableTLSVerification, parseEnvBool)
	c.Security.UnsafeAllowPlaintextLogin = env.Value("IMAP_UNSAFE_ALLOW_PLAINTEXT_LOGIN", c.Security.UnsafeAllowPlaintextLogin, parseEnvBool)
	validateCert := env.Value("IMAP_VALIDATE_CERT", true, parseEnvBool)
	if !validateCert {
		c.rejectLegacyValidateCert = true
	}

	if c.Accounts == nil {
		c.Accounts = make(map[string]imap.AccountConfig)
	}
	acctName := c.DefaultAccount
	if acctName == "" {
		acctName = "default"
	}
	acct, ok := c.Accounts[acctName]
	if !ok {
		acct = imap.DefaultAccountConfig()
	}
	acct.Host = env.String("IMAP_HOST", acct.Host)
	acct.Port = env.Int("IMAP_PORT", acct.Port)
	acct.Protocol = env.String("IMAP_PROTOCOL", acct.Protocol)
	acct.Encryption = imap.Encryption(env.String("IMAP_ENCRYPTION", string(acct.Encryption)))
	acct.Username = env.String("IMAP_USERNAME", acct.Username)
	acct.Password = env.String("IMAP_PASSWORD", acct.Password)
	acct.Authentication = imap.Authentication(env.String("IMAP_AUTHENTICATION", string(acct.Authentication)))
	timeoutSec := env.Int("IMAP_TIMEOUT", int(acct.EffectiveTimeout()/time.Second))
	if timeoutSec > 0 {
		acct.Timeout = time.Duration(timeoutSec) * time.Second
	}
	c.Accounts[acctName] = acct
}

func parseEnvBool(raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off":
		return false, nil
	default:
		if _, err := strconv.ParseBool(strings.TrimSpace(raw)); err == nil {
			return strconv.ParseBool(strings.TrimSpace(raw))
		}
		return false, errors.New("must be a boolean ('true'/'false'/'1'/'0'/'yes'/'no'/'on'/'off')")
	}
}

// Format shows account names without expanding the account settings.
func (c Config) Format(f fmt.State, _ rune) { fmt.Fprint(f, c.String()) }
