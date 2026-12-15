package laravelimap

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"time"

	"go.laravel.com/console"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

// IdleCommand implements the "imap:idle" Laravel console command
// (PHP equivalent: Webklex\IMAP\Commands\ImapIdleCommand).
type IdleCommand struct {
	account string
	folder  string
	timeout time.Duration
	onMsg   func(ctx context.Context, c *console.Console, msg *imap.Message) error
}

// NewIdleCommand constructs an IdleCommand with optional message handler callback.
func NewIdleCommand(onMessage ...func(ctx context.Context, c *console.Console, msg *imap.Message) error) *IdleCommand {
	cmd := &IdleCommand{
		account: "default",
		folder:  "INBOX",
		timeout: imap.DefaultIdleTimeout,
	}
	if len(onMessage) > 0 {
		cmd.onMsg = onMessage[0]
	}
	return cmd
}

// Name returns the Artisan-style command name.
func (*IdleCommand) Name() string { return "imap:idle" }

// Description returns the one-line command summary.
func (*IdleCommand) Description() string {
	return "Watch an IMAP folder for new messages using RFC 2177 IDLE"
}

// LongRunning reports true so Laravel omits a single process-lifetime trace span.
func (*IdleCommand) LongRunning() bool { return true }

// Flags declares CLI flags for account, folder, and IDLE timeout.
func (cmd *IdleCommand) Flags(fs *flag.FlagSet) {
	fs.StringVar(&cmd.account, "account", "default", "IMAP account name from configuration")
	fs.StringVar(&cmd.folder, "folder", "INBOX", "IMAP folder name or path to watch")
	fs.DurationVar(&cmd.timeout, "timeout", imap.DefaultIdleTimeout, "IDLE session timeout (clamped to Limits.MaxIdleTimeout)")
}

// Run connects to the configured IMAP account, selects the folder, and idles until
// ctx is canceled, timeout expires, or the callback returns an error.
func (cmd *IdleCommand) Run(ctx context.Context, c *console.Console) error {
	client, err := Account(ctx, cmd.account)
	if err != nil {
		return fmt.Errorf("laravelimap: resolve account %q: %w", cmd.account, err)
	}
	if err := client.Connect(ctx); err != nil {
		return fmt.Errorf("laravelimap: connect: %w", err)
	}
	defer func() { _ = client.Disconnect(context.Background()) }()

	folder, err := client.GetFolder(ctx, cmd.folder)
	if err != nil {
		return fmt.Errorf("laravelimap: get folder %q: %w", cmd.folder, err)
	}

	err = folder.Idle(ctx, func(msg *imap.Message) error {
		if cmd.onMsg != nil {
			return cmd.onMsg(ctx, c, msg)
		}
		if c != nil {
			c.Infof("New message received: %s", msg.Subject())
		}
		return nil
	}, imap.WithIdleTimeout(cmd.timeout))
	if errors.Is(err, imap.ErrIdleTimeout) || errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
