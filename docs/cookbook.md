# Cookbook

End-to-end recipes for multi-account Laravel apps, safe attachment storage, bounded streaming of large bodies, XOAUTH2 authentication, and IDLE workers.

## Recipe 1: Fetch unseen invoices and save attachments to Laravel storage

**Goal:** Connect to a named IMAP account in a Laravel for Go service or job, query unseen messages with `LeaveUnread()`, store every attachment safely on a Laravel storage disk, and mark processed messages as `\Seen`.

**Setup:** Register `laravelimap.New()` in `laravel.Options.Packages` and configure `IMAP_HOST`, `IMAP_USERNAME`, and `IMAP_PASSWORD` (plus any secondary accounts in the configure callback).

```go
package billing

import (
	"context"
	"fmt"

	"github.com/bowerbird-si/laravel-go-imap/laravelimap"
)

func SyncInvoices(ctx context.Context) error {
	client, err := laravelimap.Account(ctx, "billing")
	if err != nil {
		return err
	}
	if err := client.Connect(ctx); err != nil {
		return err
	}
	defer client.Disconnect(ctx)

	inbox, err := client.GetFolder(ctx, "INBOX")
	if err != nil {
		return err
	}
	col, err := inbox.Query().Unseen().Subject("Invoice").LeaveUnread().Get(ctx)
	if err != nil {
		return err
	}
	for _, msg := range col.Items {
		dir := fmt.Sprintf("invoices/uid-%d", msg.UID)
		for _, att := range msg.Attachments {
			if _, err := laravelimap.StoreAttachment(ctx, att, dir); err != nil {
				return err
			}
		}
		if err := msg.SetFlag(ctx, `\Seen`); err != nil {
			return err
		}
	}
	return nil
}
```

**How it works and pitfalls:** `LeaveUnread()` fetches with `BODY.PEEK`, so messages remain unread if storage writes fail mid-batch. Passing a unique per-message directory (`invoices/uid-<uid>`) prevents identically named attachments across different messages from overwriting each other.

## Recipe 2: Stream a large MIME part without buffering the whole message

**Goal:** Inspect a message's `BODYSTRUCTURE` first and stream a specific MIME section directly to a file or hash writer within `Limits.MaxAttachmentBytes`.

**Setup:** Fetch messages with `SetFetchBody(false)` so `Get` only downloads headers and metadata.

```go
package archive

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

func HashFirstAttachment(ctx context.Context, inbox *imap.Folder, uid uint32) (string, error) {
	msg, err := inbox.Query().SetFetchBody(false).GetMessageByUID(ctx, uid)
	if err != nil {
		return "", err
	}
	bs, err := msg.FetchBodyStructure(ctx)
	if err != nil {
		return "", err
	}
	if !bs.Multipart || len(bs.Parts) < 2 {
		return "", fmt.Errorf("message %d has no second part", uid)
	}
	h := sha256.New()
	if _, err := msg.StreamPart(ctx, bs.Parts[1].Section, h); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
```

**How it works and pitfalls:** `StreamPart` streams the literal directly from the socket to `h` via `io.CopyN` without materialising the payload in memory. Remember that IMAP `BODY[section]` returns the transfer-encoded bytes (for example base64), so wrap the writer in `base64.NewDecoder` when you need decoded bytes while streaming.

## Recipe 3: Connect with OAuth2 (`AUTHENTICATE XOAUTH2`) and STARTTLS

**Goal:** Authenticate against a provider that requires OAuth2 bearer tokens instead of passwords.

```go
package mailclient

import (
	"context"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

func ConnectOAuth(ctx context.Context, host, user, accessToken string) (*imap.Client, error) {
	cfg := imap.DefaultConfig()
	acct := imap.DefaultAccountConfig()
	acct.Host = host
	acct.Port = 143
	acct.Encryption = imap.EncryptionSTARTTLS
	acct.Authentication = imap.AuthOAuth
	acct.Username = user
	acct.Password = accessToken
	cfg.Accounts["default"] = acct

	client, err := imap.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	if err := client.Connect(ctx); err != nil {
		return nil, err
	}
	return client, nil
}
```

**How it works and pitfalls:** `Connect` upgrades the connection with `STARTTLS` and verifies the server's certificate before sending the `XOAUTH2` bearer token. If the server rejects the token with a `+` challenge, the client completes the SASL exchange and returns `ErrAuthFailed`.

## Recipe 4: Watch a mailbox with IDLE and listen to Laravel events

**Goal:** Run a bounded `IDLE` worker that reacts to new messages via Laravel event listeners and shuts down cleanly on `SIGINT`/`SIGTERM`.

**Setup:** Register `laravelimap.New()` and a listener for `laravelimap.MessageNewEvent` in `laravel.Options`.

```go
package main

import (
	"context"
	"log/slog"

	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-imap/laravelimap"
)

func options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{laravelimap.New()},
		Listeners: []laravel.Listener{
			laravel.Listen(func(ctx context.Context, e laravelimap.MessageNewEvent) error {
				slog.InfoContext(ctx, "new email", "uid", e.Message.UID, "subject", e.Message.Subject())
				return nil
			}),
		},
	}
}
```

Run the bundled console command:

```shellscript
./app imap:idle -account default -folder INBOX -timeout 15m
```

**How it works and pitfalls:** `Folder.Idle` clamps timeouts to `Limits.MaxIdleTimeout` (29 minutes per RFC 2177 §3). Wrap `Folder.Idle` in a reconnect loop if you want continuous idling across 29-minute server refreshes.
