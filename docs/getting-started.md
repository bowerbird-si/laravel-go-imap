# Getting started

Install `laravel-go-imap`, connect to an IMAP4rev1 mailbox with the framework-free core package, and register the Laravel for Go adapter.

## Prerequisites

- Go 1.27 or newer
- Laravel for Go `v0.7.0` (only when importing `laravelimap`)

## Install

```shellscript
go get github.com/bowerbird-si/laravel-go-imap@v0.1.0
```

## Parse a message and build a query

The root `imap` package has no Laravel dependency. You can parse RFC 5322 messages offline or connect to a remote IMAP server:

```go
package imap_test

import (
	"fmt"
	"time"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

func Example() {
	raw := "Subject: =?UTF-8?Q?Caf=C3=A9_Invoice?=\r\n" +
		"Date: Mon, 15 Dec 2026 10:00:00 +0000\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n\r\n" +
		"Hello from laravel-go-imap."

	msg, err := imap.ParseMessageString(raw)
	if err != nil {
		panic(err)
	}
	query, err := imap.NewQuery(nil, "INBOX").
		Unseen().
		From("example.org").
		Since(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)).
		RawQuery()
	if err != nil {
		panic(err)
	}

	fmt.Println(msg.Subject())
	fmt.Println(msg.TextBody())
	fmt.Println(query)
	// Output:
	// Café Invoice
	// Hello from laravel-go-imap.
	// UNSEEN FROM "example.org" SINCE "01-Dec-2026"
}
```

## Connect to an IMAP account

Configure an account with implicit TLS (`EncryptionSSL`, port 993) or `STARTTLS` (`EncryptionSTARTTLS`, port 143), connect, and query a folder:

```go
package main

import (
	"context"
	"fmt"
	"log"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

func fetchUnseen(ctx context.Context) error {
	cfg := imap.DefaultConfig()
	acct := imap.DefaultAccountConfig()
	acct.Host = "imap.example.org"
	acct.Port = 993
	acct.Encryption = imap.EncryptionSSL
	acct.Username = "imap-user"
	acct.Password = "app-password"
	cfg.Accounts["default"] = acct

	client, err := imap.NewClient(cfg)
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
	col, err := inbox.Query().Unseen().LeaveUnread().Limit(20, 1).Get(ctx)
	if err != nil {
		return err
	}
	for _, msg := range col.Items {
		fmt.Printf("[%d] %s\n", msg.UID, msg.Subject())
	}
	return nil
}

func main() {
	if err := fetchUnseen(context.Background()); err != nil {
		log.Fatal(err)
	}
}
```

## Register the Laravel for Go adapter

Register `laravelimap.New()` in `laravel.Options.Packages`. It reads `IMAP_*` environment variables first, applies any configure callbacks, binds the account manager, wires Laravel events, and registers the `imap:idle` console command:

```go
package main

import (
	laravel "go.laravel.com"

	"github.com/bowerbird-si/laravel-go-imap/laravelimap"
)

func appOptions() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			laravelimap.New(func(cfg *laravelimap.Config) {
				cfg.Disk = "local"
			}),
		},
	}
}
```

## Next

- Explore queries, MIME parts, attachments, flags, and `IDLE` in [Queries and messages](queries-and-messages.md).
- Review account options and resource bounds in [Configuration](configuration.md).
- Read end-to-end recipes in the [Cookbook](cookbook.md) and review [Security](security.md).
