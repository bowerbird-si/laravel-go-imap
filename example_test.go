package imap_test

import (
	"fmt"
	"time"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	raw := "From: Alice <alice@example.test>\r\n" +
		"Subject: =?UTF-8?Q?Caf=C3=A9_Invoice?=\r\n" +
		"Date: Mon, 15 Dec 2026 10:00:00 +0000\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n\r\n" +
		"Hello from laravel-go-imap."

	msg, err := imap.ParseMessageString(raw)
	if err != nil {
		panic(err)
	}
	query, err := imap.NewQuery(nil, "INBOX").
		Unseen().
		From("alice@example.test").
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
	// UNSEEN FROM "alice@example.test" SINCE "01-Dec-2026"
}
