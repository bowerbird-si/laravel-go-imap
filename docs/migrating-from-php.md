# Migrating from PHP

Map `webklex/laravel-imap` and `webklex/php-imap` 6.2.0 configuration, client, folder, query, message, attachment, and event calls to `laravel-go-imap`.

## API mapping

Use typed fields on `Config` and `AccountConfig` in place of PHP dot paths. Use `delete(cfg.Accounts, name)` to clear an account. Assign a new slice to replace a list.

| PHP (`webklex/laravel-imap` / `php-imap`) | Go (`laravel-go-imap` / `laravelimap`) |
| --- | --- |
| `Client::account('default')` | `laravelimap.Account(ctx, "default")` or `mgr.Account("default")` |
| `Client::make($config)` | `laravelimap.Make(ctx, acct)` or `mgr.Make(acct)` |
| `$client->connect()` / `$client->disconnect()` | `client.Connect(ctx)` / `client.Disconnect(ctx)` |
| `$client->getFolders($hierarchical)` | `client.GetFolders(ctx, hierarchical, "", false)` |
| `$client->getFolder('INBOX')` | `client.GetFolder(ctx, "INBOX")` |
| `$folder->query()->unseen()->from('example.org')->get()` | `folder.Query().Unseen().From("example.org").Get(ctx)` |
| `$folder->query()->paginate(10, $page)` | `folder.Query().Paginate(ctx, 10, page)` |
| `$folder->query()->chunked($fn, 25)` | `folder.Query().Chunked(ctx, 25, 1, fn)` |
| `$folder->idle($callback, 300)` | `folder.Idle(ctx, callback, imap.WithIdleTimeout(5*time.Minute))` |
| `Message::fromString($raw)` / `Message::fromFile($path)` | `imap.ParseMessageString(raw)` / `imap.ParseMessageFile(path)` |
| `$msg->getTextBody()` / `$msg->getHTMLBody()` | `msg.TextBody()` / `msg.HTMLBody()` |
| `$msg->mask()->getHTMLBodyWithEmbeddedBase64Images()` | `msg.HTMLBodyWithEmbeddedBase64Images()` |
| `$msg->setFlag('Seen')` / `$msg->unsetFlag('Seen')` | `msg.SetFlag(ctx, `\Seen`)` / `msg.UnsetFlag(ctx, `\Seen`)` |
| `$msg->copy($folder)` / `$msg->move($folder)` | `msg.Copy(ctx, folder, false)` / `msg.Move(ctx, folder, false)` |
| `$att->save($dir, $filename)` | `att.Save(dir)` or `laravelimap.StoreAttachment(ctx, att, dir)` |
| `Webklex\IMAP\Events\MessageNewEvent` | `laravelimap.MessageNewEvent` |
| `php artisan imap:idle` | `./app imap:idle -account default -folder INBOX` |

## Before and after

In PHP:

```php
$client = Client::account('default');
$client->connect();
$folder = $client->getFolder('INBOX');
$messages = $folder->query()->unseen()->since(now()->subDays(7))->leaveUnread()->get();
foreach ($messages as $message) {
    foreach ($message->getAttachments() as $attachment) {
        $attachment->save(storage_path('app/mail'));
    }
}
```

In Go:

```go
client, err := laravelimap.Account(ctx, "default")
if err != nil {
	return err
}
if err := client.Connect(ctx); err != nil {
	return err
}
defer client.Disconnect(ctx)

folder, err := client.GetFolder(ctx, "INBOX")
if err != nil {
	return err
}
col, err := folder.Query().Unseen().Since(time.Now().AddDate(0, 0, -7)).LeaveUnread().Get(ctx)
if err != nil {
	return err
}
for _, msg := range col.Items {
	for _, att := range msg.Attachments {
		if _, err := laravelimap.StoreAttachment(ctx, att, "mail"); err != nil {
			return err
		}
	}
}
```

## Deliberate differences from PHP

- **Explicit unsafe opt-outs for TLS and plaintext login:** Disabling TLS certificate verification requires `Security.UnsafeDisableTLSVerification = true` (or `IMAP_UNSAFE_DISABLE_TLS_VERIFICATION=true` in `laravelimap`). Plaintext `LOGIN` and `XOAUTH2` over an unencrypted connection are refused unless `Security.UnsafeAllowPlaintextLogin = true` (or `IMAP_UNSAFE_ALLOW_PLAINTEXT_LOGIN=true`) is explicitly set.
- **No legacy PHP `ext-imap` protocol (`LegacyProtocol`):** Only RFC 3501 IMAP4rev1 (`imap`, `imap4`, `imap4rev1`) is supported. Non-IMAP protocols such as `pop3` or `nntp` return `ErrProtocolNotSupported`.
- **Native `BODY.PEEK` for `LeaveUnread()`:** `LeaveUnread()` sends `BODY.PEEK[HEADER]` and `BODY.PEEK[TEXT]` on the wire so `\Seen` is never modified on the server, instead of fetching `RFC822.TEXT` and clearing `\Seen` afterward.
- **Bounded IDLE with `context.Context`:** `Folder.Idle` accepts `context.Context`, clamps timeouts to `Limits.MaxIdleTimeout` (29 minutes), sends `DONE` cleanly on cancellation or timeout, and returns `ErrIdleTimeout`.
- **Framework-free pagination (`MessagePage`):** `WhereQuery.Paginate` returns `*imap.MessagePage` rather than importing `go.laravel.com/pagination` in the core package.
- **Typed methods instead of PHP magic `__call` / masks:** Criteria, header accessors, and `MessageMask`/`AttachmentMask` helpers are ordinary typed methods (`HTMLBodyWithEmbeddedBase64Images`, `ContentBase64`, `ImageSrc`).
- **Safe attachment saving:** `Attachment.Save` sanitizes filenames and enforces directory containment with `os.OpenRoot`, rejecting path separators, traversal segments, and escaping symlinks.

## Interpreting messages and searches

- Use CRLF or LF between message lines. A bare CR does not separate headers from
  the body. The client leaves the body empty when it cannot find the separator.
  PHP may return part of the header block as body text in that case.
- A search preview shows escaped quotes and backslashes. Non-ASCII and multiline
  strings appear as a byte count in braces. The client sends the value as an IMAP
  literal after the server asks for it. PHP shows the original value in quotes.
- During APPEND, an unsolicited mailbox update can arrive before the continuation.
  The client waits for the continuation before sending the message.
- Choose a fresh file name for each attachment. Saving to an existing path returns
  an error so two attachments with the same name can both be retained.
- Invalid UTF-8 in text becomes the Unicode replacement character. Keep the raw
  message when exact bytes matter.

## Sessions and message processing

Each account lookup returns a separate client. An unknown name returns an error.
Use one client per goroutine and disconnect it when the goroutine finishes.
Discard streamed output if the download returns an error.
After EXAMINE or a failed SELECT, select the folder again. Folder queries do
this automatically. After an incomplete response, the next operation reconnects.
Check the mailbox before repeating a write whose result is unknown.

A MOVE fallback copies and marks the original as deleted. Single-message cleanup
uses UID EXPUNGE when UIDPLUS is available. Otherwise the original stays flagged.
Explicit EXPUNGE removes **all** messages marked for deletion in the mailbox.

- `MaxResponseNodes` defaults to 1,048,576 parsed values per command. SEARCH
  reads numeric results incrementally under the 50 MiB response budget so a
  result can span more than the ordinary 64 KiB line limit.
- `MaxEmbeddedBytes` defaults to 25 MiB. If replacing all references to an
  inline image would exceed that size, those references remain unchanged.
- Thread lookup checks exact message IDs across up to 32 searches and 100
  candidates. Query individual headers to continue a larger conversation.
- Attachment names lose leading dots, trailing dots and spaces, and directional
  controls. Reserved device names receive a prefix. Use a directory you control.

## Working with fetched messages

Use decoded UTF-8 folder names with the client. The protocol works with modified
UTF-7. Pass a folder's `FullName` to client operations.

A fetched message belongs to its folder and UIDVALIDITY generation. After a
reconnect, fetch it again if the server omitted UIDVALIDITY. Also fetch
sequence-number messages again. Check for `ErrMailboxChanged` with `errors.Is`.

Use `DeleteWithResult` or `MoveWithResult` to distinguish `Flagged` from
`Removed`. `CopyAndFetch` and `MoveAndFetch` return a destination message when
its identity is confirmed. `AppendWithUID` returns the APPENDUID assignment.
A move to trash requires a destination. The fallback copies before marking the
source. When COPYUID is unavailable, the client only returns a UIDNEXT candidate
with a matching, nonempty Message-ID. An absent destination result alone is no
reason to repeat the write.

IDLE delivers each new message in a count increase once. Announced messages
can finish processing after the listening deadline. SEARCH returns the IDs
and skips the optional MODSEQ suffix.
