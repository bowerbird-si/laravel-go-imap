# Queries and messages

Search IMAP folders with the fluent `WhereQuery` builder, inspect parsed MIME bodies and attachments, update flags, stream large payloads, and watch folders with `IDLE`.

## Folders

List folders hierarchically (`hierarchical = true`) or flat (`hierarchical = false`), or fetch folder metadata directly:

```go
folders, err := client.GetFoldersWithStatus(ctx, true, "", false)
inbox, err := client.GetFolder(ctx, "INBOX")
status, err := inbox.FolderStatus(ctx)
```

Non-ASCII folder names are encoded and decoded automatically using RFC 3501 modified UTF-7 (`EncodeUTF7IMAP` / `DecodeUTF7IMAP`). You can create, rename, subscribe, unsubscribe, append raw messages, and delete folders with `Client.CreateFolder`, `Folder.Rename`, `Folder.Subscribe`, `Folder.Unsubscribe`, `Folder.AppendMessage`, and `Folder.Delete`.

## Building search queries

Call `folder.Query()` (or aliases `Search()` / `Messages()`) to start a `WhereQuery`:

- **Flag criteria:** `All()`, `Seen()`, `Unseen()`, `Answered()`, `Unanswered()`, `Flagged()`, `Unflagged()`, `Deleted()`, `Undeleted()`, `New()`, `Old()`, `Recent()`.
- **Header and text criteria:** `From(v)`, `To(v)`, `Cc(v)`, `Bcc(v)`, `Subject(v)`, `Body(v)`, `Text(v)`, `Header(name, v)`, `MessageID(id)`, `InReplyTo(id)`, `Language(code)`, `NoXSpam()`, `IsXSpam()`.
- **Date criteria:** `Since(t)`, `Before(t)`, `On(t)`.
- **Keyword and UID criteria:** `Keyword(atom)`, `Unkeyword(atom)`, `UID(set)`, `UIDIn(uids)`.
- **Combinators:** `Not()`, `OrWhere(fn)`, `AndWhere(fn)`, `When(cond, fn)`, `Unless(cond, fn)`.
- **Fetch controls:** `LeaveUnread()` (uses `BODY.PEEK`), `MarkAsRead()`, `SetFetchBody(bool)`, `SetFetchFlags(bool)`, `SetFetchOrderAsc()`, `SetFetchOrderDesc()`, `SetSequence(STUID | STMsgn)`, `Limit(limit, page)`, `SetSoftFail(bool)`, `SetExtensions(items...)`.

Every user-supplied string is automatically quoted or synchronized-literal encoded on the wire, and every atom, header field name, flag, and sequence set is validated before transmission.

## Fetching, chunking, and paginating

- `Search(ctx)` returns matching UIDs (or message sequence numbers under `STMsgn`).
- `Count(ctx)` returns the count of matching messages without fetching bodies.
- `Get(ctx)` returns a `*MessageCollection` with `Items`, `ByKey`, and `Total`.
- `Chunked(ctx, chunkSize, startChunk, fn)` fetches matching messages in bounded batches.
- `Paginate(ctx, perPage, page)` returns a framework-free `*MessagePage` (`Items`, `Total`, `PerPage`, `CurrentPage`, `LastPage`).
- `GetMessageByUID(ctx, uid)` and `GetMessageByMsgn(ctx, msgn)` fetch a single message directly.

## Bodies, attachments, and streaming

MIME parsing delegates to [`laravel-go-mail-mime`](https://oss.bowerbird.si/go-mail-mime/) with resource limits synced from `imap.Limits`:

- `msg.TextBody()` and `msg.HTMLBody()` return decoded UTF-8 text and HTML parts.
- `msg.HTMLBodyWithEmbeddedBase64Images()` replaces `cid:<id>` references with inline base64 data URIs.
- `msg.Attachments` holds decoded attachments and inline resources with `ID`, `Hash` (CRC32C), `ContentType`, `Filename`, `SafeFilename()`, `Size`, `Content()`, `Reader()`, and `Save(dir, ...)`.
- `msg.FetchBodyStructure(ctx)` parses RFC 3501 `BODYSTRUCTURE` trees bounded by `MaxBodyStructureDepth` and `MaxBodyStructureNodes`.
- `msg.StreamBody(ctx, w)` and `msg.StreamPart(ctx, section, w)` stream IMAP literals directly to an `io.Writer` within the configured byte cap without buffering the entire body in memory.

## Flags, copying, moving, and threading

- `msg.SetFlag(ctx, flags...)` / `AddFlag` and `msg.UnsetFlag(ctx, flags...)` / `RemoveFlag` update server flags and refresh `msg.Flags`.
- `msg.Copy(ctx, dest, expunge)` and `msg.Move(ctx, dest, expunge)` copy or move messages; `Protocol.Move` falls back to `COPY` + `STORE +FLAGS.SILENT (\Deleted)` and uses `UID EXPUNGE` only with UIDPLUS when the server rejects `MOVE`.
- `msg.Delete(ctx, expunge, trashPath, forceMove)` marks `\Deleted` and optionally moves to trash and expunges; `msg.Restore(ctx, expunge)` clears `\Deleted`.
- `msg.Thread(ctx, folder, sentFolder)` follows `Message-ID` and `In-Reply-To` links across folders.

## Watching a mailbox with IDLE

`folder.Idle(ctx, callback, imap.WithIdleTimeout(5*time.Minute))` verifies the server's `IDLE` capability, opens a dedicated cloned connection, invokes `callback(msg)` on each `* N EXISTS` notification, sends `DONE` cleanly when `ctx` is canceled or the timeout expires, and returns `ErrIdleTimeout` on timeout or `ErrNotSupportedCapability` when the server does not advertise `IDLE`.
