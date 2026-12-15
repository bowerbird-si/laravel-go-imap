# Threat model

`laravel-go-imap` connects to IMAP4rev1 mail servers (RFC 3501), authenticates, searches mailboxes, fetches and parses RFC 5322 / MIME messages and attachments, and runs long-lived `IDLE` (RFC 2177) sessions.

## Trust boundaries

| Trusted | Untrusted |
| --- | --- |
| Application configuration (`imap.Config`, `imap.AccountConfig`, `laravelimap.Config`), TLS trust store, local destination directories | Remote IMAP server responses, greetings, capabilities, folder names, `BODYSTRUCTURE` trees, message headers, bodies, and attachments |
| Internal command tag generator (`wire.go`) | Application-supplied search terms, header names, folder names, flags, usernames, and attachment filenames (treated as untrusted by the wire encoder and filesystem saver) |

Adversaries:

- A hostile or compromised IMAP server or on-path MITM sending forged certificates, stripping `STARTTLS`, injecting oversized response lines or literals, sending deeply nested `BODYSTRUCTURE` trees, sending spoofed sender headers, or delivering path-traversal attachment filenames.
- A remote email sender crafting malformed MIME structures, RFC 2047/2231 encoded filenames with `../`, NUL bytes, Windows device names, or bidi overrides, or mismatched sender headers (`From`, `Reply-To`, `Return-Path`, `Sender`, `Envelope-From`).
- An untrusted user supplying search criteria, folder names, header values, or custom filenames containing `\r`, `\n`, `\x00`, quotes, or IMAP protocol tokens to attempt IMAP command injection or path traversal.

## Assets

- **Credentials and OAuth tokens:** account passwords, XOAUTH2 bearer tokens, and proxy credentials must never be transmitted in plaintext by default, never injected into other commands, and never written to logs, debug traces, or error messages.
- **Transport integrity and confidentiality:** TLS certificate and hostname verification must remain enabled by default for both implicit TLS (`ssl`/`tls`) and `STARTTLS`.
- **Protocol framing integrity:** callers must never be able to inject extra IMAP commands through arguments, tags, flags, folder names, search terms, or header criteria.
- **Process memory and worker availability:** untrusted server lines, literals, `BODYSTRUCTURE` trees, MIME structures, message bodies, attachments, and `IDLE` loops must obey strict, finite bounds and context deadlines.
- **Filesystem integrity:** saving attachments to disk or Laravel storage must never escape the target directory, follow symlinks out of the target directory, or write NUL/control/traversal filenames.

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| MITM / invalid server TLS certificate | TLS 1.2+ with full certificate and `ServerName` verification is enabled by default for `ssl`, `tls`, and `starttls`. Opting out requires setting the explicitly named `Security.UnsafeDisableTLSVerification = true` (or `IMAP_UNSAFE_DISABLE_TLS_VERIFICATION=true` in `laravelimap`). Setting `TLSConfig.InsecureSkipVerify = true` without `UnsafeDisableTLSVerification = true` is rejected by `Validate()`. `laravelimap` rejects `IMAP_VALIDATE_CERT=false` at startup. | `config.go`, `protocol.go`, `laravelimap/config.go` |
| Plaintext credential leakage | `LOGIN` and `AUTHENTICATE XOAUTH2` are refused over unencrypted connections with `ErrPlaintextLoginDisallowed` unless `Security.UnsafeAllowPlaintextLogin = true` (or `IMAP_UNSAFE_ALLOW_PLAINTEXT_LOGIN=true`) is explicitly enabled. After `STARTTLS`, capabilities are refreshed before authentication. | `config.go`, `protocol.go`, `laravelimap/config.go` |
| IMAP command injection via user strings, atoms, flags, or tags | Tags are generated internally from a monotonic counter (`A0001`, ...), never supplied by callers. Every string argument (credentials, folder names, search values, header names/values, `ID` keys/values, quota roots) is validated against NUL (`\x00`) and either quoted with `\\`/`\"` escaping (printable 7-bit ASCII without CR/LF/NUL) or encoded as a synchronized literal (`{len}\r\n<bytes>`). Atoms, flags, sequence sets, and raw command names are validated with RFC 3501 character classes, rejecting CR, LF, NUL, spaces, and delimiters. | `wire.go`, `protocol.go`, `query.go` |
| Memory exhaustion from oversized response lines or literals | The wire reader enforces `MaxResponseLineBytes` (default 64 KiB) while scanning bytes without buffering unbounded lines, and checks declared `{N}` literal lengths against `MaxLiteralBytes` (default 25 MiB) before allocating. Total response lines per command are capped by `MaxResponseLines` (default 100,000). | `parser.go`, `protocol.go`, `config.go` |
| Stack overflow or CPU/memory DoS from nested `BODYSTRUCTURE` | The S-expression and `BODYSTRUCTURE` parsers enforce `MaxBodyStructureDepth` (default 32) and `MaxBodyStructureNodes` (default 4096), failing with `ErrBodyStructureDepthExceeded`. | `parser.go`, `config.go` |
| Memory exhaustion from large bodies or attachments | Message parsing delegates MIME decoding to `github.com/bowerbird-si/laravel-go-mail-mime` with `Limits` synced from `imap.Limits` (`MaxMessageBytes`, `MaxAttachmentBytes`, `MaxTotalAttachmentsBytes`). `Client.StreamMessageBody` and `Client.StreamMessagePart` stream fetched literals directly to an `io.Writer` with an enforced byte cap so callers can process large payloads without holding the whole message in memory. | `message.go`, `protocol.go`, `attachment.go` |
| Hung `IDLE` sessions or stalled sockets | Every command honors `context.Context` and `AccountConfig.Timeout` via socket deadlines and `context.AfterFunc` cancellation. `Folder.Idle` enforces a finite timeout (default 5 minutes, hard-capped at `MaxIdleTimeout` = 29 minutes per RFC 2177 §3), sends `DONE\r\n` cleanly on cancellation/timeout, and drains the tagged completion line. | `protocol.go`, `folder.go` |
| Path traversal or symlink escape when saving attachments | `Attachment.SafeFilename()` uses `mailmime.SanitizeFilename` (stripping path separators, `..`, NUL/control characters, bidi overrides, and reserved Windows names). `Attachment.Save(dir, ...)` rejects absolute paths, separators, and traversal segments, sanitizes the basename, and writes through `os.OpenRoot(dir)` (atomic OS-enforced containment preventing symlink escapes). `laravelimap.StoreAttachment` validates clean relative storage paths before writing to Laravel storage. | `attachment.go`, `laravelimap/imap.go` |
| Credential leakage in logs, errors, or debug traces | `AccountConfig`, `Config`, and `laravelimap.Config` implement `String()`, `GoString()`, `LogValue()`, and `MarshalJSON()` with redacted passwords and tokens. Protocol debug logging replaces `LOGIN` and `AUTHENTICATE` arguments with `[REDACTED]`. | `config.go`, `protocol.go`, `laravelimap/config.go` |
| Email sender spoofing | `Header` checks `From`, `Reply-To`, `Return-Path`, `Sender`, and `Envelope-From` when `Security.DetectSpoofing` is true (default), sets `Header.Spoofed = true` on conflicting senders, and returns `ErrSpoofingDetected` when `Security.DetectSpoofingError` is enabled. | `header.go`, `config.go` |

## Assumptions

- Operators configure TLS certificates via the host trust store or `AccountConfig.TLSConfig.RootCAs` when connecting to private mail servers.
- Callers writing attachments to shared directories should use per-message subdirectories (for example keyed by UUID or UID) if overwriting existing filenames is undesirable.
- `UnsafeDisableTLSVerification` and `UnsafeAllowPlaintextLogin` are intended only for controlled test environments or explicitly isolated local relays.

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent security review, all unit, security, and PHP parity conformance tests, and the Go fuzz targets (`FuzzParseResponseLine`, `FuzzParseBodyStructure`, `FuzzDecodeUTF7IMAP`, `FuzzParseMessage`, `FuzzSanitizeAttachmentName`) over their seed corpora.
