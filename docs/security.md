# Security

Review the trust boundaries, TLS and authentication defaults, injection defenses, resource bounds, and attachment path safety enforced by `laravel-go-imap`.

IMAP servers and incoming email messages are untrusted network input. `laravel-go-imap` enforces transport, wire-framing, parser, and filesystem bounds by default. See the full [threat model](../design/threat-model.md) and [security policy](../SECURITY.md) for vulnerability reporting.

## Transport and authentication guarantees

- **TLS verification on by default:** `EncryptionSSL`, `EncryptionTLS`, and `EncryptionSTARTTLS` enforce TLS 1.2+ with full certificate chain and `ServerName` verification. Disabling verification requires the explicitly named `Security.UnsafeDisableTLSVerification = true` (`IMAP_UNSAFE_DISABLE_TLS_VERIFICATION=true` in `laravelimap`). Setting `TLSConfig.InsecureSkipVerify = true` alone is rejected by `Validate()`.
- **No plaintext authentication by default:** `Protocol.Login` and `Protocol.AuthenticateXOAuth2` refuse to transmit credentials over an unencrypted socket (`ErrPlaintextLoginDisallowed`) unless `Security.UnsafeAllowPlaintextLogin = true` (`IMAP_UNSAFE_ALLOW_PLAINTEXT_LOGIN=true`) is explicitly enabled. After `STARTTLS`, pre-upgrade capabilities are discarded and refreshed over TLS.
- **Credential redaction:** `AccountConfig`, `Config`, and `laravelimap.Config` redact passwords and OAuth tokens in `String()`, `GoString()` and `LogValue()`. Only `AccountConfig` provides a redacted JSON representation. Protocol debug tracing replaces `LOGIN` and `AUTHENTICATE` payloads with `[REDACTED]`.

## IMAP command injection prevention

- **Internal tag generation:** Command tags (`A0001`, `A0002`, ...) are generated monotonically inside `Protocol` and cannot be influenced by caller input.
- **Strict argument encoding:** Every string argument (credentials, mailbox names, search terms, header names and values, `ID` parameters, quota roots) rejects NUL bytes and is encoded either as an escaped RFC 3501 quoted string (printable 7-bit ASCII without CR/LF/NUL) or as a synchronized literal (`{N}\r\n<bytes>`).
- **Atom, flag, and sequence validation:** `ValidateAtom`, `ValidateFlag`, `ValidateSequenceSet`, and `ValidateFetchItem` enforce RFC 3501 character classes and reject CR, LF, NUL, spaces, and framing delimiters.

## Framing, parser, and IDLE bounds

- **Line and literal caps:** The wire reader caps response lines at `MaxResponseLineBytes` (64 KiB) without unbounded buffering, checks `{N}` literal lengths against `MaxLiteralBytes` (25 MiB) before allocating, and caps total lines per command at `MaxResponseLines` (100,000).
- **Bounded `BODYSTRUCTURE` and MIME trees:** S-expressions and `BODYSTRUCTURE` trees enforce `MaxBodyStructureDepth` (32) and `MaxBodyStructureNodes` (4,096). MIME decoding via [`laravel-go-mail-mime`](https://oss.bowerbird.si/go-mail-mime/) enforces `MaxMessageBytes` (25 MiB), `MaxAttachmentBytes` (25 MiB), and `MaxTotalAttachmentsBytes` (50 MiB).
- **Bounded streaming:** `Message.StreamBody` and `Message.StreamPart` stream literals directly into an `io.Writer` under the configured byte cap.
- **Finite deadlines and `IDLE` timeouts:** Every command honors `context.Context` and `AccountConfig.Timeout`. `Folder.Idle` clamps timeouts to `MaxIdleTimeout` (29 minutes) and sends `DONE` cleanly on cancellation or expiration.

## Safe attachment saving and spoofing detection

- **Path containment:** `Attachment.SafeFilename()` delegates to `mailmime.SanitizeFilename` (stripping path separators, `..`, NUL/control characters, bidi overrides, and Windows reserved device names). `Attachment.Save(dir, ...)` rejects traversal/absolute names and writes through `os.OpenRoot(dir)` so symlinks cannot escape `dir`. `laravelimap.StoreAttachment` validates clean relative storage paths before writing to Laravel storage.
- **Spoofing detection:** When `Security.DetectSpoofing` is true (default), `Header` inspects `From`, `Reply-To`, `Return-Path`, `Sender`, and `Envelope-From`, flags `Header.Spoofed = true` on conflicting sender headers, and returns `ErrSpoofingDetected` when `Security.DetectSpoofingError` is enabled.

## What your application must still do

- **Sanitize HTML email bodies** before rendering `msg.HTMLBody()` or `msg.HTMLBodyWithEmbeddedBase64Images()` in a browser to prevent cross-site scripting (XSS).
- **Scan untrusted attachments for malware** (for example with [laravel-go-clamav](https://oss.bowerbird.si/go-clamav/)) before serving or opening them.
- **Use per-message directories** (such as `mail/uid-<uid>` or a UUID) when saving attachments from multiple messages to avoid filename collisions.
- **Verify SPF, DKIM, and DMARC** at your mail boundary; header-level spoofing detection is a defense-in-depth signal, not cryptographic sender authentication.
