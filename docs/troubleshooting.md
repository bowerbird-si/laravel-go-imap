# Troubleshooting

Diagnose common TLS, authentication, framing, date-parsing, attachment-saving, and IDLE errors returned by `laravel-go-imap`.

## `ErrConnectionFailed` with TLS certificate errors

- **Cause:** The IMAP server presents a self-signed certificate, an expired certificate, or a certificate whose SAN does not match `AccountConfig.Host`.
- **Fix:** Provide the private CA bundle in `AccountConfig.TLSConfig = &tls.Config{RootCAs: pool}`. Only in controlled test environments should you opt out with `Security.UnsafeDisableTLSVerification = true` (`IMAP_UNSAFE_DISABLE_TLS_VERIFICATION=true`).

## `ErrPlaintextLoginDisallowed`

- **Cause:** `AccountConfig.Encryption` is `EncryptionNone` or `EncryptionNoTLS` and `Connect` attempted to send `LOGIN` or `AUTHENTICATE XOAUTH2` over an unencrypted socket.
- **Fix:** Switch `Encryption` to `EncryptionSSL` (port 993) or `EncryptionSTARTTLS` (port 143). For an isolated local test relay, explicitly set `Security.UnsafeAllowPlaintextLogin = true` (`IMAP_UNSAFE_ALLOW_PLAINTEXT_LOGIN=true`).

## `ErrInsecureTLSRequired` or startup rejection on `IMAP_VALIDATE_CERT=false`

- **Cause:** `TLSConfig.InsecureSkipVerify = true` was set without `Security.UnsafeDisableTLSVerification = true`, or `IMAP_VALIDATE_CERT=false` was set without `IMAP_UNSAFE_DISABLE_TLS_VERIFICATION=true`.
- **Fix:** Remove `InsecureSkipVerify` / `IMAP_VALIDATE_CERT=false`, or set the explicitly named `UnsafeDisableTLSVerification` flag.

## `ErrCommandInjection` or `ErrInvalidSearchCriteria`

- **Cause:** A search criterion name is not in the RFC 3501 allowlist, a flag or keyword atom contains whitespace or control bytes, a header field name contains `:` or CR/LF, or a string argument contains a NUL byte (`\x00`).
- **Fix:** Use the typed `WhereQuery` methods (`Subject`, `From`, `Header`, `Keyword`, `UIDIn`) and strip NUL bytes before querying. Multi-line or non-ASCII search strings are automatically sent as IMAP literals.

## `ErrLineLimitExceeded`, `ErrLiteralLimitExceeded`, or `ErrMessageLimitExceeded`

- **Cause:** A server response line exceeded `MaxResponseLineBytes` (64 KiB), a literal exceeded `MaxLiteralBytes` (25 MiB), or a message exceeded `MaxMessageBytes` (25 MiB).
- **Fix:** Raise the relevant field in `imap.Limits` for accounts that legitimately receive larger emails, or fetch headers first (`SetFetchBody(false)`) and use `Message.StreamBody` / `Message.StreamPart` to stream large payloads to disk.

## `ErrInvalidMessageDate`

- **Cause:** A message carries a malformed `Date` header that none of the RFC 5322 or fallback layouts recognize.
- **Fix:** Set `Config.Options.FallbackDate` to a default `*time.Time`, or enable `SetSoftFail(true)` on bulk queries and inspect `query.Errors()`.

## `ErrNotSupportedCapability` or `ErrIdleTimeout` from `Folder.Idle`

- **Cause:** Either the IMAP server does not advertise `IDLE` in `CAPABILITY` (`ErrNotSupportedCapability`), or the bounded IDLE window elapsed without cancellation (`ErrIdleTimeout`).
- **Fix:** Fall back to periodic polling when `errors.Is(err, imap.ErrNotSupportedCapability)`. On `errors.Is(err, imap.ErrIdleTimeout)`, re-enter `Folder.Idle` in your worker loop to refresh the RFC 2177 session.

## `ErrPathTraversal` when saving attachments

- **Cause:** A caller passed a custom filename containing `/`, `\`, `..`, or NUL bytes to `Attachment.Save(dir, filename)`, or passed a traversal directory to `laravelimap.StoreAttachment`.
- **Fix:** Omit the custom filename so `Attachment.Save` uses `SafeFilename()`, or sanitize untrusted names with `imap.SanitizeFilename` first.
