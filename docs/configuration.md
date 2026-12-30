# Configuration

Configure IMAP accounts, transport encryption, authentication mechanisms, resource limits, security defaults, and Laravel for Go environment variables.

## Account configuration (`imap.AccountConfig`)

| Field | Default | Description |
| --- | --- | --- |
| `Host` | `"localhost"` | IMAP server hostname or IP address. |
| `Port` | `993` (`143` for `starttls`/`none`) | TCP port; zero uses the default for `Encryption`. |
| `Protocol` | `"imap"` | Supported values: `"imap"`, `"imap4"`, `"imap4rev1"`. |
| `Encryption` | `EncryptionSSL` | `EncryptionSSL`, `EncryptionTLS`, `EncryptionSTARTTLS`, `EncryptionNone`, `EncryptionNoTLS`. |
| `Username` | `""` | Account username. |
| `Password` | `""` | Password (for `LOGIN`) or OAuth bearer token (for `AuthOAuth`). Redacted in logs and JSON. |
| `Authentication` | `AuthLogin` (`""`) | `AuthLogin` or `AuthOAuth` (`AUTHENTICATE XOAUTH2`). |
| `RFC` | `"RFC822"` | `"RFC822"` or `"BODY"` (use `"BODY"` for servers that require `BODY[TEXT]`). |
| `Timeout` | `30s` | Per-command connect, read, and write deadline. |
| `Extensions` | `nil` | Extra FETCH items (for example `"X-GM-MSGID"`). |
| `TLSConfig` | `nil` | Optional `*tls.Config` (for example custom `RootCAs`). Defaults to TLS 1.2+. |
| `Dial` | `nil` | Optional custom `DialFunc` for proxies or testing. |

## Client options (`imap.Options`)

| Field | Default | Description |
| --- | --- | --- |
| `Delimiter` | `"/"` | Fallback hierarchy separator when the server returns `NIL`. |
| `Fetch` | `FTPeek` | `FTPeek` leaves messages unread (`BODY.PEEK`); `FTUID` marks read. |
| `Sequence` | `STUID` | `STUID` addresses messages by UID; `STMsgn` uses sequence numbers. |
| `FetchBody` | `true` | Whether `WhereQuery.Get` downloads message bodies. |
| `FetchFlags` | `true` | Whether `WhereQuery.Get` downloads flags. |
| `SoftFail` | `false` | Record per-message parse errors on `WhereQuery.Errors()` instead of aborting bulk fetches. |
| `UIDCache` | `true` | Cache sequence-number-to-UID mappings per selected mailbox. |
| `UnescapedSearchDates` | `false` | Emit unquoted `SINCE`/`BEFORE` dates in `RawQuery`. |
| `FallbackDate` | `nil` | Optional fallback `*time.Time` when a `Date` header cannot be parsed. |
| `MessageKey` | `MessageKeyList` | Collection map key: `list`, `id`, `number`, or `uid`. |
| `FetchOrder` | `FetchOrderAsc` | `asc` or `desc`. |
| `Dispositions` | `["attachment", "inline"]` | `Content-Disposition` values treated as attachments. |
| `AvailableFlags` | `["recent", "flagged", "answered", "deleted", "seen", "draft"]` | Lowercase allowlist of flags; set `AcceptAllFlags = true` to accept every server flag. |

## Security options (`imap.SecurityOptions`)

| Field | Default | Description |
| --- | --- | --- |
| `DetectSpoofing` | `true` | Flag `Header.Spoofed = true` when sender headers contain multiple addresses. |
| `DetectSpoofingError` | `false` | Return `ErrSpoofingDetected` when spoofing is flagged. |
| `SanitizeFilenames` | `true` | Sanitize decoded attachment filenames. `Attachment.Save` always enforces safe paths. |
| `UnsafeDisableTLSVerification` | `false` | Explicit opt-out for TLS certificate and hostname verification. |
| `UnsafeAllowPlaintextLogin` | `false` | Explicit opt-out allowing `LOGIN` or `XOAUTH2` over an unencrypted connection. |

## Resource bounds (`imap.Limits`)

| Field | Default | Description |
| --- | --- | --- |
| `MaxResponseLineBytes` | `64 KiB` | Maximum bytes in a single server response line (`ErrLineLimitExceeded`). |
| `MaxLiteralBytes` | `25 MiB` | Maximum bytes in a single IMAP `{N}` literal (`ErrLiteralLimitExceeded`). |
| `MaxResponseBytes` | `50 MiB` | Total bytes in response lines and literals per command. |
| `MaxResponseLines` | `100,000` | Maximum lines per command response (`ErrResponseLimitExceeded`). |
| `MaxMessageBytes` | `25 MiB` | Maximum raw RFC 5322 message size (`ErrMessageLimitExceeded`). |
| `MaxAttachmentBytes` | `25 MiB` | Maximum decoded bytes per attachment (`ErrAttachmentLimitExceeded`). |
| `MaxTotalAttachmentsBytes` | `50 MiB` | Maximum combined decoded attachment bytes per message (`ErrAttachmentLimitExceeded`). |
| `MaxBodyStructureDepth` | `32` | Maximum nesting depth for S-expressions and `BODYSTRUCTURE` (`ErrBodyStructureDepthExceeded`). |
| `MaxResponseNodes` | `1,048,576` | Parsed values across a command, excluding SEARCH numbers. |
| `MaxEmbeddedBytes` | `25 MiB` | HTML output when embedding inline images. |
| `MaxBodyStructureNodes` | `4,096` | Maximum nodes parsed in one S-expression or `BODYSTRUCTURE`. |
| `DefaultIdleTimeout` | `5m` | Default `Folder.Idle` wait timeout. |
| `MaxIdleTimeout` | `29m` | Hard upper bound on any `Folder.Idle` duration (RFC 2177 §3). |

## Laravel for Go environment variables (`laravelimap`)

| Environment variable | Default | Description |
| --- | --- | --- |
| `IMAP_DEFAULT_ACCOUNT` | `default` | Name of the default account. |
| `IMAP_HOST` | `localhost` | Default account host. |
| `IMAP_PORT` | `993` | Default account port. |
| `IMAP_PROTOCOL` | `imap` | Account protocol. |
| `IMAP_ENCRYPTION` | `ssl` | Transport encryption (`ssl`, `tls`, `starttls`, `none`, `notls`). |
| `IMAP_USERNAME` | `""` | Default account username. |
| `IMAP_PASSWORD` | `""` | Default account password or OAuth bearer token. |
| `IMAP_AUTHENTICATION` | `""` | Set to `oauth` for `AUTHENTICATE XOAUTH2`. |
| `IMAP_TIMEOUT` | `30` | Command timeout in seconds. |
| `IMAP_DELIMITER` | `/` | Fallback folder delimiter. |
| `IMAP_FETCH_ORDER` | `asc` | `asc` or `desc`. |
| `IMAP_SOFT_FAIL` | `false` | Ignore per-message errors in bulk queries. |
| `IMAP_DISK` | `""` | Laravel storage disk name for `StoreAttachment`. |
| `IMAP_UNSAFE_DISABLE_TLS_VERIFICATION` | `false` | Explicit opt-out for TLS certificate verification. Setting legacy `IMAP_VALIDATE_CERT=false` alone fails startup. |
| `IMAP_UNSAFE_ALLOW_PLAINTEXT_LOGIN` | `false` | Explicit opt-out allowing plaintext authentication. |

A folder listing shares `MaxResponseLines` across the hierarchy. Its depth follows
`MaxBodyStructureDepth` up to 64. Saving an attachment requires a new file name.
Choose a different name if the file exists.

The maximum configurable nesting is 128 for IMAP lists and 64 for MIME parts.
A MIME parsing error ends the fetch even when the query allows missing messages.
