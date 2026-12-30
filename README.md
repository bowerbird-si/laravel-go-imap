# laravel-go-imap

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-go-imap/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-go-imap/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![Go reference](https://img.shields.io/badge/pkg.go.dev-reference-blue?style=flat&logo=go)](https://pkg.go.dev/github.com/bowerbird-si/laravel-go-imap) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](https://oss.bowerbird.si/go-imap/) [![PHP parity: full](https://img.shields.io/badge/parity-full%20%C2%B7%20123%20fixtures-brightgreen?style=flat&logo=php)](#php-parity) [![Go 1.27](https://img.shields.io/badge/Go-1.27-blue?style=flat&logo=go)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

Go port of [`webklex/laravel-imap`](https://github.com/Webklex/laravel-imap) and [`webklex/php-imap`](https://github.com/Webklex/php-imap): RFC 3501 IMAP4rev1 client with folders, search query builder, MIME attachments, IDLE, and Laravel integration.

It aims to produce the same output as the PHP package on Laravel for Go, and is tested against fixtures
that PHP itself generates.

**Status:** alpha (0.1.0).

## Quick start

```sh
go get github.com/bowerbird-si/laravel-go-imap@v0.1.0
```

```go
package imap_test

import (
	"fmt"
	"time"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

// The quick start: the README shows this example, and CI runs it.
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

The same code is in [`example_test.go`](example_test.go); CI compiles it, and runs it when it has an `// Output:` line.

## PHP parity

<!-- kit:parity -->
Follows [webklex/laravel-imap](https://github.com/Webklex/laravel-imap) 6.2.0 (commit `57609df58c2f`).

| Parity level | Abilities | Covered | Diverged | Planned | PHP fixtures | Last verified |
| --- | --- | --- | --- | --- | --- | --- |
| full | 49 | 35 | 14 | 0 | 123 | 2026-12-30 |

Every ability is listed in [`parity.toml`](https://github.com/bowerbird-si/laravel-go-imap/blob/main/parity.toml), with the tests that cover it or the reason it differs.
<!-- /kit:parity -->

## Differences from PHP

- **TLS verification & minimum version (`security.tls_verification_and_version`, `laravel.config_env`):** TLS 1.2+ certificate and hostname verification are enabled by default. Opting out requires setting `Security.UnsafeDisableTLSVerification` (or `IMAP_UNSAFE_DISABLE_TLS_VERIFICATION=true` in Laravel config) explicitly.
- **Plaintext authentication guard (`security.plaintext_auth_guard`):** Sending `LOGIN` or `AUTHENTICATE XOAUTH2` over an unencrypted connection returns `ErrPlaintextAuthRefused` unless `Security.UnsafeAllowPlaintextLogin` (or `IMAP_UNSAFE_ALLOW_PLAINTEXT_LOGIN=true`) is explicitly enabled.
- **Injection-safe search criteria (`query.header_and_custom`):** Header criteria (`Header`, `MessageID`, `InReplyTo`, `NoXSpam`, `IsXSpam`) always emit RFC 3501 `HEADER` with validated field names and quoted or literal-encoded operands. Size filters use typed `Larger` / `Smaller` methods rather than arbitrary raw `CUSTOM` strings.
- **Custom dialer instead of stream-context proxies (`client.proxy`):** Provide a custom `AccountConfig.Dial` (`DialFunc`) for SOCKS5, HTTP CONNECT, or private transports instead of PHP stream-context proxy arrays.
- **Pure Go IMAP4rev1 only (`protocol.legacy_ext_imap`):** Legacy `ext-imap` protocols (`legacy-imap`, `pop3`, `nntp`) are not implemented and return `ErrProtocolNotSupported`.

## Installation and configuration

See the [guide](https://github.com/bowerbird-si/laravel-go-imap/blob/main/docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Module | Framework | Lowest supported | Latest tested | Go |
| --- | --- | --- | --- | --- |
| `github.com/bowerbird-si/laravel-go-imap` | `go.laravel.com` v0.7.0 | v0.7.0 | v0.7.0 | 1.27 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
52 tests · 123 PHP fixtures · 5 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-rust-imap`](https://github.com/bowerbird-si/laravel-rust-imap): the Rust version of this package.
- [`laravel-go-mail-mime`](https://github.com/bowerbird-si/laravel-go-mail-mime): MIME email parser used for header, body, and attachment decoding.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Based on [webklex/laravel-imap](https://github.com/Webklex/laravel-imap) and [webklex/php-imap](https://github.com/Webklex/php-imap). Their MIT licence notice is in [NOTICE](NOTICE).

## Status and licence

Maintenance status: active.

<!-- kit:licence -->
Licence: [MIT](LICENSE).
<!-- /kit:licence -->

Community package, not affiliated with Laravel.
