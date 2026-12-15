# laravel-go-imap

Go port of [`webklex/laravel-imap`](https://github.com/Webklex/laravel-imap) and [`webklex/php-imap`](https://github.com/Webklex/php-imap): RFC 3501 IMAP4rev1 client for Go and Laravel for Go.

It connects over implicit TLS or `STARTTLS`, authenticates with `LOGIN` or `XOAUTH2`, lists and manages folders, builds injection-safe search queries, parses MIME messages and attachments with bounded memory, supports `IDLE`, and ships a framework-free core package (`imap`) alongside a Laravel for Go adapter (`laravelimap`).

| If you want to... | Read |
| --- | --- |
| Install the module, connect, and fetch your first messages | [Getting started](getting-started.md) |
| Search mailboxes, work with MIME bodies, attachments, flags, and IDLE | [Queries and messages](queries-and-messages.md) |
| Configure accounts, TLS, resource limits, and Laravel environment variables | [Configuration](configuration.md) |
| Follow end-to-end recipes for attachment saving, streaming, and IDLE workers | [Cookbook](cookbook.md) |
| Map PHP `webklex/laravel-imap` and `webklex/php-imap` calls to Go | [Migrating from PHP](migrating-from-php.md) |
| Diagnose TLS, authentication, framing, date, or IDLE errors | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, TLS defaults, injection prevention, and path safety | [Security](security.md) |

See the [README](../README.md#differences-from-php) for the summary of deliberate differences from the PHP packages.

Community package, not affiliated with Laravel.
