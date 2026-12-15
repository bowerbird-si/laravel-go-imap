package laravelimap_test

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"

	laravel "go.laravel.com"
	"go.laravel.com/event"
	"go.laravel.com/laraveltest"
	"go.laravel.com/storage"

	imap "github.com/bowerbird-si/laravel-go-imap"
	"github.com/bowerbird-si/laravel-go-imap/laravelimap"
)

func TestPackageRegistrationEnvAndFacade(t *testing.T) {
	t.Parallel()
	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{
			laravelimap.New(func(cfg *laravelimap.Config) {
				acct := imap.DefaultAccountConfig()
				acct.Host = "mail.example.test"
				acct.Port = 993
				acct.Username = "support@example.test"
				acct.Password = "secret-support-pass"
				cfg.Accounts["support"] = acct
			}),
		},
	}, laraveltest.FakeDisk("local"), laraveltest.Env(map[string]string{
		"IMAP_HOST":       "imap.example.test",
		"IMAP_PORT":       "993",
		"IMAP_ENCRYPTION": "ssl",
		"IMAP_USERNAME":   "alice@example.test",
		"IMAP_PASSWORD":   "top-secret-password",
		"IMAP_TIMEOUT":    "15",
	}))

	ctx := app.Context()
	cfg := laravelimap.ConfigFrom(ctx)
	if cfg.Accounts["default"].Host != "imap.example.test" || cfg.Accounts["default"].Port != 993 {
		t.Fatalf("default account mismatch: %+v", cfg.Accounts["default"])
	}
	if strings.Contains(cfg.String(), "top-secret-password") || strings.Contains(cfg.LogValue().String(), "top-secret-password") {
		t.Errorf("Config formatting leaked password")
	}

	if laravelimap.Manager(ctx) == nil {
		t.Fatalf("Manager(ctx) returned nil")
	}
	defaultClient, err := laravelimap.Client(ctx)
	if err != nil || defaultClient.AccountConfig().Username != "alice@example.test" {
		t.Fatalf("Client(ctx): err=%v", err)
	}
	supportClient, err := laravelimap.Account(ctx, "support")
	if err != nil || supportClient.AccountConfig().Host != "mail.example.test" {
		t.Fatalf("Account(ctx, support): err=%v", err)
	}
	adhoc, err := laravelimap.Make(ctx, imap.DefaultAccountConfig())
	if err != nil || adhoc == nil {
		t.Fatalf("Make: err=%v", err)
	}
}

func TestConfigRejectsSilentValidateCertFalse(t *testing.T) {
	_, err := laravel.New(laravel.Options{
		Packages: []laravel.Package{laravelimap.New()},
	})
	if err != nil {
		t.Fatalf("default laravel.New should succeed: %v", err)
	}

	// Simulate IMAP_VALIDATE_CERT=false without IMAP_UNSAFE_DISABLE_TLS_VERIFICATION=true.
	t.Setenv("IMAP_VALIDATE_CERT", "false")
	if _, err := laravel.New(laravel.Options{
		Packages: []laravel.Package{laravelimap.New()},
	}); err == nil {
		t.Fatalf("expected startup error when IMAP_VALIDATE_CERT=false without explicit unsafe opt-in")
	}
}

func TestStoreAttachmentAndEventDispatching(t *testing.T) {
	t.Parallel()
	var gotFlagEvent bool
	app := laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{laravelimap.New()},
		Listeners: []laravel.Listener{
			laravel.Listen(func(_ context.Context, e laravelimap.FlagNewEvent) error {
				if e.Flag == `\Flagged` {
					gotFlagEvent = true
				}
				return nil
			}),
		},
	}, laraveltest.FakeDisk("local"))

	ctx := app.Context()
	if err := event.Dispatch(ctx, laravelimap.FlagNewEvent{Flag: `\Flagged`}); err != nil {
		t.Fatalf("event.Dispatch: %v", err)
	}
	if !gotFlagEvent {
		t.Errorf("expected FlagNewEvent listener to fire")
	}

	raw := "From: Alice <alice@example.test>\r\n" +
		"Subject: Attachment\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n" +
		"--b\r\n" +
		"Content-Type: application/pdf\r\n" +
		"Content-Disposition: attachment; filename=\"../../etc/report.pdf\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" +
		"JVBERi0xLjQK\r\n" +
		"--b--\r\n"

	msg, err := imap.ParseMessageString(raw)
	if err != nil || len(msg.Attachments) != 1 {
		t.Fatalf("ParseMessageString: err=%v, atts=%d", err, len(msg.Attachments))
	}
	stored, err := laravelimap.StoreAttachment(ctx, msg.Attachments[0], "mail/101")
	if err != nil {
		t.Fatalf("StoreAttachment: %v", err)
	}
	if stored.Path != "mail/101/report.pdf" || stored.SafeFilename != "report.pdf" {
		t.Fatalf("unexpected StoredAttachment: %+v", stored)
	}
	gotBytes, err := storage.From(ctx).Get(ctx, stored.Path)
	if err != nil || string(gotBytes) != "%PDF-1.4\n" {
		t.Fatalf("storage.Get: err=%v, bytes=%q", err, string(gotBytes))
	}

	// Reject traversal directory.
	if _, err := laravelimap.StoreAttachment(ctx, msg.Attachments[0], "../escape"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("expected fs.ErrInvalid for traversal dir, got %v", err)
	}
}

func TestIdleCommandMetadata(t *testing.T) {
	t.Parallel()
	cmd := laravelimap.NewIdleCommand()
	if cmd.Name() != "imap:idle" {
		t.Errorf("Name() = %q, want imap:idle", cmd.Name())
	}
	if !cmd.LongRunning() {
		t.Errorf("LongRunning() = false, want true")
	}
	if cmd.Description() == "" {
		t.Errorf("Description() must not be empty")
	}
}
