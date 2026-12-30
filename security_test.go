package imap_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

func TestSecurityTLSVerificationOnByDefault(t *testing.T) {
	t.Parallel()
	srv := startMockIMAPServer(t, true)
	host, port := srv.hostPort()

	// 1. Default config must fail against untrusted self-signed cert.
	cfg := imap.DefaultConfig()
	acct := imap.DefaultAccountConfig()
	acct.Host = host
	acct.Port = port
	acct.Encryption = imap.EncryptionSSL
	acct.Username = srv.validUser
	acct.Password = srv.validPass
	cfg.Accounts["default"] = acct

	client, err := imap.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(context.Background()); !errors.Is(err, imap.ErrConnectionFailed) {
		t.Fatalf("expected TLS verification failure (ErrConnectionFailed), got %v", err)
	}

	// 2. Setting TLSConfig.InsecureSkipVerify without UnsafeDisableTLSVerification must be rejected by Validate.
	acctBad := acct.Clone()
	acctBad.TLSConfig = &tls.Config{InsecureSkipVerify: true}
	cfgBad := cfg.Clone()
	cfgBad.Accounts["default"] = acctBad
	if _, err := imap.NewClient(cfgBad); !errors.Is(err, imap.ErrInsecureTLSRequired) {
		t.Fatalf("expected ErrInsecureTLSRequired, got %v", err)
	}

	// 3. Explicit UnsafeDisableTLSVerification = true succeeds.
	cfgUnsafe := cfg.Clone()
	cfgUnsafe.Security.UnsafeDisableTLSVerification = true
	unsafeClient, err := imap.NewClient(cfgUnsafe)
	if err != nil {
		t.Fatalf("NewClient(unsafe): %v", err)
	}
	if err := unsafeClient.Connect(context.Background()); err != nil {
		t.Fatalf("Connect(unsafe): %v", err)
	}
	_ = unsafeClient.Disconnect(context.Background())

	// 4. Trusted RootCAs succeeds with full verification enabled.
	cfgTrusted := cfg.Clone()
	acctTrusted := acct.Clone()
	acctTrusted.TLSConfig = &tls.Config{RootCAs: srv.rootCAs, ServerName: "127.0.0.1"}
	cfgTrusted.Accounts["default"] = acctTrusted
	trustedClient, err := imap.NewClient(cfgTrusted)
	if err != nil {
		t.Fatalf("NewClient(trusted): %v", err)
	}
	if err := trustedClient.Connect(context.Background()); err != nil {
		t.Fatalf("Connect(trusted): %v", err)
	}
	_ = trustedClient.Disconnect(context.Background())
}

func TestSecurityPlaintextLoginRefusedByDefault(t *testing.T) {
	t.Parallel()
	srv := startMockIMAPServer(t, false)
	host, port := srv.hostPort()

	cfg := imap.DefaultConfig()
	acct := imap.DefaultAccountConfig()
	acct.Host = host
	acct.Port = port
	acct.Encryption = imap.EncryptionNone
	acct.Username = srv.validUser
	acct.Password = srv.validPass
	cfg.Accounts["default"] = acct

	// Plaintext LOGIN must be refused by default.
	client, err := imap.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(context.Background()); !errors.Is(err, imap.ErrPlaintextLoginDisallowed) {
		t.Fatalf("expected ErrPlaintextLoginDisallowed for plaintext LOGIN, got %v", err)
	}

	// Plaintext XOAUTH2 must also be refused by default.
	cfgOAuth := cfg.Clone()
	acctOAuth := acct.Clone()
	acctOAuth.Authentication = imap.AuthOAuth
	acctOAuth.Password = srv.validToken
	cfgOAuth.Accounts["default"] = acctOAuth
	oauthClient, err := imap.NewClient(cfgOAuth)
	if err != nil {
		t.Fatalf("NewClient(oauth): %v", err)
	}
	if err := oauthClient.Connect(context.Background()); !errors.Is(err, imap.ErrPlaintextLoginDisallowed) {
		t.Fatalf("expected ErrPlaintextLoginDisallowed for plaintext XOAUTH2, got %v", err)
	}

	// Explicit UnsafeAllowPlaintextLogin = true allows plaintext LOGIN.
	cfgAllow := cfg.Clone()
	cfgAllow.Security.UnsafeAllowPlaintextLogin = true
	allowClient, err := imap.NewClient(cfgAllow)
	if err != nil {
		t.Fatalf("NewClient(allow): %v", err)
	}
	if err := allowClient.Connect(context.Background()); err != nil {
		t.Fatalf("Connect(allow): %v", err)
	}
	_ = allowClient.Disconnect(context.Background())

	// STARTTLS upgrades to encrypted and succeeds without UnsafeAllowPlaintextLogin.
	cfgStartTLS := cfg.Clone()
	acctStartTLS := acct.Clone()
	acctStartTLS.Encryption = imap.EncryptionSTARTTLS
	acctStartTLS.TLSConfig = &tls.Config{RootCAs: srv.rootCAs, ServerName: "127.0.0.1"}
	cfgStartTLS.Accounts["default"] = acctStartTLS
	stClient, err := imap.NewClient(cfgStartTLS)
	if err != nil {
		t.Fatalf("NewClient(starttls): %v", err)
	}
	if err := stClient.Connect(context.Background()); err != nil {
		t.Fatalf("Connect(starttls): %v", err)
	}
	if !stClient.Protocol().IsEncrypted() {
		t.Errorf("expected IsEncrypted() == true after STARTTLS")
	}
	_ = stClient.Disconnect(context.Background())
}

func TestSecurityCommandInjectionImpossible(t *testing.T) {
	t.Parallel()
	srv := startMockIMAPServer(t, true)
	host, port := srv.hostPort()

	cfg := imap.DefaultConfig()
	acct := imap.DefaultAccountConfig()
	acct.Host = host
	acct.Port = port
	acct.Encryption = imap.EncryptionSSL
	acct.TLSConfig = &tls.Config{RootCAs: srv.rootCAs, ServerName: "127.0.0.1"}
	acct.Username = srv.validUser
	acct.Password = srv.validPass
	cfg.Accounts["default"] = acct

	client, err := imap.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer client.Disconnect(ctx)

	inbox, err := client.GetFolder(ctx, "INBOX")
	if err != nil {
		t.Fatalf("GetFolder: %v", err)
	}

	// Attempt CRLF command injection in Subject search -> must be encoded as literal, never executed as DELETE!
	injected := "foo\"\r\nA9999 DELETE INBOX"
	if _, err := inbox.Query().Subject(injected).Search(ctx); err != nil {
		t.Fatalf("Search with CRLF literal failed unexpectedly: %v", err)
	}
	// Verify INBOX still exists on the server!
	if _, err := client.GetFolder(ctx, "INBOX"); err != nil {
		t.Fatalf("INBOX was deleted by injection!: %v", err)
	}

	// Header field name injection must be rejected outright.
	if _, err := inbox.Query().Header("Subject\r\nA9999 DELETE INBOX", "val").RawQuery(); !errors.Is(err, imap.ErrCommandInjection) {
		t.Errorf("expected ErrCommandInjection for header name, got %v", err)
	}
	// Keyword atom injection must be rejected.
	if _, err := inbox.Query().Keyword("foo\r\nLOGOUT").RawQuery(); !errors.Is(err, imap.ErrInvalidSearchCriteria) {
		t.Errorf("expected ErrInvalidSearchCriteria for keyword injection, got %v", err)
	}
	// NUL byte in search string must be rejected.
	if _, err := inbox.Query().From("inbox\x00@example.org").RawQuery(); !errors.Is(err, imap.ErrCommandInjection) {
		t.Errorf("expected ErrCommandInjection for NUL byte, got %v", err)
	}
	// Flag injection must be rejected.
	msg, err := inbox.Query().GetMessageByUID(ctx, 101)
	if err != nil {
		t.Fatalf("GetMessageByUID: %v", err)
	}
	if err := msg.SetFlag(ctx, `\Seen)\r\nA9999 DELETE INBOX`); !errors.Is(err, imap.ErrCommandInjection) {
		t.Errorf("expected ErrCommandInjection for flag injection, got %v", err)
	}
}

func TestSecurityLineAndLiteralAndNestingCaps(t *testing.T) {
	t.Parallel()
	srv := startMockIMAPServer(t, true)
	host, port := srv.hostPort()

	// 1. Oversized response line must fail with ErrLineLimitExceeded.
	srv.mu.Lock()
	srv.customLine = func(tag, cmd, rest string, w *bufio.Writer) bool {
		if cmd == "NOOP" {
			_, _ = w.WriteString("* OK " + strings.Repeat("X", 2048) + "\r\n")
			_, _ = w.WriteString(tag + " OK NOOP\r\n")
			return true
		}
		return false
	}
	srv.mu.Unlock()

	cfg := imap.DefaultConfig()
	cfg.Limits.MaxResponseLineBytes = 512
	cfg.Limits.MaxLiteralBytes = 1024
	cfg.Limits.MaxBodyStructureDepth = 8
	acct := imap.DefaultAccountConfig()
	acct.Host = host
	acct.Port = port
	acct.Encryption = imap.EncryptionSSL
	acct.TLSConfig = &tls.Config{RootCAs: srv.rootCAs, ServerName: "127.0.0.1"}
	acct.Username = srv.validUser
	acct.Password = srv.validPass
	cfg.Accounts["default"] = acct

	client, err := imap.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	if err := client.Protocol().Noop(ctx); !errors.Is(err, imap.ErrLineLimitExceeded) {
		t.Errorf("expected ErrLineLimitExceeded, got %v", err)
	}
	_ = client.Disconnect(ctx)

	// 2. Oversized literal must fail with ErrLiteralLimitExceeded before allocating.
	srv.mu.Lock()
	srv.customLine = func(tag, cmd, rest string, w *bufio.Writer) bool {
		if cmd == "UID" && strings.HasPrefix(strings.ToUpper(rest), "FETCH") {
			_, _ = w.WriteString("* 1 FETCH (UID 101 RFC822.TEXT {999999}\r\n")
			return true
		}
		return false
	}
	srv.mu.Unlock()

	client2, err := imap.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client2.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	_, _ = client2.OpenFolder(ctx, "INBOX", true)
	if _, err := client2.Protocol().Fetch(ctx, "101", []string{"RFC822.TEXT"}, imap.STUID); !errors.Is(err, imap.ErrLiteralLimitExceeded) {
		t.Errorf("expected ErrLiteralLimitExceeded, got %v", err)
	}
	_ = client2.Disconnect(ctx)

	// 3. Deeply nested BODYSTRUCTURE must fail with ErrBodyStructureDepthExceeded.
	srv.mu.Lock()
	srv.customLine = func(tag, cmd, rest string, w *bufio.Writer) bool {
		if cmd == "UID" && strings.HasPrefix(strings.ToUpper(rest), "FETCH") {
			deep := strings.Repeat("(", 30) + `"TEXT"` + strings.Repeat(")", 30)
			_, _ = w.WriteString(fmt.Sprintf("* 1 FETCH (UID 101 BODYSTRUCTURE %s)\r\n%s OK FETCH\r\n", deep, tag))
			return true
		}
		return false
	}
	srv.mu.Unlock()

	client3, err := imap.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client3.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	_, _ = client3.OpenFolder(ctx, "INBOX", true)
	if _, err := client3.Protocol().Fetch(ctx, "101", []string{"BODYSTRUCTURE"}, imap.STUID); !errors.Is(err, imap.ErrBodyStructureDepthExceeded) {
		t.Errorf("expected ErrBodyStructureDepthExceeded, got %v", err)
	}
	_ = client3.Disconnect(ctx)
}

func TestSecurityAttachmentPathTraversalAndSymlinkBlocked(t *testing.T) {
	t.Parallel()
	raw := "From: Archive <archive@example.org>\r\n" +
		"Subject: Traversal Test\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n" +
		"--b\r\n" +
		"Content-Type: application/pdf; name=\"../../etc/passwd.pdf\"\r\n" +
		"Content-Disposition: attachment; filename=\"../../etc/passwd.pdf\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" +
		"JVBERi0xLjQK\r\n" +
		"--b--\r\n"

	msg, err := imap.ParseMessageString(raw)
	if err != nil {
		t.Fatalf("ParseMessageString: %v", err)
	}
	if len(msg.Attachments) != 1 {
		t.Fatalf("expected 1 attachment, got %d", len(msg.Attachments))
	}
	att := msg.Attachments[0]
	safe := att.SafeFilename()
	if strings.Contains(safe, "..") || strings.ContainsAny(safe, `/\`) {
		t.Fatalf("SafeFilename leaked traversal: %q", safe)
	}

	dir := t.TempDir()
	savedPath, err := att.Save(dir)
	if err != nil {
		t.Fatalf("Save default safe filename: %v", err)
	}
	if filepath.Dir(savedPath) != dir {
		t.Fatalf("saved file escaped target dir: %q vs %q", savedPath, dir)
	}

	// Explicit traversal custom filenames must be rejected with ErrPathTraversal.
	for _, bad := range []string{"../escape.txt", "/etc/passwd", `sub\file.txt`, "sub/file.txt", "bad\x00name.txt", ".."} {
		if _, err := att.Save(dir, bad); !errors.Is(err, imap.ErrPathTraversal) {
			t.Errorf("Save(dir, %q) = %v, want ErrPathTraversal", bad, err)
		}
	}

	// Symlink pointing outside dir must be rejected by os.OpenRoot.
	outside := filepath.Join(t.TempDir(), "outside.txt")
	linkName := "escape-link.txt"
	if err := os.Symlink(outside, filepath.Join(dir, linkName)); err == nil {
		if _, err := att.Save(dir, linkName); err == nil {
			t.Errorf("expected Save over escaping symlink to fail, but it succeeded")
		}
		if _, statErr := os.Stat(outside); statErr == nil {
			t.Errorf("Save followed symlink outside target directory and created %s", outside)
		}
	}
}

func TestSecurityCredentialRedaction(t *testing.T) {
	t.Parallel()
	srv := startMockIMAPServer(t, true)
	host, port := srv.hostPort()

	secret := "super-secret-pass-987654"
	srv.validPass = secret

	var traces bytes.Buffer
	cfg := imap.DefaultConfig()
	cfg.Options.Debug = true
	cfg.Options.DebugFunc = func(dir, line string) {
		fmt.Fprintf(&traces, "%s %s\n", dir, line)
	}
	acct := imap.DefaultAccountConfig()
	acct.Host = host
	acct.Port = port
	acct.Encryption = imap.EncryptionSSL
	acct.TLSConfig = &tls.Config{RootCAs: srv.rootCAs, ServerName: "127.0.0.1"}
	acct.Username = srv.validUser
	acct.Password = secret
	cfg.Accounts["default"] = acct

	if strings.Contains(acct.String(), secret) || strings.Contains(acct.GoString(), secret) || strings.Contains(acct.LogValue().String(), secret) {
		t.Errorf("AccountConfig formatting leaked password")
	}
	rawJSON, err := json.Marshal(acct)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	if strings.Contains(string(rawJSON), secret) {
		t.Errorf("AccountConfig JSON leaked password: %s", string(rawJSON))
	}

	client, err := imap.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(context.Background()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	_ = client.Disconnect(context.Background())

	if strings.Contains(traces.String(), secret) {
		t.Errorf("debug wire trace leaked password: %s", traces.String())
	}
	if !strings.Contains(traces.String(), "LOGIN [REDACTED]") {
		t.Errorf("expected LOGIN [REDACTED] in wire trace, got: %s", traces.String())
	}
}

func TestSecurityIdleTimeoutAndCancel(t *testing.T) {
	t.Parallel()
	srv := startMockIMAPServer(t, true)
	host, port := srv.hostPort()

	cfg := imap.DefaultConfig()
	acct := imap.DefaultAccountConfig()
	acct.Host = host
	acct.Port = port
	acct.Encryption = imap.EncryptionSSL
	acct.TLSConfig = &tls.Config{RootCAs: srv.rootCAs, ServerName: "127.0.0.1"}
	acct.Username = srv.validUser
	acct.Password = srv.validPass
	cfg.Accounts["default"] = acct

	client, err := imap.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx := context.Background()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer client.Disconnect(ctx)

	inbox, err := client.GetFolder(ctx, "INBOX")
	if err != nil {
		t.Fatalf("GetFolder: %v", err)
	}

	// Short IDLE timeout must return ErrIdleTimeout cleanly.
	err = inbox.Idle(ctx, nil, imap.WithIdleTimeout(150*time.Millisecond))
	if !errors.Is(err, imap.ErrIdleTimeout) {
		t.Errorf("expected ErrIdleTimeout, got %v", err)
	}
}
