package imap_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"testing"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

// TestDocsCookbookStreamPart verifies the cookbook recipe for inspecting
// BODYSTRUCTURE and streaming a MIME part directly to a hash writer.
func TestDocsCookbookStreamPart(t *testing.T) {
	t.Parallel()
	srv := startMockIMAPServer(t, true)
	host, port := srv.hostPort()

	cfg := imap.DefaultConfig()
	acct := imap.DefaultAccountConfig()
	acct.Host = host
	acct.Port = port
	acct.Encryption = imap.EncryptionSSL
	acct.Username = srv.validUser
	acct.Password = srv.validPass
	acct.TLSConfig = &tls.Config{RootCAs: srv.rootCAs, ServerName: "127.0.0.1"}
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
	msg, err := inbox.Query().SetFetchBody(false).GetMessageByUID(ctx, 102)
	if err != nil {
		t.Fatalf("GetMessageByUID: %v", err)
	}
	bs, err := msg.FetchBodyStructure(ctx)
	if err != nil {
		t.Fatalf("FetchBodyStructure: %v", err)
	}
	if !bs.Multipart || len(bs.Parts) < 2 {
		t.Fatalf("expected multipart BODYSTRUCTURE with >= 2 parts, got %+v", bs)
	}
	h := sha256.New()
	if _, err := msg.StreamPart(ctx, bs.Parts[0].Section, h); err != nil {
		t.Fatalf("StreamPart: %v", err)
	}
	if digest := hex.EncodeToString(h.Sum(nil)); len(digest) != 64 {
		t.Fatalf("unexpected digest %q", digest)
	}
	if msg.Subject() == "" {
		t.Fatalf("expected non-empty subject")
	}
}
