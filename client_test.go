package imap_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"testing"
	"time"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

func newTestClient(t *testing.T, srv *mockIMAPServer, enc imap.Encryption) *imap.Client {
	t.Helper()
	host, port := srv.hostPort()
	cfg := imap.DefaultConfig()
	acct := imap.DefaultAccountConfig()
	acct.Host = host
	acct.Port = port
	acct.Encryption = enc
	acct.Username = srv.validUser
	acct.Password = srv.validPass
	acct.TLSConfig = &tls.Config{RootCAs: srv.rootCAs, ServerName: "127.0.0.1"}
	cfg.Accounts["default"] = acct
	c, err := imap.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func TestClientEndToEndFoldersSearchMessagesFlagsAndMove(t *testing.T) {
	t.Parallel()
	srv := startMockIMAPServer(t, true)
	ctx := context.Background()

	// ClientManager resolves named accounts and ad-hoc Make clients.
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

	mgr, err := imap.NewClientManager(cfg)
	if err != nil {
		t.Fatalf("NewClientManager: %v", err)
	}
	var events []imap.EventKind
	mgr.SetEventHook(func(ev imap.Event) {
		events = append(events, ev.Kind)
	})

	client, err := mgr.DefaultAccount()
	if err != nil {
		t.Fatalf("DefaultAccount: %v", err)
	}
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer client.Disconnect(ctx)

	if !client.IsConnected(ctx) {
		t.Fatalf("expected IsConnected() == true")
	}

	// Capabilities, ID, Quota.
	caps, err := client.Capabilities(ctx)
	if err != nil || len(caps) == 0 {
		t.Fatalf("Capabilities: %v, caps=%v", err, caps)
	}
	idResp, err := client.ID(ctx, map[string]string{"name": "laravel-go-imap"})
	if err != nil || idResp["name"] != "MockIMAP" {
		t.Fatalf("ID: %v, resp=%v", err, idResp)
	}
	q, err := client.GetQuota(ctx)
	if err != nil || len(q.Resources) != 2 {
		t.Fatalf("GetQuota: %v, q=%+v", err, q)
	}
	qr, err := client.GetQuotaRoot(ctx, "INBOX")
	if err != nil || len(qr.Resources) != 1 {
		t.Fatalf("GetQuotaRoot: %v, qr=%+v", err, qr)
	}

	// Folders (hierarchical + status).
	folders, err := client.GetFoldersWithStatus(ctx, true, "", false)
	if err != nil || len(folders) == 0 {
		t.Fatalf("GetFoldersWithStatus: %v, len=%d", err, len(folders))
	}
	inbox, err := client.GetFolder(ctx, "INBOX")
	if err != nil {
		t.Fatalf("GetFolder(INBOX): %v", err)
	}
	st, err := inbox.FolderStatus(ctx)
	if err != nil || st.Messages != 2 || st.Unseen != 1 {
		t.Fatalf("FolderStatus: %v, st=%+v", err, st)
	}

	// Search & Fetch with MIME body + inline + attachment + extensions.
	col, err := inbox.Query("X-GM-MSGID").Unseen().Get(ctx)
	if err != nil {
		t.Fatalf("Query().Unseen().Get(): %v", err)
	}
	if col.Len() != 1 {
		t.Fatalf("expected 1 unseen message, got %d", col.Len())
	}
	msg := col.First()
	if msg.UID != 102 {
		t.Errorf("UID = %d, want 102", msg.UID)
	}
	if msg.Subject() != "Café Invoice" {
		t.Errorf("Subject = %q, want %q", msg.Subject(), "Café Invoice")
	}
	if !msg.HasTextBody() || !strings.Contains(msg.TextBody(), "See attached invoice.") {
		t.Errorf("TextBody = %q", msg.TextBody())
	}
	if !msg.HasHTMLBody() || !strings.Contains(msg.HTMLBody(), "cid:logo1") {
		t.Errorf("HTMLBody = %q", msg.HTMLBody())
	}
	embedded := msg.HTMLBodyWithEmbeddedBase64Images()
	if !strings.Contains(embedded, "data:image/png;base64,") {
		t.Errorf("HTMLBodyWithEmbeddedBase64Images did not inline cid: %q", embedded)
	}
	if len(msg.Attachments) != 2 {
		t.Fatalf("expected 2 attachments (inline logo + pdf), got %d", len(msg.Attachments))
	}

	// BODYSTRUCTURE fetch & streaming body fetch.
	bs, err := msg.FetchBodyStructure(ctx)
	if err != nil || !bs.Multipart || len(bs.Parts) != 2 {
		t.Fatalf("FetchBodyStructure: %v, bs=%+v", err, bs)
	}
	var streamed bytes.Buffer
	n, err := msg.StreamBody(ctx, &streamed)
	if err != nil || n == 0 || !strings.Contains(streamed.String(), "See attached invoice.") {
		t.Fatalf("StreamBody: err=%v, n=%d", err, n)
	}

	// Flags: SetFlag / UnsetFlag.
	if err := msg.SetFlag(ctx, `\Flagged`); err != nil {
		t.Fatalf("SetFlag: %v", err)
	}
	if !msg.HasFlag("flagged") {
		t.Errorf("expected flagged flag after SetFlag")
	}
	if err := msg.UnsetFlag(ctx, `\Flagged`); err != nil {
		t.Fatalf("UnsetFlag: %v", err)
	}
	if msg.HasFlag("flagged") {
		t.Errorf("expected flagged removed after UnsetFlag")
	}

	// Pagination & Chunked.
	page, err := inbox.Query().All().SetFetchOrderDesc().Paginate(ctx, 1, 1)
	if err != nil || page.Total != 2 || len(page.Items) != 1 || page.Items[0].UID != 102 {
		t.Fatalf("Paginate desc: err=%v, page=%+v", err, page)
	}
	var chunkCount int
	if err := inbox.Query().All().Chunked(ctx, 1, 1, func(batch *imap.MessageCollection, p int) error {
		chunkCount += batch.Len()
		return nil
	}); err != nil || chunkCount != 2 {
		t.Fatalf("Chunked: err=%v, count=%d", err, chunkCount)
	}

	// Threading across INBOX.
	thread, err := msg.Thread(ctx, inbox, nil)
	if err != nil || len(thread) != 2 {
		t.Fatalf("Thread: err=%v, len=%d", err, len(thread))
	}

	// Folder create, append, rename, subscribe/unsubscribe, delete.
	created, err := client.CreateFolder(ctx, "INBOX/Entwürfe", false)
	if err != nil {
		t.Fatalf("CreateFolder: %v", err)
	}
	if created.FullName != "INBOX/Entwürfe" {
		t.Errorf("created.FullName = %q, want INBOX/Entwürfe", created.FullName)
	}
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	if err := created.AppendMessage(ctx, []byte("Subject: Draft\r\n\r\nHello"), []string{`\Draft`}, &now); err != nil {
		t.Fatalf("AppendMessage: %v", err)
	}
	if err := created.Subscribe(ctx); err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	if err := created.Unsubscribe(ctx); err != nil {
		t.Fatalf("Unsubscribe: %v", err)
	}
	if err := created.Rename(ctx, "INBOX/Archive", false); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if err := created.Delete(ctx, false); err != nil {
		t.Fatalf("Delete folder: %v", err)
	}

	// Copy & Move (with RFC 4315 fallback when server rejects MOVE).
	if err := msg.Copy(ctx, "INBOX/Sent", false); err != nil {
		t.Fatalf("Copy: %v", err)
	}
	srv.mu.Lock()
	srv.allowMove = false
	srv.mu.Unlock()
	if err := msg.Move(ctx, "INBOX/Trash", false); err != nil {
		t.Fatalf("Move (RFC 4315 fallback): %v", err)
	}
	if len(events) == 0 {
		t.Errorf("expected lifecycle events to be emitted")
	}
}

func TestClientXOAuth2Authentication(t *testing.T) {
	t.Parallel()
	srv := startMockIMAPServer(t, true)
	host, port := srv.hostPort()

	cfg := imap.DefaultConfig()
	acct := imap.DefaultAccountConfig()
	acct.Host = host
	acct.Port = port
	acct.Encryption = imap.EncryptionSSL
	acct.Authentication = imap.AuthOAuth
	acct.Username = srv.validUser
	acct.Password = srv.validToken
	acct.TLSConfig = &tls.Config{RootCAs: srv.rootCAs, ServerName: "127.0.0.1"}
	cfg.Accounts["default"] = acct

	client, err := imap.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(context.Background()); err != nil {
		t.Fatalf("XOAUTH2 Connect failed: %v", err)
	}
	_ = client.Disconnect(context.Background())

	// Invalid token must fail with ErrAuthFailed after handling server challenge.
	acct.Password = "wrong-token"
	cfg.Accounts["default"] = acct
	badClient, err := imap.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := badClient.Connect(context.Background()); !errors.Is(err, imap.ErrAuthFailed) {
		t.Fatalf("expected ErrAuthFailed for bad XOAUTH2 token, got %v", err)
	}
}

func TestFolderIdleReceivesNewMessage(t *testing.T) {
	t.Parallel()
	srv := startMockIMAPServer(t, true)
	client := newTestClient(t, srv, imap.EncryptionSSL)
	ctx := context.Background()
	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer client.Disconnect(ctx)

	inbox, err := client.GetFolder(ctx, "INBOX")
	if err != nil {
		t.Fatalf("GetFolder: %v", err)
	}

	stopSentinel := errors.New("stop idle")
	srv.mu.Lock()
	box := srv.folders["INBOX"]
	arrival := box.messages[1]
	box.messages = box.messages[:1]
	srv.mu.Unlock()
	go func() {
		select {
		case <-srv.idleReady:
		case <-time.After(3 * time.Second):
			return
		}
		srv.mu.Lock()
		box.messages = append(box.messages, arrival)
		srv.mu.Unlock()
		srv.idleNotify <- 2
	}()

	var received *imap.Message
	err = inbox.Idle(ctx, func(m *imap.Message) error {
		received = m
		return stopSentinel
	}, imap.WithIdleTimeout(2*time.Second))
	if !errors.Is(err, stopSentinel) {
		t.Fatalf("expected stopSentinel, got %v", err)
	}
	if received == nil || received.UID != 102 {
		t.Fatalf("expected message UID 102 from IDLE, got %+v", received)
	}

	// Server without IDLE capability must return ErrNotSupportedCapability.
	srv.mu.Lock()
	srv.allowIdle = false
	srv.mu.Unlock()
	if err := inbox.Idle(ctx, nil); !errors.Is(err, imap.ErrNotSupportedCapability) {
		t.Errorf("expected ErrNotSupportedCapability when IDLE unsupported, got %v", err)
	}
}
