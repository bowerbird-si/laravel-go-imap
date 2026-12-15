package imap_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

func loadFixture[T any](t *testing.T, name string) T {
	t.Helper()
	p := filepath.Join("testdata", "conformance", name)
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read fixture %s: %v", p, err)
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("parse fixture %s: %v", p, err)
	}
	return out
}

// ---------------------------------------------------------------------------
// 1. config-defaults.json (25 cases)
// ---------------------------------------------------------------------------

type configDefaultsFixture struct {
	Cases []struct {
		ID      string          `json:"id"`
		Key     string          `json:"key"`
		Account string          `json:"account"`
		Value   json.RawMessage `json:"value"`
		Values  json.RawMessage `json:"values"`
		Default map[string]any  `json:"default"`
		Billing map[string]any  `json:"billing"`
		Adhoc   map[string]any  `json:"adhoc"`
	} `json:"cases"`
}

func TestConformanceConfigDefaults(t *testing.T) {
	t.Parallel()
	fx := loadFixture[configDefaultsFixture](t, "config-defaults.json")
	if len(fx.Cases) != 25 {
		t.Fatalf("expected 25 config-defaults cases, got %d", len(fx.Cases))
	}

	def := imap.DefaultConfig()
	acctDef := imap.DefaultAccountConfig()

	for _, tc := range fx.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			switch tc.ID {
			case "cfg-date-format":
				if def.DateFormat != "02-Jan-2006" {
					t.Errorf("[%s] DateFormat = %q, want 02-Jan-2006 (PHP d-M-Y)", tc.ID, def.DateFormat)
				}
			case "cfg-default-account":
				var want string
				_ = json.Unmarshal(tc.Value, &want)
				if def.DefaultAccount != want {
					t.Errorf("[%s] DefaultAccount = %q, want %q", tc.ID, def.DefaultAccount, want)
				}
			case "cfg-security":
				var want struct {
					DetectSpoofing          bool `json:"detect_spoofing"`
					DetectSpoofingException bool `json:"detect_spoofing_exception"`
					SanitizeFilenames       bool `json:"sanitize_filenames"`
				}
				_ = json.Unmarshal(tc.Value, &want)
				if def.Security.DetectSpoofing != want.DetectSpoofing ||
					def.Security.DetectSpoofingError != want.DetectSpoofingException ||
					def.Security.SanitizeFilenames != want.SanitizeFilenames {
					t.Errorf("[%s] Security = %+v, want %+v", tc.ID, def.Security, want)
				}
			case "cfg-account-default", "cfg-laravel-account-default":
				var want struct {
					Host         string `json:"host"`
					Port         int    `json:"port"`
					Protocol     string `json:"protocol"`
					Encryption   string `json:"encryption"`
					ValidateCert bool   `json:"validate_cert"`
					Password     string `json:"password"`
					RFC          string `json:"rfc"`
					Timeout      int    `json:"timeout"`
				}
				_ = json.Unmarshal(tc.Value, &want)
				if acctDef.Host != want.Host ||
					acctDef.Port != want.Port ||
					acctDef.Protocol != want.Protocol ||
					string(acctDef.Encryption) != want.Encryption ||
					acctDef.Password != want.Password ||
					def.Security.UnsafeDisableTLSVerification == want.ValidateCert ||
					int(acctDef.Timeout.Seconds()) != want.Timeout {
					t.Errorf("[%s] DefaultAccountConfig mismatch: got %+v, want %+v", tc.ID, acctDef, want)
				}
				if want.RFC != "" && acctDef.EffectiveRFC() != want.RFC {
					t.Errorf("[%s] RFC = %q, want %q", tc.ID, acctDef.EffectiveRFC(), want.RFC)
				}
			case "cfg-options-delimiter":
				var want string
				_ = json.Unmarshal(tc.Value, &want)
				if def.Options.Delimiter != want {
					t.Errorf("[%s] Delimiter = %q, want %q", tc.ID, def.Options.Delimiter, want)
				}
			case "cfg-options-fetch":
				var want int
				_ = json.Unmarshal(tc.Value, &want)
				if int(def.Options.Fetch) != want {
					t.Errorf("[%s] Fetch = %d, want %d", tc.ID, def.Options.Fetch, want)
				}
			case "cfg-options-sequence":
				var want int
				_ = json.Unmarshal(tc.Value, &want)
				if int(def.Options.Sequence) != want {
					t.Errorf("[%s] Sequence = %d, want %d", tc.ID, def.Options.Sequence, want)
				}
			case "cfg-options-fetch-body":
				var want bool
				_ = json.Unmarshal(tc.Value, &want)
				if def.Options.FetchBody != want {
					t.Errorf("[%s] FetchBody = %v, want %v", tc.ID, def.Options.FetchBody, want)
				}
			case "cfg-options-fetch-flags":
				var want bool
				_ = json.Unmarshal(tc.Value, &want)
				if def.Options.FetchFlags != want {
					t.Errorf("[%s] FetchFlags = %v, want %v", tc.ID, def.Options.FetchFlags, want)
				}
			case "cfg-options-soft-fail":
				var want bool
				_ = json.Unmarshal(tc.Value, &want)
				if def.Options.SoftFail != want {
					t.Errorf("[%s] SoftFail = %v, want %v", tc.ID, def.Options.SoftFail, want)
				}
			case "cfg-options-rfc822":
				if acctDef.EffectiveRFC() != "RFC822" {
					t.Errorf("[%s] EffectiveRFC = %q, want RFC822", tc.ID, acctDef.EffectiveRFC())
				}
			case "cfg-options-debug":
				var want bool
				_ = json.Unmarshal(tc.Value, &want)
				if def.Options.Debug != want {
					t.Errorf("[%s] Debug = %v, want %v", tc.ID, def.Options.Debug, want)
				}
			case "cfg-options-unescaped-search-dates":
				var want bool
				_ = json.Unmarshal(tc.Value, &want)
				if def.Options.UnescapedSearchDates != want {
					t.Errorf("[%s] UnescapedSearchDates = %v, want %v", tc.ID, def.Options.UnescapedSearchDates, want)
				}
			case "cfg-options-uid-cache":
				var want bool
				_ = json.Unmarshal(tc.Value, &want)
				if def.Options.UIDCache != want {
					t.Errorf("[%s] UIDCache = %v, want %v", tc.ID, def.Options.UIDCache, want)
				}
			case "cfg-options-message-key":
				var want string
				_ = json.Unmarshal(tc.Value, &want)
				if string(def.Options.MessageKey) != want {
					t.Errorf("[%s] MessageKey = %q, want %q", tc.ID, def.Options.MessageKey, want)
				}
			case "cfg-options-fetch-order":
				var want string
				_ = json.Unmarshal(tc.Value, &want)
				if string(def.Options.FetchOrder) != want {
					t.Errorf("[%s] FetchOrder = %q, want %q", tc.ID, def.Options.FetchOrder, want)
				}
			case "cfg-options-dispositions":
				var want []string
				_ = json.Unmarshal(tc.Value, &want)
				if !slices.Equal(def.Options.Dispositions, want) {
					t.Errorf("[%s] Dispositions = %v, want %v", tc.ID, def.Options.Dispositions, want)
				}
			case "cfg-options-common-folders":
				var want struct {
					Root  string `json:"root"`
					Junk  string `json:"junk"`
					Draft string `json:"draft"`
					Sent  string `json:"sent"`
					Trash string `json:"trash"`
				}
				_ = json.Unmarshal(tc.Value, &want)
				cf := def.Options.CommonFolders
				if cf.Root != want.Root || cf.Junk != want.Junk || cf.Draft != want.Draft || cf.Sent != want.Sent || cf.Trash != want.Trash {
					t.Errorf("[%s] CommonFolders = %+v, want %+v", tc.ID, cf, want)
				}
			case "cfg-decoding-options":
				// Go always decodes headers, message bodies, and attachment filenames to UTF-8.
				var want map[string]string
				_ = json.Unmarshal(tc.Value, &want)
				for _, k := range []string{"header", "message", "attachment"} {
					if want[k] != "utf-8" {
						t.Errorf("[%s] unexpected fixture decoding option %s=%q", tc.ID, k, want[k])
					}
				}
			case "cfg-flags":
				var want []string
				_ = json.Unmarshal(tc.Value, &want)
				if !slices.Equal(def.Options.AvailableFlags, want) {
					t.Errorf("[%s] AvailableFlags = %v, want %v", tc.ID, def.Options.AvailableFlags, want)
				}
			case "cfg-merge-inherit-default":
				cfg := imap.DefaultConfig()
				cfg.Accounts["support"] = imap.AccountConfig{
					Host:     "mail.example.test",
					Username: "support@example.test",
				}
				got, err := cfg.AccountConfig("support")
				if err != nil {
					t.Fatalf("[%s] AccountConfig: %v", tc.ID, err)
				}
				if got.Host != "mail.example.test" || got.Port != 993 || got.Protocol != "imap" ||
					got.Encryption != imap.EncryptionSSL || got.Username != "support@example.test" ||
					got.RFC != "RFC822" || got.Timeout != 30*time.Second {
					t.Errorf("[%s] inherited account mismatch: %+v", tc.ID, got)
				}
			case "cfg-merge-disable-default-inherit":
				cfg := imap.DefaultConfig()
				cfg.DisableDefaultInherit = true
				cfg.Accounts["isolated"] = imap.AccountConfig{
					Host: "isolated.example.test",
					Port: 1993,
				}
				got, err := cfg.AccountConfig("isolated")
				if err != nil {
					t.Fatalf("[%s] AccountConfig: %v", tc.ID, err)
				}
				if got.Host != "isolated.example.test" || got.Port != 1993 || got.Encryption != "" || got.Username != "" {
					t.Errorf("[%s] isolated account mismatch: %+v", tc.ID, got)
				}
			case "cfg-merge-replace-sequential-flags":
				cfg := imap.DefaultConfig()
				cfg.Options.AvailableFlags = []string{"seen", "flagged"}
				cfg.Options.Dispositions = []string{"attachment"}
				if !slices.Equal(cfg.Options.AvailableFlags, []string{"seen", "flagged"}) ||
					!slices.Equal(cfg.Options.Dispositions, []string{"attachment"}) ||
					cfg.Options.FetchOrder != imap.FetchOrderAsc {
					t.Errorf("[%s] sequential slice replacement mismatch: %+v", tc.ID, cfg.Options)
				}
			case "cfg-manager-make-and-account":
				cfg := imap.DefaultConfig()
				cfg.Accounts["default"] = imap.AccountConfig{
					Host:       "imap.example.test",
					Port:       993,
					Encryption: imap.EncryptionSSL,
					Username:   "alice@example.test",
				}
				cfg.Accounts["billing"] = imap.AccountConfig{
					Host:       "billing.example.test",
					Port:       143,
					Encryption: imap.EncryptionSTARTTLS,
					Username:   "billing@example.test",
				}
				mgr, err := imap.NewClientManager(cfg)
				if err != nil {
					t.Fatalf("[%s] NewClientManager: %v", tc.ID, err)
				}
				defClient, err := mgr.DefaultAccount()
				if err != nil {
					t.Fatalf("[%s] DefaultAccount: %v", tc.ID, err)
				}
				billClient, err := mgr.Account("billing")
				if err != nil {
					t.Fatalf("[%s] Account(billing): %v", tc.ID, err)
				}
				adhocClient, err := mgr.Make(imap.AccountConfig{
					Host:       "adhoc.example.test",
					Port:       993,
					Encryption: imap.EncryptionSSL,
					Username:   "adhoc@example.test",
				})
				if err != nil {
					t.Fatalf("[%s] Make: %v", tc.ID, err)
				}
				if defClient.AccountConfig().Host != "imap.example.test" || defClient.AccountConfig().Username != "alice@example.test" {
					t.Errorf("[%s] default client mismatch: %+v", tc.ID, defClient.AccountConfig())
				}
				if billClient.AccountConfig().Host != "billing.example.test" || billClient.AccountConfig().Port != 143 || billClient.AccountConfig().Encryption != imap.EncryptionSTARTTLS {
					t.Errorf("[%s] billing client mismatch: %+v", tc.ID, billClient.AccountConfig())
				}
				if adhocClient.AccountConfig().Host != "adhoc.example.test" || adhocClient.AccountConfig().Username != "adhoc@example.test" {
					t.Errorf("[%s] adhoc client mismatch: %+v", tc.ID, adhocClient.AccountConfig())
				}
			default:
				t.Errorf("unhandled config-defaults case %q", tc.ID)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 2. utf7-encoding.json (20 cases)
// ---------------------------------------------------------------------------

type utf7EncodingFixture struct {
	Cases []struct {
		ID        string  `json:"id"`
		UTF8      string  `json:"utf8"`
		UTF7IMAP  string  `json:"utf7_imap"`
		Roundtrip string  `json:"roundtrip"`
		Input     *string `json:"input"`
		Fallback  string  `json:"fallback"`
		Resolved  string  `json:"resolved"`
	} `json:"cases"`
}

func TestConformanceUTF7AndEncoding(t *testing.T) {
	t.Parallel()
	fx := loadFixture[utf7EncodingFixture](t, "utf7-encoding.json")
	if len(fx.Cases) != 20 {
		t.Fatalf("expected 20 utf7-encoding cases, got %d", len(fx.Cases))
	}

	for _, tc := range fx.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			if strings.HasPrefix(tc.ID, "utf7-") {
				encoded := imap.EncodeUTF7IMAP(tc.UTF8)
				if encoded != tc.UTF7IMAP {
					t.Errorf("[%s] EncodeUTF7IMAP(%q) = %q, want %q", tc.ID, tc.UTF8, encoded, tc.UTF7IMAP)
				}
				decoded, err := imap.DecodeUTF7IMAP(tc.UTF7IMAP)
				if err != nil {
					t.Fatalf("[%s] DecodeUTF7IMAP(%q): %v", tc.ID, tc.UTF7IMAP, err)
				}
				if decoded != tc.Roundtrip {
					t.Errorf("[%s] DecodeUTF7IMAP(%q) = %q, want %q", tc.ID, tc.UTF7IMAP, decoded, tc.Roundtrip)
				}
				return
			}
			in := ""
			if tc.Input != nil {
				in = *tc.Input
			}
			got := imap.ResolveEncodingAlias(in, tc.Fallback)
			if got != tc.Resolved {
				t.Errorf("[%s] ResolveEncodingAlias(%q, %q) = %q, want %q", tc.ID, in, tc.Fallback, got, tc.Resolved)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 3. query-builder.json (43 cases)
// ---------------------------------------------------------------------------

type queryBuilderFixture struct {
	Cases []struct {
		ID           string `json:"id"`
		OK           bool   `json:"ok"`
		Compiled     string `json:"compiled"`
		FetchOptions int    `json:"fetch_options"`
		FetchBody    bool   `json:"fetch_body"`
		FetchFlags   bool   `json:"fetch_flags"`
		FetchOrder   string `json:"fetch_order"`
		Limit        *int   `json:"limit"`
		Page         int    `json:"page"`
		Sequence     int    `json:"sequence"`
		ErrorClass   string `json:"error_class"`
	} `json:"cases"`
}

func TestConformanceQueryBuilder(t *testing.T) {
	t.Parallel()
	fx := loadFixture[queryBuilderFixture](t, "query-builder.json")
	if len(fx.Cases) != 43 {
		t.Fatalf("expected 43 query-builder cases, got %d", len(fx.Cases))
	}

	buildQuery := func(id string) (*imap.WhereQuery, string) {
		cfg := imap.DefaultConfig()
		switch id {
		case "query-all":
			return imap.NewQueryWithConfig(cfg, "INBOX").All(), ""
		case "query-seen":
			return imap.NewQueryWithConfig(cfg, "INBOX").Seen(), ""
		case "query-unseen":
			return imap.NewQueryWithConfig(cfg, "INBOX").Unseen(), ""
		case "query-answered":
			return imap.NewQueryWithConfig(cfg, "INBOX").Answered(), ""
		case "query-unanswered":
			return imap.NewQueryWithConfig(cfg, "INBOX").Unanswered(), ""
		case "query-deleted":
			return imap.NewQueryWithConfig(cfg, "INBOX").Deleted(), ""
		case "query-undeleted":
			return imap.NewQueryWithConfig(cfg, "INBOX").Undeleted(), ""
		case "query-recent":
			return imap.NewQueryWithConfig(cfg, "INBOX").Recent(), ""
		case "query-old":
			return imap.NewQueryWithConfig(cfg, "INBOX").Old(), ""
		case "query-new":
			return imap.NewQueryWithConfig(cfg, "INBOX").New(), ""
		case "query-unflagged":
			return imap.NewQueryWithConfig(cfg, "INBOX").Unflagged(), ""
		case "query-flagged-raw":
			return imap.NewQueryWithConfig(cfg, "INBOX").Flagged(), ""
		case "query-from":
			return imap.NewQueryWithConfig(cfg, "INBOX").From("alice@example.test"), ""
		case "query-to":
			return imap.NewQueryWithConfig(cfg, "INBOX").To("bob@example.test"), ""
		case "query-cc":
			return imap.NewQueryWithConfig(cfg, "INBOX").Cc("carol@example.test"), ""
		case "query-bcc":
			return imap.NewQueryWithConfig(cfg, "INBOX").Bcc("audit@example.test"), ""
		case "query-subject":
			return imap.NewQueryWithConfig(cfg, "INBOX").Subject("Quarterly Report"), ""
		case "query-text":
			return imap.NewQueryWithConfig(cfg, "INBOX").Text("invoice"), ""
		case "query-body":
			return imap.NewQueryWithConfig(cfg, "INBOX").Body("summary"), ""
		case "query-keyword":
			// RFC 3501 KEYWORD takes an unquoted flag-keyword atom (diverges from PHP quoting).
			return imap.NewQueryWithConfig(cfg, "INBOX").Keyword("$Important"), "KEYWORD $Important"
		case "query-unkeyword":
			return imap.NewQueryWithConfig(cfg, "INBOX").Unkeyword("$Junk"), "UNKEYWORD $Junk"
		case "query-since-default":
			return imap.NewQueryWithConfig(cfg, "INBOX").Where("SINCE", "2026-12-01"), ""
		case "query-before-default":
			return imap.NewQueryWithConfig(cfg, "INBOX").Where("BEFORE", "2026-12-31"), ""
		case "query-on-default":
			return imap.NewQueryWithConfig(cfg, "INBOX").Where("ON", "2026-12-15"), ""
		case "query-since-unescaped":
			cfg.Options.UnescapedSearchDates = true
			return imap.NewQueryWithConfig(cfg, "INBOX").Where("SINCE", "2026-12-01").Where("BEFORE", "2026-12-31"), ""
		case "query-custom-date-format":
			cfg.DateFormat = "d M Y"
			return imap.NewQueryWithConfig(cfg, "INBOX").Where("ON", "2026-12-15"), ""
		case "query-uid-single":
			return imap.NewQueryWithConfig(cfg, "INBOX").UID("101"), ""
		case "query-uid-in":
			// RFC 3501 UID takes an unquoted sequence-set (diverges from PHP quoting).
			return imap.NewQueryWithConfig(cfg, "INBOX").UIDIn([]uint32{101, 102, 105}), "UID 101,102,105"
		case "query-message-id":
			// Injection-safe RFC 3501 HEADER encoding always quotes string operands.
			return imap.NewQueryWithConfig(cfg, "INBOX").MessageID("msg-1@example.test"), `HEADER "Message-ID" "msg-1@example.test"`
		case "query-in-reply-to":
			return imap.NewQueryWithConfig(cfg, "INBOX").InReplyTo("msg-1@example.test"), `HEADER "In-Reply-To" "msg-1@example.test"`
		case "query-no-x-spam":
			// RFC 3501 compliant HEADER criterion (PHP omits HEADER).
			return imap.NewQueryWithConfig(cfg, "INBOX").NoXSpam(), `HEADER "X-Spam-Flag" "NO"`
		case "query-is-x-spam":
			return imap.NewQueryWithConfig(cfg, "INBOX").IsXSpam(), `HEADER "X-Spam-Flag" "YES"`
		case "query-header":
			return imap.NewQueryWithConfig(cfg, "INBOX").Header("X-Custom-Tag", "billing"), `HEADER "X-Custom-Tag" "billing"`
		case "query-custom":
			return imap.NewQueryWithConfig(cfg, "INBOX").Larger(1024), ""
		case "query-combined-unseen-from-since":
			return imap.NewQueryWithConfig(cfg, "INBOX").Unseen().From("alice@example.test").Where("SINCE", "2026-12-01"), ""
		case "query-or-where":
			return imap.NewQueryWithConfig(cfg, "INBOX").OrWhere(func(q *imap.WhereQuery) {
				q.From("alice@example.test").From("carol@example.test")
			}), ""
		case "query-not-from":
			return imap.NewQueryWithConfig(cfg, "INBOX").Not().From("spam@example.test"), ""
		case "query-not-seen":
			return imap.NewQueryWithConfig(cfg, "INBOX").Not().Seen(), ""
		case "query-magic-aliases":
			return imap.NewQueryWithConfig(cfg, "INBOX").Unseen().From("alice@example.test"), ""
		case "query-when-unless":
			return imap.NewQueryWithConfig(cfg, "INBOX").
				When(true, func(q *imap.WhereQuery) { q.Seen() }).
				When(false, func(q *imap.WhereQuery) { q.Deleted() }).
				Unless(false, func(q *imap.WhereQuery) { q.Unflagged() }), ""
		case "query-fetch-modifiers":
			return imap.NewQueryWithConfig(cfg, "INBOX").
				All().
				LeaveUnread().
				SetFetchBody(false).
				SetFetchFlags(true).
				SetFetchOrderDesc().
				Limit(25, 2), ""
		case "query-invalid-criteria":
			return imap.NewQueryWithConfig(cfg, "INBOX").Where("NOT_A_REAL_CRITERIA", "value"), ""
		case "query-invalid-date":
			return imap.NewQueryWithConfig(cfg, "INBOX").Where("SINCE", "not-a-valid-date-xyz"), ""
		default:
			t.Fatalf("unhandled query-builder case %q", id)
			return nil, ""
		}
	}

	for _, tc := range fx.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			q, overrideWant := buildQuery(tc.ID)
			raw, err := q.RawQuery()
			if !tc.OK {
				if err == nil {
					t.Fatalf("[%s] expected error (%s), got query %q", tc.ID, tc.ErrorClass, raw)
				}
				switch tc.ErrorClass {
				case "InvalidWhereQueryCriteriaException":
					if !errors.Is(err, imap.ErrInvalidSearchCriteria) {
						t.Errorf("[%s] err = %v, want ErrInvalidSearchCriteria", tc.ID, err)
					}
				case "MessageSearchValidationException":
					if !errors.Is(err, imap.ErrMessageSearchValidation) {
						t.Errorf("[%s] err = %v, want ErrMessageSearchValidation", tc.ID, err)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("[%s] RawQuery unexpected error: %v", tc.ID, err)
			}
			want := tc.Compiled
			if overrideWant != "" {
				want = overrideWant
			}
			if raw != want {
				t.Errorf("[%s] compiled = %q, want %q", tc.ID, raw, want)
			}
			if int(q.FetchOptions()) != tc.FetchOptions {
				t.Errorf("[%s] fetch_options = %d, want %d", tc.ID, q.FetchOptions(), tc.FetchOptions)
			}
			if q.FetchBody() != tc.FetchBody {
				t.Errorf("[%s] fetch_body = %v, want %v", tc.ID, q.FetchBody(), tc.FetchBody)
			}
			if q.FetchFlags() != tc.FetchFlags {
				t.Errorf("[%s] fetch_flags = %v, want %v", tc.ID, q.FetchFlags(), tc.FetchFlags)
			}
			if string(q.FetchOrder()) != tc.FetchOrder {
				t.Errorf("[%s] fetch_order = %q, want %q", tc.ID, q.FetchOrder(), tc.FetchOrder)
			}
			wantLimit := 0
			if tc.Limit != nil {
				wantLimit = *tc.Limit
			}
			if q.LimitValue() != wantLimit {
				t.Errorf("[%s] limit = %d, want %d", tc.ID, q.LimitValue(), wantLimit)
			}
			if q.PageValue() != tc.Page {
				t.Errorf("[%s] page = %d, want %d", tc.ID, q.PageValue(), tc.Page)
			}
			if int(q.Sequence()) != tc.Sequence {
				t.Errorf("[%s] sequence = %d, want %d", tc.ID, q.Sequence(), tc.Sequence)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 4. messages-mime.json (18 cases)
// ---------------------------------------------------------------------------

type fixtureAddress struct {
	Personal string `json:"personal"`
	Mailbox  string `json:"mailbox"`
	Host     string `json:"host"`
	Mail     string `json:"mail"`
	Full     string `json:"full"`
}

type fixtureAttachment struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Filename          string `json:"filename"`
	ContentType       string `json:"content_type"`
	Disposition       string `json:"disposition"`
	ContentBase64     string `json:"content_base64"`
	Extension         string `json:"extension"`
	MaskImageSrc      string `json:"mask_image_src"`
	MaskContentBase64 string `json:"mask_content_base64"`
}

type messagesMIMEFixture struct {
	Cases []struct {
		ID     string `json:"id"`
		Result *struct {
			Subject          string              `json:"subject"`
			MessageID        string              `json:"message_id"`
			InReplyTo        string              `json:"in_reply_to"`
			References       []string            `json:"references"`
			DateISO          string              `json:"date_iso"`
			Priority         int                 `json:"priority"`
			From             []fixtureAddress    `json:"from"`
			To               []fixtureAddress    `json:"to"`
			Cc               []fixtureAddress    `json:"cc"`
			ReplyTo          []fixtureAddress    `json:"reply_to"`
			HasTextBody      bool                `json:"has_text_body"`
			TextBody         string              `json:"text_body"`
			HasHTMLBody      bool                `json:"has_html_body"`
			HTMLBody         string              `json:"html_body"`
			HasAttachments   bool                `json:"has_attachments"`
			Attachments      []fixtureAttachment `json:"attachments"`
			MaskHTMLEmbedded string              `json:"mask_html_embedded"`
		} `json:"result"`
		Input       string          `json:"input"`
		Sanitized   string          `json:"sanitized"`
		Name        string          `json:"name"`
		All         []string        `json:"all"`
		First       string          `json:"first"`
		Last        string          `json:"last"`
		Count       int             `json:"count"`
		ToString    string          `json:"to_string"`
		ContainsYes bool            `json:"contains_yes"`
		ContainsNo  bool            `json:"contains_no"`
		Address     *fixtureAddress `json:"address"`
	} `json:"cases"`
}

// Synthetic raw RFC 5322 inputs corresponding to the 10 msg-* fixtures in messages-mime.json.
var conformanceRawMessages = map[string]string{
	"msg-plain-utf8":                  "From: Alice Example <alice@example.test>\r\nTo: Bob Example <bob@example.test>\r\nSubject: Simple UTF-8 Greeting\r\nDate: Tue, 15 Dec 2026 09:00:00 +0000\r\nMessage-ID: <plain-1@example.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nHello Bob, café au lait!\r\n",
	"msg-qp-iso8859-1":                "From: Alice Example <alice@example.test>\r\nTo: Bob Example <bob@example.test>\r\nSubject: =?ISO-8859-1?Q?Caf=E9_Menu?=\r\nDate: Tue, 15 Dec 2026 09:15:00 +0000\r\nMessage-ID: <qp-1@example.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=ISO-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCr=E8me br=FBl=E9e at the caf=E9.\r\n",
	"msg-base64-utf8":                 "From: Alice Example <alice@example.test>\r\nTo: Bob Example <bob@example.test>\r\nSubject: =?UTF-8?B?VGVzdCBTdWJqZWN0IOKclA==?=\r\nDate: Tue, 15 Dec 2026 09:30:00 +0000\r\nMessage-ID: <b64-1@example.test>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\nSGVsbG8gd29ybGQg8J+Tpw==\r\n",
	"msg-multipart-alternative":       "From: Alice Example <alice@example.test>\r\nTo: Bob Example <bob@example.test>, Carol Example <carol@example.test>\r\nCc: Audit Desk <audit@example.test>\r\nReply-To: Support Team <support@example.test>\r\nSubject: Monthly Digest\r\nDate: Tue, 15 Dec 2026 10:00:00 +0000\r\nMessage-ID: <alt-1@example.test>\r\nIn-Reply-To: <root-0@example.test>\r\nReferences: <root-0@example.test> <mid-1@example.test>\r\nX-Priority: 1\r\nMIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"b-alt\"\r\n\r\n--b-alt\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nPlain digest body.\r\n--b-alt\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n<h1>Monthly Digest</h1><p>HTML digest body.</p>\r\n--b-alt--\r\n",
	"msg-multipart-mixed-attachments": "From: Jane Van Placeholder <jane@example.test>\r\nTo: Bob Example <bob@example.test>\r\nSubject: Invoice and Logo\r\nDate: Tue, 15 Dec 2026 10:30:00 +0000\r\nMessage-ID: <mixed-1@example.test>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b-mix\"\r\n\r\n--b-mix\r\nContent-Type: multipart/alternative; boundary=\"b-inner\"\r\n\r\n--b-inner\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nSee attached invoice.\r\n--b-inner\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n<p>See attached invoice: <img src=\"cid:logo-1@example.test\"></p>\r\n--b-inner--\r\n--b-mix\r\nContent-Type: text/plain; name=\"notes.txt\"\r\nContent-Disposition: attachment; filename=\"notes.txt\"\r\nContent-Transfer-Encoding: base64\r\n\r\nSW52b2ljZSBub3RlcyBsaW5lIDEK\r\n--b-mix\r\nContent-Type: image/png; name=\"dot.png\"\r\nContent-Disposition: inline; filename=\"dot.png\"\r\nContent-ID: <logo-1@example.test>\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=\r\n--b-mix--\r\n",
	"msg-inline-text-not-attachment":  "From: Alice Example <alice@example.test>\r\nTo: Bob Example <bob@example.test>\r\nSubject: Inline Plain Part\r\nDate: Tue, 15 Dec 2026 11:00:00 +0000\r\nMessage-ID: <inline-1@example.test>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b-inl\"\r\n\r\n--b-inl\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Disposition: inline\r\n\r\nInline body text without filename or CID.\r\n--b-inl--\r\n",
	"msg-rfc2231-filename":            "From: Alice Example <alice@example.test>\r\nTo: Bob Example <bob@example.test>\r\nSubject: RFC 2231 Filename\r\nDate: Tue, 15 Dec 2026 11:15:00 +0000\r\nMessage-ID: <rfc2231-1@example.test>\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b-2231\"\r\n\r\n--b-2231\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nBody text.\r\n--b-2231\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*0*=UTF-8''quarterly_; filename*1*=caf%C3%A9.csv\r\nContent-Transfer-Encoding: base64\r\n\r\nYSxiLGMKMSwyLDMK\r\n--b-2231--\r\n",
	"msg-date-edge-cases-ut":          "From: Alice Example <alice@example.test>\r\nTo: Bob Example <bob@example.test>\r\nSubject: UT Timezone Date\r\nDate: Tue, 15 Dec 2026 12:00:00 UT\r\nMessage-ID: <date-ut@example.test>\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nHello.\r\n",
	"msg-date-edge-cases-comment":     "From: Alice Example <alice@example.test>\r\nTo: Bob Example <bob@example.test>\r\nSubject: Commented Date\r\nDate: Tue, 15 Dec 2026 12:00:00 +0000 (UTC)\r\nMessage-ID: <date-comment@example.test>\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nHello.\r\n",
	"msg-priority-values":             "From: Alice Example <alice@example.test>\r\nTo: Bob Example <bob@example.test>\r\nSubject: Low Priority\r\nDate: Tue, 15 Dec 2026 12:30:00 +0000\r\nX-Priority: 4\r\nMessage-ID: <prio-4@example.test>\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\nLow priority note.\r\n",
}

func assertAddressesEqual(t *testing.T, caseID, field string, got []imap.Address, want []fixtureAddress) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("[%s] %s len = %d, want %d", caseID, field, len(got), len(want))
		return
	}
	for i := range want {
		if got[i].Personal != want[i].Personal ||
			got[i].Mailbox != want[i].Mailbox ||
			got[i].Host != want[i].Host ||
			got[i].Mail != want[i].Mail ||
			got[i].Full != want[i].Full {
			t.Errorf("[%s] %s[%d] = %+v, want %+v", caseID, field, i, got[i], want[i])
		}
	}
}

func TestConformanceMessagesMIME(t *testing.T) {
	t.Parallel()
	fx := loadFixture[messagesMIMEFixture](t, "messages-mime.json")
	if len(fx.Cases) != 18 {
		t.Fatalf("expected 18 messages-mime cases, got %d", len(fx.Cases))
	}

	for _, tc := range fx.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			switch {
			case strings.HasPrefix(tc.ID, "msg-"):
				raw, ok := conformanceRawMessages[tc.ID]
				if !ok {
					t.Fatalf("[%s] missing synthetic raw message input", tc.ID)
				}
				msg, err := imap.ParseMessageString(raw)
				if err != nil {
					t.Fatalf("[%s] ParseMessageString: %v", tc.ID, err)
				}
				want := tc.Result
				if msg.Subject() != want.Subject {
					t.Errorf("[%s] subject = %q, want %q", tc.ID, msg.Subject(), want.Subject)
				}
				if msg.MessageID() != want.MessageID {
					t.Errorf("[%s] message_id = %q, want %q", tc.ID, msg.MessageID(), want.MessageID)
				}
				gotIRT := ""
				if len(msg.Header.InReplyTo) > 0 {
					gotIRT = msg.Header.InReplyTo[0]
				}
				if gotIRT != want.InReplyTo {
					t.Errorf("[%s] in_reply_to = %q, want %q", tc.ID, gotIRT, want.InReplyTo)
				}
				if !slices.Equal(msg.Header.References, want.References) {
					t.Errorf("[%s] references = %v, want %v", tc.ID, msg.Header.References, want.References)
				}
				if msg.Date() == nil {
					t.Fatalf("[%s] Date() is nil, want %q", tc.ID, want.DateISO)
				}
				wantTime, err := time.Parse(time.RFC3339, want.DateISO)
				if err != nil {
					t.Fatalf("[%s] parse fixture date %q: %v", tc.ID, want.DateISO, err)
				}
				if !msg.Date().Equal(wantTime) {
					t.Errorf("[%s] date = %s, want %s", tc.ID, msg.Date().Format(time.RFC3339), wantTime.Format(time.RFC3339))
				}
				if msg.Header.Priority != want.Priority {
					t.Errorf("[%s] priority = %d, want %d", tc.ID, msg.Header.Priority, want.Priority)
				}
				assertAddressesEqual(t, tc.ID, "from", msg.From(), want.From)
				assertAddressesEqual(t, tc.ID, "to", msg.To(), want.To)
				assertAddressesEqual(t, tc.ID, "cc", msg.Cc(), want.Cc)
				assertAddressesEqual(t, tc.ID, "reply_to", msg.Header.ReplyTo, want.ReplyTo)
				if msg.HasTextBody() != want.HasTextBody {
					t.Errorf("[%s] has_text_body = %v, want %v", tc.ID, msg.HasTextBody(), want.HasTextBody)
				}
				if strings.TrimSpace(msg.TextBody()) != strings.TrimSpace(want.TextBody) {
					t.Errorf("[%s] text_body = %q, want %q", tc.ID, msg.TextBody(), want.TextBody)
				}
				if msg.HasHTMLBody() != want.HasHTMLBody {
					t.Errorf("[%s] has_html_body = %v, want %v", tc.ID, msg.HasHTMLBody(), want.HasHTMLBody)
				}
				if strings.TrimSpace(msg.HTMLBody()) != strings.TrimSpace(want.HTMLBody) {
					t.Errorf("[%s] html_body = %q, want %q", tc.ID, msg.HTMLBody(), want.HTMLBody)
				}
				if msg.HasAttachments() != want.HasAttachments {
					t.Errorf("[%s] has_attachments = %v, want %v", tc.ID, msg.HasAttachments(), want.HasAttachments)
				}
				if len(msg.Attachments) != len(want.Attachments) {
					t.Fatalf("[%s] attachments count = %d, want %d", tc.ID, len(msg.Attachments), len(want.Attachments))
				}
				for i, wa := range want.Attachments {
					ga := msg.Attachments[i]
					if ga.Name != wa.Name || ga.Filename != wa.Filename || ga.ContentType != wa.ContentType || ga.Disposition != wa.Disposition || ga.Extension() != wa.Extension {
						t.Errorf("[%s] attachment[%d] metadata = %+v, want %+v", tc.ID, i, ga, wa)
					}
					if strings.Contains(wa.ID, "@") && ga.ID != wa.ID {
						t.Errorf("[%s] attachment[%d] content-id = %q, want %q", tc.ID, i, ga.ID, wa.ID)
					}
					b64, err := ga.ContentBase64()
					if err != nil {
						t.Fatalf("[%s] attachment[%d] ContentBase64: %v", tc.ID, i, err)
					}
					if b64 != wa.ContentBase64 {
						t.Errorf("[%s] attachment[%d] content_base64 = %q, want %q", tc.ID, i, b64, wa.ContentBase64)
					}
					if wa.MaskImageSrc != "" {
						imgSrc, err := ga.ImageSrc()
						if err != nil {
							t.Fatalf("[%s] attachment[%d] ImageSrc: %v", tc.ID, i, err)
						}
						if imgSrc != wa.MaskImageSrc {
							t.Errorf("[%s] attachment[%d] mask_image_src = %q, want %q", tc.ID, i, imgSrc, wa.MaskImageSrc)
						}
					}
				}
				if want.MaskHTMLEmbedded != "" {
					gotEmbedded := strings.TrimSpace(msg.HTMLBodyWithEmbeddedBase64Images())
					if gotEmbedded != want.MaskHTMLEmbedded {
						t.Errorf("[%s] mask_html_embedded = %q, want %q", tc.ID, gotEmbedded, want.MaskHTMLEmbedded)
					}
				}

			case strings.HasPrefix(tc.ID, "sanitize-"):
				safe := imap.SanitizeFilename(tc.Input)
				if safe == "" {
					t.Fatalf("[%s] SanitizeFilename(%q) returned empty", tc.ID, tc.Input)
				}
				if strings.ContainsAny(safe, `/\:`+"\x00") || strings.Contains(safe, "..") {
					t.Errorf("[%s] SanitizeFilename(%q) = %q contains forbidden traversal/path/NUL characters", tc.ID, tc.Input, safe)
				}
				if tc.ID == "sanitize-double-dot" && safe != tc.Sanitized {
					t.Errorf("[%s] SanitizeFilename(%q) = %q, want %q", tc.ID, tc.Input, safe, tc.Sanitized)
				}

			case tc.ID == "attribute-ops":
				attr := imap.NewAttribute(tc.Name, "alpha", "beta")
				attr.Add("gamma")
				if !slices.Equal(attr.All(), tc.All) ||
					attr.First() != tc.First ||
					attr.Last() != tc.Last ||
					attr.Count() != tc.Count ||
					attr.String() != tc.ToString ||
					attr.Contains("beta") != tc.ContainsYes ||
					attr.Contains("delta") != tc.ContainsNo {
					t.Errorf("[%s] Attribute mismatch: all=%v first=%q last=%q count=%d str=%q", tc.ID, attr.All(), attr.First(), attr.Last(), attr.Count(), attr.String())
				}

			case tc.ID == "address-format":
				addr := imap.NewAddress(tc.Address.Personal, tc.Address.Mailbox, tc.Address.Host)
				if addr.Personal != tc.Address.Personal ||
					addr.Mailbox != tc.Address.Mailbox ||
					addr.Host != tc.Address.Host ||
					addr.Mail != tc.Address.Mail ||
					addr.Full != tc.Address.Full ||
					addr.String() != tc.ToString {
					t.Errorf("[%s] Address = %+v, want %+v", tc.ID, addr, tc.Address)
				}

			default:
				t.Errorf("unhandled messages-mime case %q", tc.ID)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// 5. imap-sessions.json (17 cases)
// ---------------------------------------------------------------------------

type fixtureFolder struct {
	Path        string          `json:"path"`
	FullName    string          `json:"full_name"`
	Name        string          `json:"name"`
	Delimiter   string          `json:"delimiter"`
	NoInferiors bool            `json:"no_inferiors"`
	NoSelect    bool            `json:"no_select"`
	Marked      bool            `json:"marked"`
	HasChildren bool            `json:"has_children"`
	Referral    bool            `json:"referral"`
	Children    []fixtureFolder `json:"children"`
}

type imapSessionsFixture struct {
	Cases []struct {
		ID              string          `json:"id"`
		Connected       bool            `json:"connected"`
		Capabilities    []string        `json:"capabilities"`
		NoopOK          bool            `json:"noop_ok"`
		AfterDisconnect bool            `json:"after_disconnect"`
		ErrorClass      string          `json:"error_class"`
		Hierarchical    []fixtureFolder `json:"hierarchical"`
		Flat            []fixtureFolder `json:"flat"`
		ByNamePath      string          `json:"by_name_path"`
		ByNameFullName  string          `json:"by_name_full_name"`
		ByPathName      string          `json:"by_path_name"`
		Folders         []struct {
			Path        string `json:"path"`
			Exists      int    `json:"exists"`
			Recent      int    `json:"recent"`
			UIDValidity uint32 `json:"uidvalidity"`
			UIDNext     uint32 `json:"uidnext"`
		} `json:"folders"`
		CreatedPath     string `json:"created_path"`
		CreatedFullName string `json:"created_full_name"`
		RenamedExists   bool   `json:"renamed_exists"`
		DeletedAbsent   bool   `json:"deleted_absent"`
		Select          *struct {
			Exists      int    `json:"exists"`
			Recent      int    `json:"recent"`
			UIDValidity uint32 `json:"uidvalidity"`
			UIDNext     uint32 `json:"uidnext"`
			Unseen      int    `json:"unseen"`
		} `json:"select"`
		Examine *struct {
			Exists      int    `json:"exists"`
			Recent      int    `json:"recent"`
			UIDValidity uint32 `json:"uidvalidity"`
			UIDNext     uint32 `json:"uidnext"`
		} `json:"examine"`
		Status *struct {
			Messages    int    `json:"messages"`
			Recent      int    `json:"recent"`
			UIDNext     uint32 `json:"uidnext"`
			UIDValidity uint32 `json:"uidvalidity"`
			Unseen      int    `json:"unseen"`
		} `json:"status"`
		AllCount              int      `json:"all_count"`
		UnseenCountAfterFetch int      `json:"unseen_count_after_fetch"`
		FromAliceUIDs         []uint32 `json:"from_alice_uids"`
		ByUIDSubject          string   `json:"by_uid_subject"`
		ByMsgnSubject         string   `json:"by_msgn_subject"`
		Messages              []struct {
			UID      uint32   `json:"uid"`
			Msgn     uint32   `json:"msgn"`
			Subject  string   `json:"subject"`
			From     string   `json:"from"`
			Flags    []string `json:"flags"`
			TextBody string   `json:"text_body"`
			HasHTML  bool     `json:"has_html"`
		} `json:"messages"`
		DescUIDs      []uint32 `json:"desc_uids"`
		Page1UIDs     []uint32 `json:"page1_uids"`
		Page2UIDs     []uint32 `json:"page2_uids"`
		UIDGreater101 []uint32 `json:"uid_greater_101"`
		Overview      map[string]struct {
			Subject   string `json:"subject"`
			MessageID string `json:"message_id"`
		} `json:"overview"`
		HasFlaggedAfterSet        bool     `json:"has_flagged_after_set"`
		FlagsAfterSet             []string `json:"flags_after_set"`
		HasFlaggedAfterUnset      bool     `json:"has_flagged_after_unset"`
		FlagsAfterUnset           []string `json:"flags_after_unset"`
		InboxMessagesAfterAppend  int      `json:"inbox_messages_after_append"`
		ArchiveMessagesAfterCopy  int      `json:"archive_messages_after_copy"`
		InboxMessagesAfterMove    int      `json:"inbox_messages_after_move"`
		TrashMessagesAfterMove    int      `json:"trash_messages_after_move"`
		HasDeletedBeforeRestore   bool     `json:"has_deleted_before_restore"`
		HasDeletedAfterRestore    bool     `json:"has_deleted_after_restore"`
		InboxMessagesAfterExpunge int      `json:"inbox_messages_after_expunge"`
		Received                  *struct {
			Msgn     uint32 `json:"msgn"`
			Subject  string `json:"subject"`
			From     string `json:"from"`
			TextBody string `json:"text_body"`
		} `json:"received"`
		ThreadCount int      `json:"thread_count"`
		MessageIDs  []string `json:"message_ids"`
	} `json:"cases"`
}

func startConformanceIMAPServer(t *testing.T) *mockIMAPServer {
	t.Helper()
	srv := startMockIMAPServer(t, true)
	srv.mu.Lock()
	srv.validUser = "bob@example.test"
	srv.validPass = "secret-pass"
	srv.validToken = "oauth-bearer-token"
	srv.serverIDLine = `* ID ("name" "mock-imapd" "version" "1.0.0")`
	srv.quotaLine = `* QUOTA "#user/bob@example.test" (STORAGE 128 10240)`
	srv.quotaRootLn = `* QUOTAROOT "INBOX" "#user/bob@example.test"`

	msg1Header := "From: Alice Example <alice@example.test>\r\n" +
		"To: Bob Example <bob@example.test>\r\n" +
		"Subject: =?UTF-8?Q?Quarterly_Report_Caf=C3=A9?=\r\n" +
		"Date: Tue, 15 Dec 2026 10:00:00 +0000\r\n" +
		"Message-ID: <msg-1@example.test>\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/alternative; boundary=\"alt-boundary-1\"\r\n"
	msg1Body := "--alt-boundary-1\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n" +
		"Content-Transfer-Encoding: 7bit\r\n\r\n" +
		"Hello Bob, here is the quarterly report.\r\n" +
		"--alt-boundary-1\r\n" +
		"Content-Type: text/html; charset=UTF-8\r\n" +
		"Content-Transfer-Encoding: 7bit\r\n\r\n" +
		"<p>Hello Bob, here is the <strong>quarterly report</strong>.</p>\r\n" +
		"--alt-boundary-1--\r\n"

	msg2Header := "From: Carol Example <carol@example.test>\r\n" +
		"To: Bob Example <bob@example.test>\r\n" +
		"Subject: Re: Quarterly Report\r\n" +
		"Date: Tue, 15 Dec 2026 11:30:00 +0000\r\n" +
		"Message-ID: <msg-2@example.test>\r\n" +
		"In-Reply-To: <msg-1@example.test>\r\n" +
		"References: <msg-1@example.test>\r\n" +
		"X-Priority: 2\r\n" +
		"MIME-Version: 1.0\r\n" +
		"Content-Type: text/plain; charset=UTF-8\r\n"
	msg2Body := "Thanks Alice, looks good to me.\r\n"

	srv.folders = map[string]*mockFolder{
		"INBOX": {
			name:       "INBOX",
			delimiter:  "/",
			attributes: []string{`\HasChildren`, `\Marked`},
			uidVal:     1001,
			uidNext:    103,
			messages: []*mockMessage{
				{uid: 101, flags: []string{`\Seen`}, header: msg1Header, body: msg1Body},
				{uid: 102, flags: []string{`\Recent`}, header: msg2Header, body: msg2Body},
			},
		},
		"INBOX/Archive": {
			name:       "INBOX/Archive",
			delimiter:  "/",
			attributes: []string{`\HasNoChildren`},
			uidVal:     1002,
			uidNext:    201,
		},
		"INBOX/Entw&APw-rfe": {
			name:       "INBOX/Entw&APw-rfe",
			delimiter:  "/",
			attributes: []string{`\HasNoChildren`},
			uidVal:     1003,
			uidNext:    301,
		},
		"INBOX/Sent": {
			name:       "INBOX/Sent",
			delimiter:  "/",
			attributes: []string{`\HasNoChildren`},
			uidVal:     1004,
			uidNext:    402,
			messages: []*mockMessage{
				{uid: 401, flags: []string{`\Seen`}, header: msg2Header, body: msg2Body},
			},
		},
		"INBOX/Trash": {
			name:       "INBOX/Trash",
			delimiter:  "/",
			attributes: []string{`\HasNoChildren`},
			uidVal:     1005,
			uidNext:    501,
		},
	}
	srv.mu.Unlock()
	return srv
}

func assertFolderTreeEqual(t *testing.T, caseID string, got []*imap.Folder, want []fixtureFolder) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("[%s] folders len = %d, want %d", caseID, len(got), len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.Path != w.Path || g.FullName != w.FullName || g.Name != w.Name || g.Delimiter != w.Delimiter ||
			g.NoInferiors != w.NoInferiors || g.NoSelect != w.NoSelect || g.Marked != w.Marked ||
			g.HasChildren != w.HasChildren || g.Referral != w.Referral {
			t.Errorf("[%s] folder[%d] = %+v, want %+v", caseID, i, g, w)
		}
		assertFolderTreeEqual(t, caseID, g.Children, w.Children)
	}
}

func TestConformanceIMAPSessions(t *testing.T) {
	t.Parallel()
	fx := loadFixture[imapSessionsFixture](t, "imap-sessions.json")
	if len(fx.Cases) != 17 {
		t.Fatalf("expected 17 imap-sessions cases, got %d", len(fx.Cases))
	}

	for _, tc := range fx.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			srv := startConformanceIMAPServer(t)

			connectClient := func(user, pass string, auth imap.Authentication) (*imap.Client, error) {
				host, port := srv.hostPort()
				cfg := imap.DefaultConfig()
				acct := imap.DefaultAccountConfig()
				acct.Host = host
				acct.Port = port
				acct.Encryption = imap.EncryptionSSL
				acct.Username = user
				acct.Password = pass
				acct.Authentication = auth
				acct.TLSConfig = &tls.Config{RootCAs: srv.rootCAs, ServerName: "127.0.0.1"}
				cfg.Accounts["default"] = acct
				c, err := imap.NewClient(cfg)
				if err != nil {
					return nil, err
				}
				if err := c.Connect(ctx); err != nil {
					return nil, err
				}
				return c, nil
			}

			switch tc.ID {
			case "session-login-and-capabilities":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				if c.IsConnected(ctx) != tc.Connected {
					t.Errorf("[%s] connected = %v, want %v", tc.ID, c.IsConnected(ctx), tc.Connected)
				}
				caps, err := c.Capabilities(ctx)
				if err != nil {
					t.Fatalf("[%s] Capabilities: %v", tc.ID, err)
				}
				for _, required := range []string{"IMAP4rev1", "IDLE", "MOVE", "ID", "QUOTA"} {
					if !slices.Contains(caps, required) {
						t.Errorf("[%s] missing capability %q in %v", tc.ID, required, caps)
					}
				}
				if err := c.Disconnect(ctx); err != nil {
					t.Fatalf("[%s] Disconnect: %v", tc.ID, err)
				}
				if c.IsConnected(ctx) != tc.AfterDisconnect {
					t.Errorf("[%s] after_disconnect = %v, want %v", tc.ID, c.IsConnected(ctx), tc.AfterDisconnect)
				}

			case "session-login-invalid-credentials":
				_, err := connectClient("bob@example.test", "wrong-pass", imap.AuthLogin)
				if !errors.Is(err, imap.ErrAuthFailed) {
					t.Errorf("[%s] err = %v, want ErrAuthFailed", tc.ID, err)
				}

			case "session-xoauth2-success":
				c, err := connectClient("bob@example.test", "oauth-bearer-token", imap.AuthOAuth)
				if err != nil {
					t.Fatalf("[%s] XOAUTH2 Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				if c.IsConnected(ctx) != tc.Connected {
					t.Errorf("[%s] connected = %v, want %v", tc.ID, c.IsConnected(ctx), tc.Connected)
				}

			case "session-xoauth2-failure":
				_, err := connectClient("bob@example.test", "bad-token", imap.AuthOAuth)
				if !errors.Is(err, imap.ErrAuthFailed) {
					t.Errorf("[%s] err = %v, want ErrAuthFailed", tc.ID, err)
				}

			case "session-id-and-quota":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				idInfo, err := c.ID(ctx, map[string]string{"name": "laravel-go-imap"})
				if err != nil {
					t.Fatalf("[%s] ID: %v", tc.ID, err)
				}
				if idInfo["name"] != "mock-imapd" || idInfo["version"] != "1.0.0" {
					t.Errorf("[%s] server_id = %v", tc.ID, idInfo)
				}
				q, err := c.GetQuota(ctx)
				if err != nil {
					t.Fatalf("[%s] GetQuota: %v", tc.ID, err)
				}
				if q.Root != "#user/bob@example.test" || len(q.Resources) == 0 || q.Resources[0].Name != "STORAGE" || q.Resources[0].Usage != 128 || q.Resources[0].Limit != 10240 {
					t.Errorf("[%s] quota = %+v", tc.ID, q)
				}
				qr, err := c.GetQuotaRoot(ctx, "INBOX")
				if err != nil {
					t.Fatalf("[%s] GetQuotaRoot: %v", tc.ID, err)
				}
				if qr.Root != "#user/bob@example.test" || len(qr.Resources) == 0 || qr.Resources[0].Name != "STORAGE" || qr.Resources[0].Usage != 128 || qr.Resources[0].Limit != 10240 {
					t.Errorf("[%s] quota_root = %+v", tc.ID, qr)
				}

			case "session-folders-hierarchical-and-flat":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				hier, err := c.GetFolders(ctx, true, "", false)
				if err != nil {
					t.Fatalf("[%s] GetFolders(hierarchical): %v", tc.ID, err)
				}
				assertFolderTreeEqual(t, tc.ID+":hierarchical", hier, tc.Hierarchical)

				flat, err := c.GetFolders(ctx, false, "", false)
				if err != nil {
					t.Fatalf("[%s] GetFolders(flat): %v", tc.ID, err)
				}
				assertFolderTreeEqual(t, tc.ID+":flat", flat, tc.Flat)

				byName, err := c.GetFolderByName(ctx, "Entwürfe")
				if err != nil {
					t.Fatalf("[%s] GetFolderByName: %v", tc.ID, err)
				}
				if byName.Path != tc.ByNamePath || byName.FullName != tc.ByNameFullName {
					t.Errorf("[%s] byName = %+v, want path=%q full=%q", tc.ID, byName, tc.ByNamePath, tc.ByNameFullName)
				}
				byPath, err := c.GetFolderByPath(ctx, "INBOX/Entwürfe")
				if err != nil {
					t.Fatalf("[%s] GetFolderByPath: %v", tc.ID, err)
				}
				if byPath.Name != tc.ByPathName {
					t.Errorf("[%s] byPath.Name = %q, want %q", tc.ID, byPath.Name, tc.ByPathName)
				}

			case "session-folders-with-status":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				folders, err := c.GetFoldersWithStatus(ctx, false, "", false)
				if err != nil {
					t.Fatalf("[%s] GetFoldersWithStatus: %v", tc.ID, err)
				}
				if len(folders) != len(tc.Folders) {
					t.Fatalf("[%s] folders len = %d, want %d", tc.ID, len(folders), len(tc.Folders))
				}
				for i, wf := range tc.Folders {
					gf := folders[i]
					if gf.Path != wf.Path || gf.Status == nil ||
						gf.Status.Exists != wf.Exists || gf.Status.Recent != wf.Recent ||
						gf.Status.UIDValidity != wf.UIDValidity || gf.Status.UIDNext != wf.UIDNext {
						t.Errorf("[%s] folder[%d] = %s status=%+v, want %+v", tc.ID, i, gf.Path, gf.Status, wf)
					}
				}

			case "session-folder-crud-and-subscribe":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				created, err := c.CreateFolder(ctx, "INBOX/Projects/Café", false)
				if err != nil {
					t.Fatalf("[%s] CreateFolder: %v", tc.ID, err)
				}
				if created.Path != tc.CreatedPath || created.FullName != tc.CreatedFullName {
					t.Errorf("[%s] created = %+v, want path=%q full=%q", tc.ID, created, tc.CreatedPath, tc.CreatedFullName)
				}
				if err := created.Subscribe(ctx); err != nil {
					t.Fatalf("[%s] Subscribe: %v", tc.ID, err)
				}
				if err := created.Unsubscribe(ctx); err != nil {
					t.Fatalf("[%s] Unsubscribe: %v", tc.ID, err)
				}
				if err := created.Rename(ctx, "INBOX/Projects/Done", false); err != nil {
					t.Fatalf("[%s] Rename: %v", tc.ID, err)
				}
				if _, err := c.GetFolderByPath(ctx, "INBOX/Projects/Done"); (err == nil) != tc.RenamedExists {
					t.Errorf("[%s] renamed folder presence mismatch: err=%v", tc.ID, err)
				}
				if err := created.Delete(ctx, false); err != nil {
					t.Fatalf("[%s] Delete: %v", tc.ID, err)
				}
				if _, err := c.GetFolderByPath(ctx, "INBOX/Projects/Done"); errors.Is(err, imap.ErrFolderNotFound) != tc.DeletedAbsent {
					t.Errorf("[%s] deleted folder absence mismatch: err=%v", tc.ID, err)
				}

			case "session-select-examine-status":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				inbox, err := c.GetFolderByPath(ctx, "INBOX")
				if err != nil {
					t.Fatalf("[%s] GetFolderByPath: %v", tc.ID, err)
				}
				sel, err := inbox.Select(ctx)
				if err != nil {
					t.Fatalf("[%s] Select: %v", tc.ID, err)
				}
				if sel.Exists != tc.Select.Exists || sel.Recent != tc.Select.Recent ||
					sel.UIDValidity != tc.Select.UIDValidity || sel.UIDNext != tc.Select.UIDNext ||
					sel.Unseen != tc.Select.Unseen {
					t.Errorf("[%s] select = %+v, want %+v", tc.ID, sel, tc.Select)
				}
				ex, err := inbox.Examine(ctx)
				if err != nil {
					t.Fatalf("[%s] Examine: %v", tc.ID, err)
				}
				if ex.Exists != tc.Examine.Exists || ex.Recent != tc.Examine.Recent ||
					ex.UIDValidity != tc.Examine.UIDValidity || ex.UIDNext != tc.Examine.UIDNext {
					t.Errorf("[%s] examine = %+v, want %+v", tc.ID, ex, tc.Examine)
				}
				st, err := inbox.FolderStatus(ctx)
				if err != nil {
					t.Fatalf("[%s] FolderStatus: %v", tc.ID, err)
				}
				if st.Messages != tc.Status.Messages || st.Recent != tc.Status.Recent ||
					st.UIDNext != tc.Status.UIDNext || st.UIDValidity != tc.Status.UIDValidity ||
					st.Unseen != tc.Status.Unseen {
					t.Errorf("[%s] status = %+v, want %+v", tc.ID, st, tc.Status)
				}

			case "session-search-and-fetch-messages":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				inbox, err := c.GetFolderByPath(ctx, "INBOX")
				if err != nil {
					t.Fatalf("[%s] GetFolderByPath: %v", tc.ID, err)
				}
				col, err := inbox.Query().All().LeaveUnread().Get(ctx)
				if err != nil {
					t.Fatalf("[%s] Query().All().Get: %v", tc.ID, err)
				}
				if col.Len() != tc.AllCount {
					t.Fatalf("[%s] all_count = %d, want %d", tc.ID, col.Len(), tc.AllCount)
				}
				unseenCount, err := inbox.Query().Unseen().Count(ctx)
				if err != nil {
					t.Fatalf("[%s] Unseen Count: %v", tc.ID, err)
				}
				if unseenCount != tc.UnseenCountAfterFetch {
					t.Errorf("[%s] unseen_count_after_fetch = %d, want %d", tc.ID, unseenCount, tc.UnseenCountAfterFetch)
				}
				aliceUIDs, err := inbox.Query().From("alice@example.test").Search(ctx)
				if err != nil {
					t.Fatalf("[%s] From Search: %v", tc.ID, err)
				}
				if !slices.Equal(aliceUIDs, tc.FromAliceUIDs) {
					t.Errorf("[%s] from_alice_uids = %v, want %v", tc.ID, aliceUIDs, tc.FromAliceUIDs)
				}
				byUID, err := inbox.Query().GetMessageByUID(ctx, 101)
				if err != nil || byUID.Subject() != tc.ByUIDSubject {
					t.Errorf("[%s] GetMessageByUID(101) = %v / %v, want %q", tc.ID, byUID, err, tc.ByUIDSubject)
				}
				byMsgn, err := inbox.Query().GetMessageByMsgn(ctx, 2)
				if err != nil || byMsgn.Subject() != tc.ByMsgnSubject {
					t.Errorf("[%s] GetMessageByMsgn(2) = %v / %v, want %q", tc.ID, byMsgn, err, tc.ByMsgnSubject)
				}
				for i, wm := range tc.Messages {
					gm := col.Items[i]
					if gm.UID != wm.UID || gm.Msgn != wm.Msgn || gm.Subject() != wm.Subject ||
						gm.From()[0].Full != wm.From || strings.TrimSpace(gm.TextBody()) != wm.TextBody ||
						gm.HasHTMLBody() != wm.HasHTML {
						t.Errorf("[%s] msg[%d] mismatch: uid=%d msgn=%d subj=%q body=%q html=%v", tc.ID, i, gm.UID, gm.Msgn, gm.Subject(), gm.TextBody(), gm.HasHTMLBody())
					}
					for _, fl := range wm.Flags {
						if !gm.HasFlag(fl) {
							t.Errorf("[%s] msg[%d] missing expected flag %q", tc.ID, i, fl)
						}
					}
				}

			case "session-fetch-order-and-pagination":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				inbox, _ := c.GetFolderByPath(ctx, "INBOX")

				descCol, err := inbox.Query().All().SetFetchOrderDesc().Get(ctx)
				if err != nil {
					t.Fatalf("[%s] desc Get: %v", tc.ID, err)
				}
				var descUIDs []uint32
				for _, m := range descCol.Items {
					descUIDs = append(descUIDs, m.UID)
				}
				if !slices.Equal(descUIDs, tc.DescUIDs) {
					t.Errorf("[%s] desc_uids = %v, want %v", tc.ID, descUIDs, tc.DescUIDs)
				}

				p1, err := inbox.Query().All().Paginate(ctx, 1, 1)
				if err != nil || len(p1.Items) != 1 || p1.Items[0].UID != tc.Page1UIDs[0] {
					t.Errorf("[%s] page1 mismatch: %+v err=%v", tc.ID, p1, err)
				}
				p2, err := inbox.Query().All().Paginate(ctx, 1, 2)
				if err != nil || len(p2.Items) != 1 || p2.Items[0].UID != tc.Page2UIDs[0] {
					t.Errorf("[%s] page2 mismatch: %+v err=%v", tc.ID, p2, err)
				}
				gt, err := inbox.Query().GetByUIDGreater(ctx, 101)
				if err != nil || gt.Len() != 1 || gt.First().UID != tc.UIDGreater101[0] {
					t.Errorf("[%s] uid_greater_101 mismatch: %+v err=%v", tc.ID, gt, err)
				}

			case "session-overview":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				inbox, _ := c.GetFolderByPath(ctx, "INBOX")
				ov, err := inbox.Overview(ctx, "1:*")
				if err != nil {
					t.Fatalf("[%s] Overview: %v", tc.ID, err)
				}
				for uidStr, wantHdr := range tc.Overview {
					uidNum, _ := strconv.ParseUint(uidStr, 10, 32)
					h, ok := ov[uint32(uidNum)]
					if !ok {
						t.Fatalf("[%s] overview missing UID %s", tc.ID, uidStr)
					}
					if h.Subject != wantHdr.Subject || h.MessageID != wantHdr.MessageID {
						t.Errorf("[%s] overview[%s] = (%q, %q), want (%q, %q)", tc.ID, uidStr, h.Subject, h.MessageID, wantHdr.Subject, wantHdr.MessageID)
					}
				}

			case "session-flags-set-unset":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				inbox, _ := c.GetFolderByPath(ctx, "INBOX")
				msg, err := inbox.Query().GetMessageByUID(ctx, 101)
				if err != nil {
					t.Fatalf("[%s] GetMessageByUID: %v", tc.ID, err)
				}
				if err := msg.SetFlag(ctx, "Flagged"); err != nil {
					t.Fatalf("[%s] SetFlag: %v", tc.ID, err)
				}
				if msg.HasFlag("Flagged") != tc.HasFlaggedAfterSet {
					t.Errorf("[%s] has_flagged_after_set = %v, want %v", tc.ID, msg.HasFlag("Flagged"), tc.HasFlaggedAfterSet)
				}
				if err := msg.UnsetFlag(ctx, "Flagged"); err != nil {
					t.Fatalf("[%s] UnsetFlag: %v", tc.ID, err)
				}
				if msg.HasFlag("Flagged") != tc.HasFlaggedAfterUnset {
					t.Errorf("[%s] has_flagged_after_unset = %v, want %v", tc.ID, msg.HasFlag("Flagged"), tc.HasFlaggedAfterUnset)
				}

			case "session-append-copy-move":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				inbox, _ := c.GetFolderByPath(ctx, "INBOX")
				rawMsg := []byte("From: Test <test@example.test>\r\nSubject: Appended\r\nDate: Tue, 15 Dec 2026 12:00:00 +0000\r\n\r\nBody\r\n")
				if err := inbox.AppendMessage(ctx, rawMsg, []string{`\Seen`}, nil); err != nil {
					t.Fatalf("[%s] AppendMessage: %v", tc.ID, err)
				}
				st, _ := inbox.FolderStatus(ctx)
				if st.Messages != tc.InboxMessagesAfterAppend {
					t.Errorf("[%s] inbox_messages_after_append = %d, want %d", tc.ID, st.Messages, tc.InboxMessagesAfterAppend)
				}
				msg, err := inbox.Query().GetMessageByUID(ctx, 101)
				if err != nil {
					t.Fatalf("[%s] GetMessageByUID(101): %v", tc.ID, err)
				}
				if err := msg.Copy(ctx, "INBOX/Archive", false); err != nil {
					t.Fatalf("[%s] Copy: %v", tc.ID, err)
				}
				arch, _ := c.GetFolderByPath(ctx, "INBOX/Archive")
				archSt, _ := arch.FolderStatus(ctx)
				if archSt.Messages != tc.ArchiveMessagesAfterCopy {
					t.Errorf("[%s] archive_messages_after_copy = %d, want %d", tc.ID, archSt.Messages, tc.ArchiveMessagesAfterCopy)
				}
				if err := msg.Move(ctx, "INBOX/Trash", false); err != nil {
					t.Fatalf("[%s] Move: %v", tc.ID, err)
				}
				stAfterMove, _ := inbox.FolderStatus(ctx)
				trash, _ := c.GetFolderByPath(ctx, "INBOX/Trash")
				trashSt, _ := trash.FolderStatus(ctx)
				if stAfterMove.Messages != tc.InboxMessagesAfterMove || trashSt.Messages != tc.TrashMessagesAfterMove {
					t.Errorf("[%s] after move inbox=%d trash=%d, want %d/%d", tc.ID, stAfterMove.Messages, trashSt.Messages, tc.InboxMessagesAfterMove, tc.TrashMessagesAfterMove)
				}

			case "session-delete-restore-expunge":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				inbox, _ := c.GetFolderByPath(ctx, "INBOX")
				msg, err := inbox.Query().GetMessageByUID(ctx, 102)
				if err != nil {
					t.Fatalf("[%s] GetMessageByUID(102): %v", tc.ID, err)
				}
				if err := msg.Delete(ctx, false, "", false); err != nil {
					t.Fatalf("[%s] Delete(no expunge): %v", tc.ID, err)
				}
				if msg.HasFlag("Deleted") != tc.HasDeletedBeforeRestore {
					t.Errorf("[%s] has_deleted_before_restore = %v, want %v", tc.ID, msg.HasFlag("Deleted"), tc.HasDeletedBeforeRestore)
				}
				if err := msg.Restore(ctx, false); err != nil {
					t.Fatalf("[%s] Restore: %v", tc.ID, err)
				}
				if msg.HasFlag("Deleted") != tc.HasDeletedAfterRestore {
					t.Errorf("[%s] has_deleted_after_restore = %v, want %v", tc.ID, msg.HasFlag("Deleted"), tc.HasDeletedAfterRestore)
				}
				if err := msg.Delete(ctx, true, "", false); err != nil {
					t.Fatalf("[%s] Delete(expunge): %v", tc.ID, err)
				}
				st, _ := inbox.FolderStatus(ctx)
				if st.Messages != tc.InboxMessagesAfterExpunge {
					t.Errorf("[%s] inbox_messages_after_expunge = %d, want %d", tc.ID, st.Messages, tc.InboxMessagesAfterExpunge)
				}

			case "session-idle-new-message":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				inbox, _ := c.GetFolderByPath(ctx, "INBOX")

				stopErr := errors.New("stop-idle")
				var gotMsg *imap.Message
				go func() {
					time.Sleep(150 * time.Millisecond)
					srv.mu.Lock()
					f := srv.folders["INBOX"]
					f.messages = append(f.messages, &mockMessage{
						uid:   103,
						flags: []string{`\Recent`},
						header: "From: Idle Sender <idle@example.test>\r\n" +
							"To: Bob Example <bob@example.test>\r\n" +
							"Subject: New Idle Arrival\r\n" +
							"Date: Tue, 15 Dec 2026 12:00:00 +0000\r\n" +
							"Message-ID: <msg-3@example.test>\r\n" +
							"MIME-Version: 1.0\r\n" +
							"Content-Type: text/plain; charset=UTF-8\r\n",
						body: "Arrived during IMAP IDLE.\r\n",
					})
					msgn := uint32(len(f.messages))
					srv.mu.Unlock()
					srv.idleNotify <- msgn
				}()
				err = inbox.Idle(ctx, func(m *imap.Message) error {
					gotMsg = m
					return stopErr
				}, imap.WithIdleTimeout(5*time.Second))
				if !errors.Is(err, stopErr) {
					t.Fatalf("[%s] Idle returned %v, want stopErr", tc.ID, err)
				}
				if gotMsg == nil || gotMsg.Msgn != tc.Received.Msgn ||
					gotMsg.Subject() != tc.Received.Subject ||
					gotMsg.From()[0].Full != tc.Received.From ||
					strings.TrimSpace(gotMsg.TextBody()) != tc.Received.TextBody {
					t.Errorf("[%s] received = %+v, want %+v", tc.ID, gotMsg, tc.Received)
				}

			case "session-message-thread":
				c, err := connectClient("bob@example.test", "secret-pass", imap.AuthLogin)
				if err != nil {
					t.Fatalf("[%s] Connect: %v", tc.ID, err)
				}
				defer func() { _ = c.Disconnect(ctx) }()
				inbox, _ := c.GetFolderByPath(ctx, "INBOX")
				msg1, err := inbox.Query().GetMessageByUID(ctx, 101)
				if err != nil {
					t.Fatalf("[%s] GetMessageByUID(101): %v", tc.ID, err)
				}
				thread, err := msg1.Thread(ctx, inbox, nil)
				if err != nil {
					t.Fatalf("[%s] Thread: %v", tc.ID, err)
				}
				if len(thread) != tc.ThreadCount {
					t.Fatalf("[%s] thread_count = %d, want %d", tc.ID, len(thread), tc.ThreadCount)
				}
				var gotIDs []string
				for _, m := range thread {
					gotIDs = append(gotIDs, m.MessageID())
				}
				if !slices.Equal(gotIDs, tc.MessageIDs) {
					t.Errorf("[%s] message_ids = %v, want %v", tc.ID, gotIDs, tc.MessageIDs)
				}

			default:
				t.Errorf("unhandled imap-sessions case %q", tc.ID)
			}
		})
	}
}

func TestMessagePeekUsesBodyPeek(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	srv := startConformanceIMAPServer(t)

	host, port := srv.hostPort()
	cfg := imap.DefaultConfig()
	acct := imap.DefaultAccountConfig()
	acct.Host = host
	acct.Port = port
	acct.Encryption = imap.EncryptionSSL
	acct.Username = "bob@example.test"
	acct.Password = "secret-pass"
	acct.TLSConfig = &tls.Config{RootCAs: srv.rootCAs, ServerName: "127.0.0.1"}
	cfg.Accounts["default"] = acct

	c, err := imap.NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer func() { _ = c.Disconnect(ctx) }()

	inbox, err := c.GetFolderByPath(ctx, "INBOX")
	if err != nil {
		t.Fatalf("GetFolderByPath: %v", err)
	}
	// Fetch headers only with MarkAsRead (FTUID), then call Peek(): server must NOT set \Seen.
	col, err := inbox.Query().UID("102").MarkAsRead().SetFetchBody(false).Get(ctx)
	if err != nil || col.Len() != 1 {
		t.Fatalf("fetch header-only msg 102: col=%+v err=%v", col, err)
	}
	msg := col.First()
	if err := msg.Peek(ctx); err != nil {
		t.Fatalf("Peek: %v", err)
	}
	if !strings.Contains(msg.TextBody(), "Thanks Alice") {
		t.Errorf("Peek body = %q", msg.TextBody())
	}
	// Verify unseen count is still 1 (msg 102 remained unread).
	unseen, err := inbox.Query().Unseen().Count(ctx)
	if err != nil {
		t.Fatalf("Unseen Count: %v", err)
	}
	if unseen != 1 {
		t.Errorf("Unseen count after Peek() = %d, want 1", unseen)
	}
}
