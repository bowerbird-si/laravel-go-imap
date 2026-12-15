package imap_test

import (
	"errors"
	"strings"
	"testing"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

func TestUTF7IMAPRoundTrip(t *testing.T) {
	t.Parallel()
	cases := []struct {
		utf8 string
		wire string
	}{
		{"INBOX", "INBOX"},
		{"A&B", "A&-B"},
		{"Entwürfe", "Entw&APw-rfe"},
		{"INBOX/日本語", "INBOX/&ZeVnLIqe-"},
		{"&-&", "&--&-"},
	}
	for _, tc := range cases {
		gotWire := imap.EncodeUTF7IMAP(tc.utf8)
		if gotWire != tc.wire {
			t.Errorf("EncodeUTF7IMAP(%q) = %q, want %q", tc.utf8, gotWire, tc.wire)
		}
		gotUTF8, err := imap.DecodeUTF7IMAP(tc.wire)
		if err != nil {
			t.Fatalf("DecodeUTF7IMAP(%q) error: %v", tc.wire, err)
		}
		if gotUTF8 != tc.utf8 {
			t.Errorf("DecodeUTF7IMAP(%q) = %q, want %q", tc.wire, gotUTF8, tc.utf8)
		}
	}

	if _, err := imap.DecodeUTF7IMAP("INBOX/&unterminated"); !errors.Is(err, imap.ErrResponse) {
		t.Errorf("expected ErrResponse on unterminated shift, got %v", err)
	}
	if _, err := imap.DecodeUTF7IMAP("INBOX/&!!!-"); !errors.Is(err, imap.ErrResponse) {
		t.Errorf("expected ErrResponse on invalid base64, got %v", err)
	}
}

func TestWireValidatorsRejectInjection(t *testing.T) {
	t.Parallel()
	badAtoms := []string{"", "foo bar", "foo\r\nLOGOUT", "foo\n", "foo\x00", "a(b)", "a)b", "a{1}", `a"b`, `a\b`, "a*b", "a%b", "a]b"}
	for _, bad := range badAtoms {
		if err := imap.ValidateAtom(bad); !errors.Is(err, imap.ErrCommandInjection) {
			t.Errorf("ValidateAtom(%q) = %v, want ErrCommandInjection", bad, err)
		}
	}
	if err := imap.ValidateAtom("CustomFlag"); err != nil {
		t.Errorf("ValidateAtom(CustomFlag) unexpected error: %v", err)
	}

	if err := imap.ValidateFlag(`\Seen`); err != nil {
		t.Errorf("ValidateFlag(\\Seen) unexpected error: %v", err)
	}
	if err := imap.ValidateFlag(`\Seen \Deleted`); !errors.Is(err, imap.ErrCommandInjection) {
		t.Errorf("ValidateFlag with space = %v, want ErrCommandInjection", err)
	}

	for _, goodSet := range []string{"1", "1:5", "1:*", "*", "1,3,5:10"} {
		if err := imap.ValidateSequenceSet(goodSet); err != nil {
			t.Errorf("ValidateSequenceSet(%q) unexpected error: %v", goodSet, err)
		}
	}
	for _, badSet := range []string{"", "0", "1:0", "1:2:3", "1,2 ", "1\r\nLOGOUT", "abc"} {
		if err := imap.ValidateSequenceSet(badSet); !errors.Is(err, imap.ErrCommandInjection) {
			t.Errorf("ValidateSequenceSet(%q) = %v, want ErrCommandInjection", badSet, err)
		}
	}

	if _, err := imap.EncodeString("has\x00nul"); !errors.Is(err, imap.ErrCommandInjection) {
		t.Errorf("EncodeString with NUL = %v, want ErrCommandInjection", err)
	}
}

func TestParseBodyStructureAndBounds(t *testing.T) {
	t.Parallel()
	raw := `(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 120 4)("APPLICATION" "PDF" ("NAME" "doc.pdf") "<cid1>" "Invoice" "BASE64" 4096 NIL ("ATTACHMENT" ("FILENAME" "doc.pdf"))) "MIXED" ("BOUNDARY" "b1"))`
	bs, err := imap.ParseBodyStructure(raw, imap.DefaultLimits())
	if err != nil {
		t.Fatalf("ParseBodyStructure failed: %v", err)
	}
	if !bs.Multipart || bs.Type != "multipart" || bs.Subtype != "mixed" || len(bs.Parts) != 2 {
		t.Fatalf("unexpected multipart BODYSTRUCTURE: %+v", bs)
	}
	if bs.Parts[0].Section != "1" || bs.Parts[0].Type != "text" || bs.Parts[0].Subtype != "plain" || bs.Parts[0].Params["charset"] != "UTF-8" {
		t.Errorf("unexpected part 1: %+v", bs.Parts[0])
	}
	if bs.Parts[1].Section != "2" || bs.Parts[1].ID != "cid1" || bs.Parts[1].Disposition != "attachment" || bs.Parts[1].DispositionParams["filename"] != "doc.pdf" {
		t.Errorf("unexpected part 2: %+v", bs.Parts[1])
	}

	// Deeply nested BODYSTRUCTURE must fail with ErrBodyStructureDepthExceeded.
	deep := strings.Repeat("(", 64) + `"TEXT"` + strings.Repeat(")", 64)
	lim := imap.DefaultLimits()
	lim.MaxBodyStructureDepth = 16
	if _, err := imap.ParseBodyStructure(deep, lim); !errors.Is(err, imap.ErrBodyStructureDepthExceeded) {
		t.Errorf("expected ErrBodyStructureDepthExceeded, got %v", err)
	}
}

func TestResolveEncodingAlias(t *testing.T) {
	t.Parallel()
	cases := []struct {
		input, fallback, want string
	}{
		{"utf8", "UTF-8", "UTF-8"},
		{"latin1", "UTF-8", "ISO-8859-1"},
		{"cp1252", "UTF-8", "windows-1252"},
		{"win-1252", "UTF-8", "UTF-8"},
		{"iso88591", "UTF-8", "ISO-8859-1"},
		{"us-ascii", "UTF-8", "us-ascii"},
		{"gb2312", "UTF-8", "GB2312"},
		{"utf-7-imap", "UTF-8", "UTF7-IMAP"},
		{"", "UTF-8", "UTF-8"},
		{"x-custom-unknown-999", "ISO-8859-1", "ISO-8859-1"},
	}
	for _, tc := range cases {
		if got := imap.ResolveEncodingAlias(tc.input, tc.fallback); got != tc.want {
			t.Errorf("ResolveEncodingAlias(%q, %q) = %q, want %q", tc.input, tc.fallback, got, tc.want)
		}
	}
}

func TestAttributeOperations(t *testing.T) {
	t.Parallel()
	attr := imap.NewAttribute("tags", "alpha", "beta")
	attr.Add("gamma")
	if attr.Count() != 3 || attr.First() != "alpha" || attr.Last() != "gamma" {
		t.Fatalf("unexpected attribute state: %+v", attr)
	}
	if attr.String() != "alpha, beta, gamma" {
		t.Errorf("String() = %q", attr.String())
	}
	if !attr.Contains("beta") || attr.Contains("delta") {
		t.Errorf("unexpected Contains results")
	}
}

func TestQueryConfigSizeAndDateValidation(t *testing.T) {
	t.Parallel()
	cfg := imap.DefaultConfig()
	cfg.DateFormat = "d M Y"
	q := imap.NewQueryWithConfig(cfg, "INBOX").Where("ON", "2026-12-15").Larger(1024).Smaller(65536)
	raw, err := q.RawQuery()
	if err != nil {
		t.Fatalf("RawQuery: %v", err)
	}
	want := `ON "15 Dec 2026" LARGER 1024 SMALLER 65536`
	if raw != want {
		t.Errorf("RawQuery() = %q, want %q", raw, want)
	}

	cfgUnescaped := imap.DefaultConfig()
	cfgUnescaped.Options.UnescapedSearchDates = true
	q2 := imap.NewQueryWithConfig(cfgUnescaped, "INBOX").
		Where("SINCE", "2026-12-01").
		Where("BEFORE", "2026-12-31").
		LeaveUnread().
		SetFetchBody(false).
		SetFetchFlags(true).
		SetFetchOrderDesc().
		Limit(25, 2)
	raw2, err := q2.RawQuery()
	if err != nil {
		t.Fatalf("RawQuery unescaped: %v", err)
	}
	if raw2 != "SINCE 01-Dec-2026 BEFORE 31-Dec-2026" {
		t.Errorf("RawQuery unescaped = %q", raw2)
	}
	if q2.FetchOptions() != imap.FTPeek || q2.FetchBody() || !q2.FetchFlags() || q2.FetchOrder() != imap.FetchOrderDesc || q2.LimitValue() != 25 || q2.PageValue() != 2 || q2.Sequence() != imap.STUID {
		t.Errorf("unexpected query getters")
	}

	badDate := imap.NewQuery(nil, "INBOX").Where("SINCE", "not-a-valid-date-xyz")
	if _, err := badDate.RawQuery(); !errors.Is(err, imap.ErrMessageSearchValidation) {
		t.Errorf("invalid date error = %v, want ErrMessageSearchValidation", err)
	}
}

func TestConfigAccountInheritance(t *testing.T) {
	t.Parallel()
	cfg := imap.DefaultConfig()
	cfg.Accounts["support"] = imap.AccountConfig{
		Host:     "mail.example.test",
		Username: "support@example.test",
	}
	resolved, err := cfg.AccountConfig("support")
	if err != nil {
		t.Fatalf("AccountConfig(support): %v", err)
	}
	if resolved.Port != 993 || resolved.Encryption != imap.EncryptionSSL || resolved.RFC != "RFC822" || resolved.Timeout != imap.DefaultTimeout {
		t.Errorf("unexpected inherited account: %+v", resolved)
	}

	isolated := imap.DefaultConfig()
	isolated.DisableDefaultInherit = true
	isolated.Accounts["isolated"] = imap.AccountConfig{
		Host: "isolated.example.test",
		Port: 1993,
	}
	resIso, err := isolated.AccountConfig("isolated")
	if err != nil {
		t.Fatalf("AccountConfig(isolated): %v", err)
	}
	if resIso.Port != 1993 || resIso.Host != "isolated.example.test" || resIso.Username != "" || resIso.Encryption != "" {
		t.Errorf("isolated account unexpectedly inherited defaults: %+v", resIso)
	}
}
