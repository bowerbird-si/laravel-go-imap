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
