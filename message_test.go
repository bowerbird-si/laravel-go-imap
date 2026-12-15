package imap_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

func TestParseMessageDatesAndSpoofing(t *testing.T) {
	t.Parallel()
	dateCases := []struct {
		name string
		raw  string
		year int
	}{
		{"rfc5322", "Mon, 15 Dec 2026 10:00:00 +0000", 2026},
		{"phpmailer_0580", "Sat, 31 Aug 2013 20:08:23 +0580", 2013},
		{"missing_c_ut", "04 Jan 2018 10:12:47 UT", 2018},
		{"dotted", "2022.02.15-06.52.44", 2022},
		{"german_aqua", "Mi., 23 Apr. 2025 09:48:37 +0200 (MESZ)", 2025},
		{"german_dup", "Di., 15 Feb. 2022 06:52:44 +0100 (MEZ)/Di., 15 Feb. 2022 06:52:44 +0100 (MEZ)", 2022},
		{"french_dup", "fr., 25 nov. 2022 06:27:14 +0100/fr., 25 nov. 2022 06:27:14 +0100", 2022},
		{"double_tz_comment", "Mon, 20 Nov 2017 20:31:31 +0800 (GMT+8:00)", 2017},
		{"ampm_tz", "22 Jun 18 03:56:36 PM -05:00 (GMT -05:00)", 2018},
		{"ut_plus_offset", "14 Sep 2019 00:10:08 UT +0200", 2019},
		{"dup_time_offset", "Tue, 08 Nov 2022 18:47:20 +0000 14:03:33 +0000", 2022},
		{"comma_after_day", "Sat, 10, Dec 2022 09:35:19 +0100", 2022},
		{"thur_weekday", "Thur, 16 Mar 2023 15:33:07 +0400", 2023},
	}
	for _, tc := range dateCases {
		t.Run(tc.name, func(t *testing.T) {
			raw := "From: a@example.test\r\nDate: " + tc.raw + "\r\n\r\nBody"
			msg, err := imap.ParseMessageString(raw)
			if err != nil {
				t.Fatalf("ParseMessageString(%q): %v", tc.raw, err)
			}
			if msg.Date() == nil || msg.Date().Year() != tc.year {
				t.Errorf("Date() = %v, want year %d", msg.Date(), tc.year)
			}
		})
	}

	// Invalid date returns ErrInvalidMessageDate unless FallbackDate is configured.
	badDateRaw := "From: a@example.test\r\nDate: definitely-not-a-date\r\n\r\nBody"
	if _, err := imap.ParseMessageString(badDateRaw); !errors.Is(err, imap.ErrInvalidMessageDate) {
		t.Errorf("expected ErrInvalidMessageDate, got %v", err)
	}
	fallback := time.Date(1970, 1, 1, 0, 0, 0, 0, time.UTC)
	cfg := imap.DefaultConfig()
	cfg.Options.FallbackDate = &fallback
	msgFallback, err := imap.ParseMessageString(badDateRaw, imap.WithParseConfig(cfg))
	if err != nil || msgFallback.Date() == nil || !msgFallback.Date().Equal(fallback) {
		t.Errorf("FallbackDate failed: err=%v, date=%v", err, msgFallback.Date())
	}

	// Spoofing detection: sets Header.Spoofed by default, errors when DetectSpoofingError is true.
	spoofRaw := "From: Alice <alice@example.test>\r\nReply-To: Mallory <mallory@example.test>\r\n\r\nHi"
	msgSpoof, err := imap.ParseMessageString(spoofRaw)
	if err != nil {
		t.Fatalf("ParseMessageString(spoof): %v", err)
	}
	if !msgSpoof.Header.Spoofed {
		t.Errorf("expected Header.Spoofed == true")
	}
	cfgErr := imap.DefaultConfig()
	cfgErr.Security.DetectSpoofingError = true
	if _, err := imap.ParseMessageString(spoofRaw, imap.WithParseConfig(cfgErr)); !errors.Is(err, imap.ErrSpoofingDetected) {
		t.Errorf("expected ErrSpoofingDetected, got %v", err)
	}
}

func TestParseMessageMemoryLimits(t *testing.T) {
	t.Parallel()
	lim := imap.DefaultLimits()
	lim.MaxMessageBytes = 128
	oversized := "From: a@example.test\r\nSubject: big\r\n\r\n" + strings.Repeat("A", 256)
	if _, err := imap.ParseMessageString(oversized, imap.WithParseLimits(lim)); !errors.Is(err, imap.ErrMessageLimitExceeded) {
		t.Errorf("expected ErrMessageLimitExceeded, got %v", err)
	}
}

func TestWhereQueryBuilderFormatting(t *testing.T) {
	t.Parallel()
	q := imap.NewQuery(nil, "INBOX").
		From("alice@example.test").
		Unseen().
		Since(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)).
		Subject(`Hello "World"`).
		Header("X-Custom", "value").
		UIDIn([]uint32{10, 20, 30}).
		When(true, func(w *imap.WhereQuery) { w.Flagged() }).
		Unless(false, func(w *imap.WhereQuery) { w.NoXSpam() })

	raw, err := q.RawQuery()
	if err != nil {
		t.Fatalf("RawQuery: %v", err)
	}
	want := `FROM "alice@example.test" UNSEEN SINCE "01-Dec-2026" SUBJECT "Hello \"World\"" HEADER "X-Custom" "value" UID 10,20,30 FLAGGED HEADER "X-Spam-Flag" "NO"`
	if raw != want {
		t.Errorf("RawQuery() =\n  %s\nwant:\n  %s", raw, want)
	}

	if _, err := imap.NewQuery(nil, "INBOX").Where("EVIL_CRITERIA").RawQuery(); !errors.Is(err, imap.ErrInvalidSearchCriteria) {
		t.Errorf("expected ErrInvalidSearchCriteria, got %v", err)
	}
}
