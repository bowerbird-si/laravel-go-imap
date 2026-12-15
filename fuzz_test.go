package imap_test

import (
	"strings"
	"testing"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

func FuzzParseResponseLine(f *testing.F) {
	f.Add([]byte(`* OK [CAPABILITY IMAP4rev1 IDLE] Ready`))
	f.Add([]byte(`* 1 FETCH (UID 42 FLAGS (\Seen \Flagged) RFC822.SIZE 1024)`))
	f.Add([]byte(`* LIST (\HasNoChildren) "/" "INBOX/Sent"`))
	f.Add([]byte(`A0001 OK SELECT completed`))
	f.Add([]byte(`+ idling`))
	f.Add([]byte(`* 1 FETCH (BODYSTRUCTURE ((((((((((((((((((((((`))

	lim := imap.DefaultLimits()
	lim.MaxResponseLineBytes = 4096
	lim.MaxBodyStructureDepth = 16
	lim.MaxBodyStructureNodes = 256
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = imap.ParseResponseLine(data, lim)
	})
}

func FuzzParseBodyStructure(f *testing.F) {
	f.Add(`("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 120 4)`)
	f.Add(`(("TEXT" "PLAIN" NIL NIL NIL "7BIT" 10 1)("APPLICATION" "PDF" ("NAME" "a.pdf") NIL NIL "BASE64" 50) "MIXED")`)
	f.Add(`(((((((((((((((((((((((((((((((((`)

	lim := imap.DefaultLimits()
	lim.MaxBodyStructureDepth = 16
	lim.MaxBodyStructureNodes = 256
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = imap.ParseBodyStructure(raw, lim)
	})
}

func FuzzDecodeUTF7IMAP(f *testing.F) {
	f.Add("INBOX")
	f.Add("Entw&APw-rfe")
	f.Add("A&-B")
	f.Add("&ZeVnLIqe-")
	f.Add("&unterminated")
	f.Add("&!!!-")

	f.Fuzz(func(t *testing.T, s string) {
		decoded, err := imap.DecodeUTF7IMAP(s)
		if err == nil {
			_ = imap.EncodeUTF7IMAP(decoded)
		}
	})
}

func FuzzParseMessage(f *testing.F) {
	f.Add([]byte("From: a@example.test\r\nSubject: Hi\r\n\r\nBody"))
	f.Add([]byte("From: =?UTF-8?B?QWxpY2U=?= <a@example.test>\r\nDate: Mi., 23 Apr. 2025 09:48:37 +0200 (MESZ)\r\n\r\nHello"))
	f.Add([]byte("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Disposition: attachment; filename=../../a\r\n\r\nhi\r\n--x--"))

	lim := imap.DefaultLimits()
	lim.MaxMessageBytes = 64 * 1024
	lim.MaxAttachmentBytes = 64 * 1024
	lim.MaxTotalAttachmentsBytes = 64 * 1024
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = imap.ParseMessage(raw, imap.WithParseLimits(lim))
	})
}

func FuzzSanitizeAttachmentName(f *testing.F) {
	f.Add("../../etc/passwd")
	f.Add("CON.txt")
	f.Add("report\x00.pdf")
	f.Add("sub\\file.png")
	f.Add("normal-file_1.pdf")

	f.Fuzz(func(t *testing.T, name string) {
		safe := imap.SanitizeFilename(name)
		if strings.Contains(safe, "..") || strings.ContainsAny(safe, "/\\\x00") {
			t.Fatalf("SanitizeFilename(%q) produced unsafe %q", name, safe)
		}
	})
}
