package imap

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestAccountPresentation(t *testing.T) {
	for _, oauth := range []bool{false, true} {
		const marker = "synthetic-credential"
		acct := DefaultAccountConfig()
		acct.Password = marker
		cfg := DefaultConfig()
		cfg.Accounts["default"] = acct
		var trace bytes.Buffer
		left, right := net.Pipe()
		defer left.Close()
		defer right.Close()
		p := &Protocol{account: acct, encrypted: true, conn: left, bw: bufio.NewWriter(left), limits: DefaultLimits(), debug: true,
			debugFunc: func(_, line string) { trace.WriteString(line) }}
		p.wr = newWireReader(left, p.limits, p.trace)
		go func() {
			defer right.Close()
			_ = right.SetDeadline(time.Now().Add(2 * time.Second))
			line, err := bufio.NewReader(right).ReadString('\n')
			if err != nil {
				return
			}
			tag, _, _ := strings.Cut(line, " ")
			fmt.Fprintf(right, "%s NO [%s] %s\r\n", tag, marker, marker)
		}()
		var err error
		if oauth {
			err = p.AuthenticateXOAuth2(context.Background(), "inbox@example.org", marker)
		} else {
			err = p.Login(context.Background(), "inbox@example.org", marker)
		}
		if !errors.Is(err, ErrAuthFailed) || strings.Contains(trace.String(), marker) {
			t.Fatal("unexpected authentication result or trace")
		}
		for _, v := range []any{acct, cfg, p, &Client{account: acct}, &ClientManager{config: cfg}, Message{config: cfg}, err} {
			for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
				if strings.Contains(fmt.Sprintf(format, v), marker) {
					t.Fatalf("unexpected account field in %T via %s", v, format)
				}
			}
		}
	}
}

func TestResponseBudget(t *testing.T) {
	w := newWireReader(strings.NewReader("* 1 EXISTS\r\n* 2 EXISTS\r\n"), Limits{MaxResponseLines: 1}, nil)
	if _, err := w.readResponseLine(true); err != nil {
		t.Fatal(err)
	}
	if _, err := w.readResponseLine(true); !errors.Is(err, ErrResponseLimitExceeded) {
		t.Fatal("expected line budget")
	}
	w = newWireReader(strings.NewReader("abcde"), Limits{MaxResponseBytes: 4}, nil)
	if _, err := w.readLiteralBytes(3); err != nil {
		t.Fatal(err)
	}
	if _, err := w.readLiteralBytes(2); !errors.Is(err, ErrResponseLimitExceeded) {
		t.Fatal("expected byte budget")
	}
}

func TestAttachmentDestination(t *testing.T) {
	a := Attachment{Filename: "note.txt", content: []byte("sample")}
	dir := t.TempDir()
	if _, err := a.Save(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Save(dir); err == nil {
		t.Fatal("expected a file name conflict")
	}
}

func TestMailboxLimits(t *testing.T) {
	raw := "Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: text/plain\r\n\r\nbody\r\n--x\r\nContent-Type: text/html\r\n\r\nhtml\r\n--x--\r\n"
	if _, err := ParseMessageString(raw, WithParseLimits(Limits{MaxBodyStructureNodes: 1})); err == nil {
		t.Fatal("expected part count error")
	}
	if _, err := ParseMessageReader(strings.NewReader(raw), WithParseLimits(Limits{MaxMessageBytes: 1<<63 - 1})); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseResponseLine([]byte("* 1 EXISTS"), Limits{MaxResponseLineBytes: 4}); !errors.Is(err, ErrLineLimitExceeded) {
		t.Fatal("expected line length error")
	}
}
