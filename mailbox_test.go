package imap_test

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

type msg struct {
	uid     int
	flags   string
	subject string
	body    string
}
type srv struct {
	l     net.Listener
	mu    sync.Mutex
	log   []string
	conns int
	boxes map[string][]*msg
	// return true when handled
	hook func(c net.Conn, tag, cmd, args string) bool
}

func start(t *testing.T) *srv {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &srv{l: l, boxes: map[string][]*msg{}}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			s.conns++
			s.mu.Unlock()
			go s.serve(c)
		}
	}()
	t.Cleanup(func() { l.Close() })
	return s
}
func in(set string, n, max int) bool {
	for _, p := range strings.Split(set, ",") {
		a, b, r := strings.Cut(p, ":")
		if !r {
			b = a
		}
		f := func(x string) int {
			if x == "*" {
				return max
			}
			v, _ := strconv.Atoi(x)
			return v
		}
		if n >= f(a) && n <= f(b) {
			return true
		}
	}
	return false
}
func (s *srv) serve(c net.Conn) {
	defer c.Close()
	r := bufio.NewReader(c)
	fmt.Fprint(c, "* OK ready\r\n")
	sel, ro := "", false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		tag, rest, _ := strings.Cut(line, " ")
		cmd, args, _ := strings.Cut(rest, " ")
		cmd = strings.ToUpper(cmd)
		uid := false
		if cmd == "UID" {
			uid = true
			cmd, args, _ = strings.Cut(args, " ")
			cmd = strings.ToUpper(cmd)
		}
		s.mu.Lock()
		s.log = append(s.log, sel+"| "+rest)
		hook := s.hook
		s.mu.Unlock()
		if cmd == "APPEND" {
			fmt.Fprint(c, "+ ready\r\n")
			if _, err := r.ReadString('\n'); err != nil {
				return
			}
			fmt.Fprintf(c, "%s OK [APPENDUID 45 12] appended\r\n", tag)
			continue
		}
		if hook != nil && hook(c, tag, cmd, args) {
			continue
		}
		s.mu.Lock()
		box := s.boxes[sel]
		id := func(i int, m *msg) int {
			if uid {
				return m.uid
			}
			return i + 1
		}
		set, a2, _ := strings.Cut(args, " ")
		var b strings.Builder
		st := "OK done"
		switch cmd {
		case "CAPABILITY":
			b.WriteString("* CAPABILITY IMAP4rev1 IDLE\r\n")
		case "LIST":
			for n := range s.boxes {
				fmt.Fprintf(&b, "* LIST (\\HasNoChildren) \"/\" \"%s\"\r\n", n)
			}
		case "SELECT", "EXAMINE":
			sel, ro = strings.Trim(args, "\""), cmd == "EXAMINE"
			if _, ok := s.boxes[sel]; !ok {
				sel = ""
				st = "NO no such mailbox"
				break
			}
			fmt.Fprintf(&b, "* %d EXISTS\r\n", len(s.boxes[sel]))
		case "SEARCH":
			b.WriteString("* SEARCH")
			for i, m := range box {
				fmt.Fprintf(&b, " %d", id(i, m))
			}
			b.WriteString("\r\n")
		case "FETCH":
			for i, m := range box {
				if !in(set, id(i, m), 1<<30) {
					continue
				}
				h := "From: a@example.com\r\nSubject: " + m.subject + "\r\n\r\n"
				fmt.Fprintf(&b, "* %d FETCH (UID %d FLAGS (%s) BODY[HEADER] {%d}\r\n%s BODY[TEXT] {%d}\r\n%s)\r\n", i+1, m.uid, m.flags, len(h), h, len(m.body), m.body)
			}
		case "STORE":
			if ro {
				st = "NO read-only"
				break
			}
			for i, m := range box {
				if in(set, id(i, m), 1<<30) {
					m.flags += " \\Deleted"
				}
			}
		case "MOVE":
			st = "NO not possible"
		case "COPY":
			d := strings.Trim(a2, "\"")
			for i, m := range box {
				if in(set, id(i, m), 1<<30) {
					cp := *m
					s.boxes[d] = append(s.boxes[d], &cp)
				}
			}
		case "EXPUNGE":
			var keep []*msg
			for _, m := range box {
				if !strings.Contains(m.flags, "Deleted") || (uid && !in(set, m.uid, 1<<30)) {
					keep = append(keep, m)
				}
			}
			s.boxes[sel] = keep
		}
		s.mu.Unlock()
		if cmd == "LOGOUT" {
			fmt.Fprintf(c, "* BYE\r\n%s OK\r\n", tag)
			return
		}
		fmt.Fprintf(c, "%s%s %s\r\n", b.String(), tag, st)
	}
}
func (s *srv) cfg(tw ...func(*imap.Config)) imap.Config {
	cfg := imap.DefaultConfig()
	cfg.Security.UnsafeAllowPlaintextLogin = true
	a := imap.DefaultAccountConfig()
	a.Host, a.Port = "127.0.0.1", s.l.Addr().(*net.TCPAddr).Port
	a.Encryption = imap.EncryptionNone
	a.Username, a.Password = "u", "p"
	cfg.Accounts["default"] = a
	for _, f := range tw {
		f(&cfg)
	}
	return cfg
}
func (s *srv) client(t *testing.T, tw ...func(*imap.Config)) *imap.Client {
	c, err := imap.NewClient(s.cfg(tw...))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Disconnect(context.Background()) })
	return c
}

var bg = context.Background()

func TestMailboxSessions(t *testing.T) {
	s := start(t)
	s.boxes["A"] = []*msg{{1, "", "first", "body"}, {2, "\\Deleted", "second", strings.Repeat("x", 500)}}
	s.boxes["B"] = []*msg{{1, "", "other", "body"}}
	s.boxes["Archive"] = nil
	c := s.client(t, func(cfg *imap.Config) { cfg.Limits.MaxLiteralBytes = 100 })
	q := imap.NewQuery(c, "A").LeaveUnread()
	if _, err := q.GetMessageByUID(bg, 2); err == nil {
		t.Fatal("expected size error")
	}
	get := func() *imap.Message {
		m, err := q.GetMessageByUID(bg, 1)
		if err != nil || m.Subject() != "first" {
			t.Fatalf("mailbox A: %v", err)
		}
		return m
	}
	get()
	if _, err := c.CheckFolder(bg, "B"); err != nil {
		t.Fatal(err)
	}
	get()
	if _, err := c.OpenFolder(bg, "missing", true); err == nil || c.ActiveFolder() != "" {
		t.Fatal("unexpected selection")
	}
	if err := get().Move(bg, "Archive", false); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.boxes["A"]) != 2 || len(s.boxes["Archive"]) != 1 || s.conns != 2 {
		t.Fatal("unexpected mailbox counts")
	}
}
func TestAccountSessions(t *testing.T) {
	s := start(t)
	m, err := imap.NewClientManager(s.cfg())
	if err != nil {
		t.Fatal(err)
	}
	a, err := m.DefaultAccount()
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.DefaultAccount()
	if err != nil || a == b {
		t.Fatal("expected separate sessions")
	}
}
func TestResponseOptions(t *testing.T) {
	s := start(t)
	s.boxes["A"] = nil
	s.hook = func(c net.Conn, tag, cmd, args string) bool {
		if cmd != "NOOP" {
			return false
		}
		fmt.Fprintf(c, "* FLAGS (a b)\r\n* FLAGS (c d)\r\n%s OK\r\n", tag)
		return true
	}
	c := s.client(t, func(cfg *imap.Config) { cfg.Limits.MaxResponseNodes = 6 })
	if c.Protocol().Connected(bg) {
		t.Fatal("expected response limit")
	}
}
func TestBodyEncoding(t *testing.T) {
	m, err := imap.ParseMessageString("Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n/w==")
	if err != nil || m.TextBody() != "�" {
		t.Fatalf("body: %v", err)
	}
}
func TestMailboxPages(t *testing.T) {
	for _, n := range []int{4090, 4100, 12000} {
		s := start(t)
		var l []*msg
		for i := 0; i < n; i++ {
			l = append(l, &msg{uid: 100000 + i})
		}
		s.boxes["INBOX"] = l
		c := s.client(t)
		ids, err := imap.NewQuery(c, "INBOX").All().Search(bg)
		if err != nil || len(ids) != n {
			t.Fatalf("count %d: %v", len(ids), err)
		}
	}
}
func TestMailboxAttributes(t *testing.T) {
	s := start(t)
	s.boxes["INBOX"] = []*msg{{7, "", "seven", "x"}}
	s.hook = func(c net.Conn, tag, cmd, args string) bool {
		if cmd != "FETCH" {
			return false
		}
		h := "Subject: seven\r\n\r\n"
		fmt.Fprintf(c, "* 1 FETCH (UID 7 FLAGS () BODY[HEADER] {%d}\r\n%s BODY[TEXT] {1}\r\nx)\r\n* 7 FETCH (FLAGS (\\Seen))\r\n%s OK\r\n", len(h), h, tag)
		return true
	}
	c := s.client(t)
	m, err := imap.NewQuery(c, "INBOX").LeaveUnread().GetMessageByUID(bg, 7)
	if err != nil || m == nil || m.Subject() != "seven" || m.UID != 7 {
		t.Fatalf("fetch: %v", err)
	}
}
func TestMailboxStatus(t *testing.T) {
	s := start(t)
	s.boxes["INBOX"] = []*msg{{7, "", "seven", "x"}}
	s.hook = func(c net.Conn, tag, cmd, args string) bool {
		if cmd == "SELECT" {
			fmt.Fprintf(c, "* 1 EXISTS\r\n* OK [UIDVALIDITY 1] it's 5\" wide (sort of\r\n%s OK\r\n", tag)
			return true
		}
		return false
	}
	c := s.client(t)
	_, err := c.OpenFolder(bg, "INBOX", false)
	if err != nil {
		t.Fatal(err)
	}
}

func TestParallelAccounts(t *testing.T) {
	s := start(t)
	s.boxes["A"] = []*msg{{1, "", "A", "one"}}
	s.boxes["B"] = []*msg{{1, "", "B", "two"}}
	manager, err := imap.NewClientManager(s.cfg())
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, path := range []string{"A", "B", "A", "B"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := manager.DefaultAccount()
			if err != nil {
				t.Error(err)
				return
			}
			defer c.Disconnect(bg)
			for range 12 {
				m, err := imap.NewQuery(c, path).LeaveUnread().GetMessageByUID(bg, 1)
				if err != nil || m == nil || m.Subject() != path {
					t.Errorf("folder %s: %v", path, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}

func TestInlineImages(t *testing.T) {
	raw := "Content-Type: multipart/related; boundary=x\r\n\r\n--x\r\nContent-Type: text/html\r\n\r\ncid:i cid:i\r\n--x\r\nContent-Type: image/png\r\nContent-ID: <i>\r\nContent-Disposition: inline; filename=a.png\r\n\r\n" + strings.Repeat("a", 30) + "\r\n--x--\r\n"
	for _, limit := range []int{100, 500} {
		cfg := imap.DefaultConfig()
		cfg.Limits.MaxEmbeddedBytes = limit
		m, err := imap.ParseMessageString(raw, imap.WithParseConfig(cfg))
		if err != nil {
			t.Fatal(err)
		}
		html := m.HTMLBodyWithEmbeddedBase64Images()
		if strings.Contains(html, "cid:i") != (limit == 100) || len(html) > limit {
			t.Fatalf("limit %d, html %q", limit, html)
		}
	}
}

func TestMailboxReadCompletion(t *testing.T) {
	for _, mode := range []string{"stream", "page", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			s := start(t)
			s.boxes["A"] = []*msg{{1, "", "first", "one"}}
			ctx, cancel := context.WithCancel(bg)
			defer cancel()
			var once sync.Once
			s.hook = func(c net.Conn, tag, cmd, args string) bool {
				if cmd != "FETCH" {
					return false
				}
				handled := false
				once.Do(func() {
					handled = true
					if mode == "cancel" {
						fmt.Fprint(c, "* 1 FETCH (UID 1 BODY[TEXT] {90}\r\na")
						cancel()
						return
					}
					fmt.Fprintf(c, "* 1 FETCH (UID 1 BODY[TEXT] {90}\r\n%s)\r\n* 2 FETCH (UID 2 BODY[TEXT] {90}\r\n%s)\r\n%s OK\r\n", strings.Repeat("x", 90), strings.Repeat("y", 90), tag)
				})
				return handled
			}
			c := s.client(t, func(cfg *imap.Config) { cfg.Limits.MaxResponseBytes = 200 })
			if _, err := c.OpenFolder(bg, "A", true); err != nil {
				t.Fatal(err)
			}
			var err error
			if mode == "stream" {
				_, err = c.Protocol().StreamFetchItem(ctx, 1, "BODY.PEEK[TEXT]", imap.STUID, 10, io.Discard)
			} else {
				_, err = c.Protocol().Fetch(ctx, "1:2", []string{"BODY[TEXT]"}, imap.STUID)
			}
			if err == nil || c.ActiveFolder() != "" {
				t.Fatal("expected incomplete read")
			}
			ids, err := imap.NewQuery(c, "A").All().Search(bg)
			if err != nil || len(ids) != 1 || ids[0] != 1 {
				t.Fatalf("search: %v, %v", ids, err)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.conns != 2 {
				t.Fatalf("sessions: %d", s.conns)
			}
		})
	}
}

func TestRelatedMail(t *testing.T) {
	s := start(t)
	s.boxes["A"] = []*msg{{1, "", "first", "one"}}
	c := s.client(t)
	m, err := imap.NewQuery(c, "A").LeaveUnread().GetMessageByUID(bg, 1)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 80 {
		m.Header.InReplyTo = append(m.Header.InReplyTo, fmt.Sprintf("part%d@example.org", i))
	}
	f, err := c.GetFolderByPath(bg, "A")
	if err != nil {
		t.Fatal(err)
	}
	related, err := m.Thread(bg, f, f)
	if err != nil || len(related) != 1 {
		t.Fatalf("thread: %d, %v", len(related), err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := strings.Count(strings.Join(s.log, "\n"), "SEARCH "); n != 32 {
		t.Fatalf("searches: %d", n)
	}
}

func TestSectionOrder(t *testing.T) {
	for _, body := range []string{"BODY[TEXT] {4}\r\nmail UID 7", "UID 7 BODY[TEXT] \"mail\"", "BODY[TEXT] {4}\r\nmail UID 8"} {
		s := start(t)
		s.hook = func(c net.Conn, tag, cmd, args string) bool {
			if cmd != "FETCH" {
				return false
			}
			fmt.Fprintf(c, "* 1 FETCH (%s)\r\n%s OK\r\n", body, tag)
			return true
		}
		c := s.client(t)
		var buf strings.Builder
		_, err := c.Protocol().StreamFetchItem(bg, 7, "BODY.PEEK[TEXT]", imap.STUID, 10, &buf)
		if strings.Contains(body, "UID 8") {
			if err == nil {
				t.Fatal("expected a different UID")
			}
		} else if err != nil || buf.String() != "mail" {
			t.Fatalf("body: %v, %q", err, buf.String())
		}
	}
}

func TestMailboxTransfer(t *testing.T) {
	s := start(t)
	s.boxes["A"] = []*msg{{1, "", "first", "one"}, {2, "\\Deleted", "second", "two"}}
	s.boxes["Archive"] = nil
	s.hook = func(c net.Conn, tag, cmd, args string) bool {
		if cmd != "CAPABILITY" {
			return false
		}
		fmt.Fprintf(c, "* CAPABILITY IMAP4rev1 UIDPLUS\r\n%s OK\r\n", tag)
		return true
	}
	c := s.client(t)
	m, err := imap.NewQuery(c, "A").LeaveUnread().GetMessageByUID(bg, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Move(bg, "Archive", false); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.boxes["A"]) != 1 || s.boxes["A"][0].uid != 2 || len(s.boxes["Archive"]) != 1 {
		t.Fatal("unexpected mailbox transfer")
	}
}

func TestMailboxGeneration(t *testing.T) {
	for _, mode := range []string{"changed", "absent", "number", "same"} {
		t.Run(mode, func(t *testing.T) {
			s := start(t)
			s.boxes["A"] = []*msg{{5, "", "one", "x"}}
			epoch := 1
			s.hook = func(c net.Conn, tag, cmd, args string) bool {
				if cmd != "SELECT" || mode == "absent" {
					return false
				}
				s.mu.Lock()
				v := epoch
				s.mu.Unlock()
				fmt.Fprintf(c, "* OK [UIDVALIDITY %d] selected\r\n", v)
				return false
			}
			c := s.client(t)
			q := imap.NewQuery(c, "A").LeaveUnread()
			var m *imap.Message
			var err error
			if mode == "number" {
				m, err = q.GetMessageByMsgn(bg, 1)
			} else {
				m, err = q.GetMessageByUID(bg, 5)
			}
			if err != nil {
				t.Fatal(err)
			}
			s.mu.Lock()
			if mode == "changed" {
				epoch++
			}
			s.mu.Unlock()
			c.Protocol().Close()
			result, err := m.DeleteWithResult(bg, true, "", false)
			if mode == "same" {
				if err != nil || result != imap.Flagged {
					t.Fatalf("%v %v", result, err)
				}
				return
			}
			if !errors.Is(err, imap.ErrMailboxChanged) {
				t.Fatalf("expected mailbox change, got %v", err)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if strings.Contains(strings.Join(s.log, " "), "STORE") {
				t.Fatal("unexpected flag change")
			}
		})
	}
}

func TestMailboxUpdates(t *testing.T) {
	s := start(t)
	s.boxes["A"] = []*msg{{1, "", "first", "x"}}
	s.hook = func(c net.Conn, tag, cmd, args string) bool {
		if cmd != "IDLE" {
			return false
		}
		s.mu.Lock()
		for i := 2; i <= 4; i++ {
			s.boxes["A"] = append(s.boxes["A"], &msg{uid: i, subject: fmt.Sprint(i)})
		}
		s.mu.Unlock()
		fmt.Fprint(c, "+ ready\r\n* 1 EXISTS\r\n* 1 EXISTS\r\n* 4 EXISTS\r\n")
		return true
	}
	c := s.client(t)
	f, err := c.GetFolderByPath(bg, "A")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	err = f.Idle(bg, func(m *imap.Message) error { got = append(got, m.Subject()); return nil }, imap.WithIdleTimeout(300*time.Millisecond))
	if !errors.Is(err, imap.ErrIdleTimeout) || strings.Join(got, ",") != "2,3,4" {
		t.Fatalf("updates %v %v", got, err)
	}
}

func TestSearchMetadata(t *testing.T) {
	s := start(t)
	s.boxes["A"] = nil
	s.hook = func(c net.Conn, tag, cmd, args string) bool {
		if cmd != "SEARCH" {
			return false
		}
		fmt.Fprintf(c, "* SEARCH 7 8 (MODSEQ 51)\r\n%s OK\r\n", tag)
		return true
	}
	c := s.client(t)
	ids, err := imap.NewQuery(c, "A").All().Search(bg)
	if err != nil || fmt.Sprint(ids) != "[7 8]" {
		t.Fatalf("ids %v %v", ids, err)
	}
}

func TestTextCharsets(t *testing.T) {
	for _, cs := range []string{"utf-8", "UTF8", "us-ascii"} {
		m, err := imap.ParseMessageString("Content-Type: text/plain; charset=" + cs + "\r\nContent-Transfer-Encoding: 8bit\r\n\r\na\xe2\x82b\x80\x80")
		if err != nil || m.TextBody() != "a�b��" {
			t.Fatalf("%s %q %v", cs, m.TextBody(), err)
		}
	}
}

func TestTrashOrder(t *testing.T) {
	s := start(t)
	s.boxes["A"] = []*msg{{1, "", "first", "x"}}
	s.hook = func(c net.Conn, tag, cmd, args string) bool {
		if cmd != "COPY" {
			return false
		}
		fmt.Fprintf(c, "%s NO unavailable\r\n", tag)
		return true
	}
	c := s.client(t, func(cfg *imap.Config) { cfg.Options.CommonFolders.Trash = "" })
	m, err := imap.NewQuery(c, "A").LeaveUnread().GetMessageByUID(bg, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, dest := range []string{"", "Entwürfe & Co"} {
		if err := m.Delete(bg, true, dest, true); err == nil {
			t.Fatal("expected destination error")
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	log := strings.Join(s.log, " ")
	if strings.Contains(log, "STORE") || !strings.Contains(log, "Entw&APw-rfe &- Co") {
		t.Fatal(log)
	}
}

func TestDestinationIdentity(t *testing.T) {
	for _, assigned := range []bool{false, true} {
		s := start(t)
		s.hook = func(c net.Conn, tag, cmd, args string) bool {
			switch cmd {
			case "SELECT", "EXAMINE":
				fmt.Fprintf(c, "* OK [UIDVALIDITY 45] selected\r\n* OK [UIDNEXT 8] next\r\n%s OK\r\n", tag)
			case "FETCH":
				uid, _, _ := strings.Cut(args, " ")
				mid := "first"
				if uid == "8" {
					mid = "second"
				}
				h := "Message-ID: <" + mid + "@example.org>\r\n\r\n"
				fmt.Fprintf(c, "* 1 FETCH (UID %s BODY[HEADER] {%d}\r\n%s BODY[TEXT] {1}\r\nx)\r\n%s OK\r\n", uid, len(h), h, tag)
			case "COPY":
				if assigned {
					fmt.Fprintf(c, "%s OK [COPYUID 45 7 9] copied\r\n", tag)
				} else {
					fmt.Fprintf(c, "%s OK copied\r\n", tag)
				}
			default:
				return false
			}
			return true
		}
		c := s.client(t)
		m, err := imap.NewQuery(c, "A").LeaveUnread().GetMessageByUID(bg, 7)
		if err != nil {
			t.Fatal(err)
		}
		copied, err := m.CopyAndFetch(bg, "Entwürfe")
		if err != nil || (assigned && (copied == nil || copied.UID != 9)) || (!assigned && copied != nil) {
			t.Fatalf("assigned %v: %v", assigned, err)
		}
	}
}

func TestLoginOptions(t *testing.T) {
	for _, response := range []string{"* CAPABILITY IMAP4rev1 UIDPLUS\r\n", "* OK [CAPABILITY IMAP4rev1 UIDPLUS] options\r\n"} {
		s := start(t)
		s.boxes["A"] = []*msg{{1, "", "first", "body"}}
		s.hook = func(c net.Conn, tag, cmd, args string) bool {
			if cmd != "LOGIN" {
				return false
			}
			fmt.Fprintf(c, "%s%s OK login\r\n", response, tag)
			return true
		}
		c := s.client(t)
		m, err := imap.NewQuery(c, "A").LeaveUnread().GetMessageByUID(bg, 1)
		if err != nil {
			t.Fatal(err)
		}
		result, err := m.DeleteWithResult(bg, true, "", false)
		if err != nil || result != imap.Removed {
			t.Fatalf("%v %v", result, err)
		}
		s.mu.Lock()
		log := strings.Join(s.log, " ")
		s.mu.Unlock()
		if strings.Contains(log, "| CAPABILITY") {
			t.Fatal("extra request")
		}
	}
}

func TestFolderCommands(t *testing.T) {
	s := start(t)
	const name = "Entwürfe & Co"
	const wire = "Entw&APw-rfe &- Co"
	s.boxes[wire] = nil
	s.hook = func(c net.Conn, tag, cmd, args string) bool {
		if cmd != "STATUS" {
			return false
		}
		fmt.Fprintf(c, "* STATUS \"%s\" (MESSAGES 0)\r\n%s OK\r\n", wire, tag)
		return true
	}
	c := s.client(t)
	f, err := c.GetFolderByPath(bg, name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Select(bg); err != nil {
		t.Fatal(err)
	}
	if _, err := f.FolderStatus(bg); err != nil {
		t.Fatal(err)
	}
	uid, err := f.AppendWithUID(bg, []byte("mail"), nil, nil)
	if err != nil || uid == nil || uid.UID != 12 || uid.UIDValidity != 45 {
		t.Fatalf("%v %v", uid, err)
	}
	if err := f.Rename(bg, "A & B", false); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	log := strings.Join(s.log, " ")
	for _, cmd := range []string{"SELECT", "STATUS", "APPEND", "RENAME"} {
		if !strings.Contains(log, cmd+" \""+wire+"\"") {
			t.Fatal(log)
		}
	}
	if !strings.Contains(log, "A &- B") {
		t.Fatal(log)
	}
}

// Some servers list folder names that are not modified UTF-7.
func TestListedFolderNames(t *testing.T) {
	for _, name := range []string{"R&D", "Q&A-notes"} {
		t.Run(name, func(t *testing.T) {
			s := start(t)
			s.boxes[name] = nil
			c := s.client(t)
			f, err := c.GetFolderByPath(bg, name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Select(bg); err != nil {
				t.Fatal(err)
			}
			if _, err := f.Examine(bg); err != nil {
				t.Fatal(err)
			}
			if _, err := f.Query().Get(bg); err != nil {
				t.Fatal(err)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			log := strings.Join(s.log, " ")
			for _, cmd := range []string{"SELECT", "EXAMINE"} {
				if !strings.Contains(log, cmd+" \""+name+"\"") {
					t.Fatal(log)
				}
			}
		})
	}
}
