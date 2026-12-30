package imap_test

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockMessage struct {
	uid           uint32
	flags         []string
	header        string
	body          string
	bodyStructure string
	extensions    map[string]string
}

type mockFolder struct {
	name       string
	delimiter  string
	attributes []string
	uidNext    uint32
	uidVal     uint32
	messages   []*mockMessage
}

type mockIMAPServer struct {
	idleReady    chan struct{}
	t            *testing.T
	ln           net.Listener
	tlsCfg       *tls.Config
	rootCAs      *x509.CertPool
	implicitTLS  bool
	allowMove    bool
	allowIdle    bool
	validUser    string
	validPass    string
	validToken   string
	serverIDLine string
	quotaLine    string
	quotaRootLn  string
	mu           sync.Mutex
	folders      map[string]*mockFolder
	commandsSeen []string
	idleNotify   chan uint32
	customLine   func(tag, cmd, rest string, w *bufio.Writer) bool
}

func newSelfSignedTLS(t *testing.T, dnsName string) (*tls.Config, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:              []string{dnsName},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}, pool
}

func startMockIMAPServer(t *testing.T, implicitTLS bool) *mockIMAPServer {
	t.Helper()
	tlsCfg, pool := newSelfSignedTLS(t, "127.0.0.1")
	var ln net.Listener
	var err error
	if implicitTLS {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	s := &mockIMAPServer{idleReady: make(chan struct{}, 1),
		t:           t,
		ln:          ln,
		tlsCfg:      tlsCfg,
		rootCAs:     pool,
		implicitTLS: implicitTLS,
		allowMove:   true,
		allowIdle:   true,
		validUser:   "outbox@example.org",
		validPass:   "s3cr3t!",
		validToken:  "oauth-token-123",
		idleNotify:  make(chan uint32, 8),
		folders: map[string]*mockFolder{
			"INBOX": {
				name:       "INBOX",
				delimiter:  "/",
				attributes: []string{`\HasChildren`},
				uidNext:    103,
				uidVal:     42,
				messages: []*mockMessage{
					{
						uid:   101,
						flags: []string{`\Seen`},
						header: "From: Inbox <inbox@example.org>\r\n" +
							"To: Outbox <outbox@example.org>\r\n" +
							"Subject: Welcome\r\n" +
							"Message-ID: <msg-101@example.org>\r\n" +
							"Date: Mon, 15 Dec 2026 10:00:00 +0000\r\n" +
							"Content-Type: text/plain; charset=UTF-8\r\n",
						body:          "Hello Outbox!",
						bodyStructure: `("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 12 1)`,
						extensions:    map[string]string{"X-GM-MSGID": "9001"},
					},
					{
						uid:   102,
						flags: []string{},
						header: "From: Archive <archive@example.org>\r\n" +
							"To: Outbox <outbox@example.org>\r\n" +
							"Subject: =?UTF-8?Q?Caf=C3=A9_Invoice?=\r\n" +
							"Message-ID: <msg-102@example.org>\r\n" +
							"In-Reply-To: <msg-101@example.org>\r\n" +
							"Date: Mon, 15 Dec 2026 11:00:00 +0000\r\n" +
							"X-Priority: 1 (Highest)\r\n" +
							"MIME-Version: 1.0\r\n" +
							"Content-Type: multipart/mixed; boundary=\"bnd-1\"\r\n",
						body: "--bnd-1\r\n" +
							"Content-Type: text/plain; charset=UTF-8\r\n\r\n" +
							"See attached invoice.\r\n" +
							"--bnd-1\r\n" +
							"Content-Type: text/html; charset=UTF-8\r\n\r\n" +
							"<p>See attached <img src=\"cid:logo1\"></p>\r\n" +
							"--bnd-1\r\n" +
							"Content-Type: image/png; name=\"logo.png\"\r\n" +
							"Content-Disposition: inline; filename=\"logo.png\"\r\n" +
							"Content-ID: <logo1>\r\n" +
							"Content-Transfer-Encoding: base64\r\n\r\n" +
							"iVBORw0KGgo=\r\n" +
							"--bnd-1\r\n" +
							"Content-Type: application/pdf; name=\"../../etc/passwd.pdf\"\r\n" +
							"Content-Disposition: attachment; filename=\"../../etc/passwd.pdf\"\r\n" +
							"Content-Transfer-Encoding: base64\r\n\r\n" +
							"JVBERi0xLjQK\r\n" +
							"--bnd-1--\r\n",
						bodyStructure: `(("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 21 1)("APPLICATION" "PDF" ("NAME" "invoice.pdf") NIL NIL "BASE64" 12) "MIXED" ("BOUNDARY" "bnd-1"))`,
					},
				},
			},
			"INBOX/Sent": {
				name:       "INBOX/Sent",
				delimiter:  "/",
				attributes: []string{`\HasNoChildren`, `\Sent`},
				uidNext:    201,
				uidVal:     43,
			},
			"INBOX/Trash": {
				name:       "INBOX/Trash",
				delimiter:  "/",
				attributes: []string{`\HasNoChildren`, `\Trash`},
				uidNext:    301,
				uidVal:     44,
			},
		},
	}

	go s.acceptLoop()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *mockIMAPServer) hostPort() (string, int) {
	addr := s.ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port
}

func (s *mockIMAPServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.serveConn(conn)
	}
}

func (s *mockIMAPServer) serveConn(conn net.Conn) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	bw := bufio.NewWriter(conn)

	var writeMu sync.Mutex
	writeLine := func(line string) {
		writeMu.Lock()
		defer writeMu.Unlock()
		_, _ = bw.WriteString(line + "\r\n")
		_ = bw.Flush()
	}

	s.mu.Lock()
	caps := "IMAP4rev1 STARTTLS AUTH=PLAIN AUTH=XOAUTH2 ID QUOTA UIDPLUS"
	if s.allowIdle {
		caps += " IDLE"
	}
	if s.allowMove {
		caps += " MOVE"
	}
	s.mu.Unlock()
	writeLine("* OK [CAPABILITY " + caps + "] Mock IMAP4rev1 Ready")

	var selected string
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			continue
		}
		s.mu.Lock()
		s.commandsSeen = append(s.commandsSeen, line)
		custom := s.customLine
		s.mu.Unlock()

		tag, rest, ok := strings.Cut(line, " ")
		if !ok {
			writeLine("* BAD malformed command")
			continue
		}
		cmd, args, _ := strings.Cut(rest, " ")
		upperCmd := strings.ToUpper(cmd)

		// Handle synchronized literal arguments on commands (e.g. APPEND, SEARCH, LOGIN).
		for strings.HasSuffix(args, "}") {
			idx := strings.LastIndexByte(args, '{')
			if idx < 0 {
				break
			}
			n, err := strconv.Atoi(args[idx+1 : len(args)-1])
			if err != nil {
				break
			}
			writeLine("+ Ready for literal data")
			buf := make([]byte, n)
			if _, err := io.ReadFull(br, buf); err != nil {
				return
			}
			tail, err := br.ReadString('\n')
			if err != nil {
				return
			}
			args = args[:idx] + `"` + strings.ReplaceAll(string(buf), "\r\n", "\\r\\n") + `"` + strings.TrimRight(tail, "\r\n")
		}

		if custom != nil && custom(tag, upperCmd, args, bw) {
			_ = bw.Flush()
			continue
		}

		if upperCmd == "UID" && strings.HasPrefix(args, "EXPUNGE ") {
			upperCmd = "EXPUNGE"
			args = strings.TrimPrefix(args, "EXPUNGE ")
		}
		switch upperCmd {
		case "CAPABILITY":
			s.mu.Lock()
			curCaps := "IMAP4rev1 STARTTLS AUTH=PLAIN AUTH=XOAUTH2 ID QUOTA UIDPLUS"
			if s.allowIdle {
				curCaps += " IDLE"
			}
			if s.allowMove {
				curCaps += " MOVE"
			}
			s.mu.Unlock()
			writeLine("* CAPABILITY " + curCaps)
			writeLine(tag + " OK CAPABILITY completed")
		case "NOOP":
			writeLine(tag + " OK NOOP completed")
		case "STARTTLS":
			writeLine(tag + " OK Begin TLS negotiation")
			tlsConn := tls.Server(conn, s.tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			br = bufio.NewReader(conn)
			bw = bufio.NewWriter(conn)
		case "LOGIN":
			u, p := parseTwoQuoted(args)
			if u == s.validUser && p == s.validPass {
				writeLine(tag + " OK LOGIN completed")
			} else {
				writeLine(tag + " NO [AUTHENTICATIONFAILED] invalid credentials")
			}
		case "AUTHENTICATE":
			parts := strings.Fields(args)
			if len(parts) >= 2 && strings.EqualFold(parts[0], "XOAUTH2") {
				decoded, _ := base64.StdEncoding.DecodeString(parts[1])
				expected := "user=" + s.validUser + "\x01auth=Bearer " + s.validToken + "\x01\x01"
				if string(decoded) == expected {
					writeLine(tag + " OK AUTHENTICATE completed")
				} else {
					writeLine("+ eyJzdGF0dXMiOiI0MDEifQ==")
					_, _ = br.ReadString('\n')
					writeLine(tag + " NO [AUTHENTICATIONFAILED] invalid oauth token")
				}
			} else {
				writeLine(tag + " BAD unsupported mechanism")
			}
		case "LOGOUT":
			writeLine("* BYE Mock server logging out")
			writeLine(tag + " OK LOGOUT completed")
			return
		case "LIST", "LSUB":
			_, pat := parseTwoQuoted(args)
			s.mu.Lock()
			names := make([]string, 0, len(s.folders))
			for name := range s.folders {
				names = append(names, name)
			}
			slices.Sort(names)
			for _, name := range names {
				f := s.folders[name]
				if matchListPattern(f.name, pat) {
					writeLine(fmt.Sprintf(`* %s (%s) "%s" "%s"`, upperCmd, strings.Join(f.attributes, " "), f.delimiter, f.name))
				}
			}
			s.mu.Unlock()
			writeLine(tag + " OK " + upperCmd + " completed")
		case "SELECT", "EXAMINE":
			mb := unquoteMock(args)
			s.mu.Lock()
			f, exists := s.folders[mb]
			if !exists {
				s.mu.Unlock()
				writeLine(tag + " NO [NONEXISTENT] folder not found")
				continue
			}
			selected = mb
			recent := 0
			firstUnseen := 0
			for idx, m := range f.messages {
				if containsFold(m.flags, `\Recent`) {
					recent++
				}
				if firstUnseen == 0 && !containsFold(m.flags, `\Seen`) {
					firstUnseen = idx + 1
				}
			}
			writeLine(fmt.Sprintf("* %d EXISTS", len(f.messages)))
			writeLine(fmt.Sprintf("* %d RECENT", recent))
			writeLine(`* FLAGS (\Seen \Answered \Flagged \Deleted \Draft)`)
			if firstUnseen > 0 {
				writeLine(fmt.Sprintf("* OK [UNSEEN %d] First unseen", firstUnseen))
			}
			writeLine(fmt.Sprintf("* OK [UIDVALIDITY %d] UIDs valid", f.uidVal))
			writeLine(fmt.Sprintf("* OK [UIDNEXT %d] Predicted next UID", f.uidNext))
			s.mu.Unlock()
			if upperCmd == "EXAMINE" {
				writeLine(tag + " OK [READ-ONLY] EXAMINE completed")
			} else {
				writeLine(tag + " OK [READ-WRITE] SELECT completed")
			}
		case "STATUS":
			mb, _, _ := strings.Cut(args, " (")
			mb = unquoteMock(mb)
			s.mu.Lock()
			f, exists := s.folders[mb]
			if !exists {
				s.mu.Unlock()
				writeLine(tag + " NO [NONEXISTENT] no such mailbox")
				continue
			}
			unseen := 0
			recent := 0
			for _, m := range f.messages {
				if containsFold(m.flags, `\Recent`) {
					recent++
				}
				if !containsFold(m.flags, `\Seen`) {
					unseen++
				}
			}
			writeLine(fmt.Sprintf(`* STATUS "%s" (MESSAGES %d RECENT %d UNSEEN %d UIDNEXT %d UIDVALIDITY %d)`, mb, len(f.messages), recent, unseen, f.uidNext, f.uidVal))
			s.mu.Unlock()
			writeLine(tag + " OK STATUS completed")
		case "CREATE":
			mb := unquoteMock(args)
			s.mu.Lock()
			s.folders[mb] = &mockFolder{name: mb, delimiter: "/", attributes: []string{`\HasNoChildren`}, uidNext: 1, uidVal: 99}
			s.mu.Unlock()
			writeLine(tag + " OK CREATE completed")
		case "DELETE":
			mb := unquoteMock(args)
			s.mu.Lock()
			delete(s.folders, mb)
			s.mu.Unlock()
			writeLine(tag + " OK DELETE completed")
		case "RENAME":
			oldName, newName := parseTwoQuoted(args)
			s.mu.Lock()
			if f, ok := s.folders[oldName]; ok {
				f.name = newName
				s.folders[newName] = f
				delete(s.folders, oldName)
				s.mu.Unlock()
				writeLine(tag + " OK RENAME completed")
			} else {
				s.mu.Unlock()
				writeLine(tag + " NO folder not found")
			}
		case "SUBSCRIBE", "UNSUBSCRIBE":
			writeLine(tag + " OK " + upperCmd + " completed")
		case "APPEND":
			mb, _, _ := strings.Cut(args, " ")
			mb = unquoteMock(mb)
			s.mu.Lock()
			f, exists := s.folders[mb]
			if !exists {
				s.mu.Unlock()
				writeLine(tag + " NO [TRYCREATE] folder does not exist")
				continue
			}
			uid := f.uidNext
			f.uidNext++
			f.messages = append(f.messages, &mockMessage{
				uid:    uid,
				flags:  []string{},
				header: "From: Appended <appended@example.org>\r\nSubject: Appended\r\nMessage-ID: <appended@example.org>\r\nDate: Mon, 15 Dec 2026 12:00:00 +0000\r\n",
				body:   "Appended body",
			})
			s.mu.Unlock()
			writeLine(tag + " OK APPEND completed")
		case "EXPUNGE":
			s.mu.Lock()
			if f, ok := s.folders[selected]; ok {
				var kept []*mockMessage
				for _, m := range f.messages {
					del := false
					for _, fl := range m.flags {
						if strings.EqualFold(fl, `\Deleted`) {
							del = true
						}
					}
					if !del || (args != "" && args != strconv.FormatUint(uint64(m.uid), 10)) {
						kept = append(kept, m)
					}
				}
				f.messages = kept
			}
			s.mu.Unlock()
			writeLine(tag + " OK EXPUNGE completed")
		case "ID":
			s.mu.Lock()
			idLine := s.serverIDLine
			s.mu.Unlock()
			if idLine == "" {
				idLine = `* ID ("name" "MockIMAP" "version" "1.0")`
			}
			writeLine(idLine)
			writeLine(tag + " OK ID completed")
		case "GETQUOTA":
			s.mu.Lock()
			qLine := s.quotaLine
			s.mu.Unlock()
			if qLine == "" {
				qLine = `* QUOTA "#user/outbox@example.org" (STORAGE 512 10240 MESSAGE 2 1000)`
			}
			writeLine(qLine)
			writeLine(tag + " OK GETQUOTA completed")
		case "GETQUOTAROOT":
			s.mu.Lock()
			qrLine := s.quotaRootLn
			qLine := s.quotaLine
			s.mu.Unlock()
			if qrLine == "" {
				qrLine = `* QUOTAROOT "INBOX" ""`
			}
			if qLine == "" {
				qLine = `* QUOTA "" (STORAGE 512 10240)`
			}
			writeLine(qrLine)
			writeLine(qLine)
			writeLine(tag + " OK GETQUOTAROOT completed")
		case "UID":
			subCmd, subArgs, _ := strings.Cut(args, " ")
			s.handleMailboxCmd(tag, strings.ToUpper(subCmd), subArgs, true, selected, writeLine)
		case "SEARCH", "FETCH", "STORE", "COPY", "MOVE":
			s.handleMailboxCmd(tag, upperCmd, args, false, selected, writeLine)
		case "IDLE":
			select {
			case s.idleReady <- struct{}{}:
			default:
			}
			writeLine("+ idling")
			doneCh := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case msgn := <-s.idleNotify:
						writeLine(fmt.Sprintf("* %d EXISTS", msgn))
					case <-doneCh:
						return
					}
				}
			}()
			for {
				dline, err := br.ReadString('\n')
				if err != nil {
					close(doneCh)
					wg.Wait()
					return
				}
				if strings.EqualFold(strings.TrimSpace(dline), "DONE") {
					close(doneCh)
					wg.Wait()
					writeLine(tag + " OK IDLE terminated")
					break
				}
			}
		default:
			writeLine(tag + " BAD unknown command " + upperCmd)
		}
	}
}

func (s *mockIMAPServer) handleMailboxCmd(tag, cmd, args string, byUID bool, selected string, writeLine func(string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.folders[selected]
	if !ok {
		writeLine(tag + " NO no mailbox selected")
		return
	}

	switch cmd {
	case "SEARCH":
		upperArgs := strings.ToUpper(args)
		var ids []string
		for idx, m := range f.messages {
			if !matchesMockSearch(m, upperArgs) {
				continue
			}
			if byUID {
				ids = append(ids, strconv.FormatUint(uint64(m.uid), 10))
			} else {
				ids = append(ids, strconv.Itoa(idx+1))
			}
		}
		if len(ids) > 0 {
			writeLine("* SEARCH " + strings.Join(ids, " "))
		} else {
			writeLine("* SEARCH")
		}
		writeLine(tag + " OK SEARCH completed")

	case "FETCH":
		seqSet, itemList, _ := strings.Cut(args, " ")
		upperItems := strings.ToUpper(itemList)
		for idx, m := range f.messages {
			msgn := uint32(idx + 1)
			id := msgn
			if byUID {
				id = m.uid
			}
			if !inMockSet(id, seqSet) {
				continue
			}
			var parts []string
			parts = append(parts, fmt.Sprintf("UID %d", m.uid))
			if strings.Contains(upperItems, "FLAGS") {
				parts = append(parts, fmt.Sprintf("FLAGS (%s)", strings.Join(m.flags, " ")))
			}
			if strings.Contains(upperItems, "RFC822.SIZE") {
				parts = append(parts, fmt.Sprintf("RFC822.SIZE %d", len(m.header)+2+len(m.body)))
			}
			if strings.Contains(upperItems, "X-GM-MSGID") && m.extensions != nil {
				if v, ok := m.extensions["X-GM-MSGID"]; ok {
					parts = append(parts, "X-GM-MSGID "+v)
				}
			}
			if strings.Contains(upperItems, "BODYSTRUCTURE") {
				bs := m.bodyStructure
				if bs == "" {
					bs = `("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 0 0)`
				}
				parts = append(parts, "BODYSTRUCTURE "+bs)
			}
			if strings.Contains(upperItems, "HEADER") {
				itemName := "RFC822.HEADER"
				if strings.Contains(upperItems, "BODY.PEEK[HEADER]") {
					itemName = "BODY[HEADER]"
				}
				parts = append(parts, fmt.Sprintf("%s {%d}\r\n%s", itemName, len(m.header), m.header))
			}
			if strings.Contains(upperItems, "TEXT]") || strings.Contains(upperItems, "RFC822.TEXT") {
				itemName := "RFC822.TEXT"
				isPeek := strings.Contains(upperItems, "BODY.PEEK[TEXT]")
				if isPeek || strings.Contains(upperItems, "BODY[TEXT]") {
					itemName = "BODY[TEXT]"
				}
				if !isPeek && !containsFold(m.flags, `\Seen`) {
					m.flags = append(m.flags, `\Seen`)
				}
				parts = append(parts, fmt.Sprintf("%s {%d}\r\n%s", itemName, len(m.body), m.body))
			} else if strings.Contains(upperItems, "BODY.PEEK[1]") || strings.Contains(upperItems, "BODY[1]") {
				if !strings.Contains(upperItems, "BODY.PEEK[1]") && !containsFold(m.flags, `\Seen`) {
					m.flags = append(m.flags, `\Seen`)
				}
				parts = append(parts, fmt.Sprintf("BODY[1] {%d}\r\n%s", len(m.body), m.body))
			}
			writeLine(fmt.Sprintf("* %d FETCH (%s)", msgn, strings.Join(parts, " ")))
		}
		writeLine(tag + " OK FETCH completed")

	case "STORE":
		parts := strings.SplitN(args, " ", 3)
		if len(parts) < 3 {
			writeLine(tag + " BAD invalid STORE")
			return
		}
		seqSet, mode, flagList := parts[0], strings.ToUpper(parts[1]), strings.Trim(parts[2], "()")
		flags := strings.Fields(flagList)
		for idx, m := range f.messages {
			id := uint32(idx + 1)
			if byUID {
				id = m.uid
			}
			if !inMockSet(id, seqSet) {
				continue
			}
			switch {
			case strings.HasPrefix(mode, "+FLAGS"):
				for _, fl := range flags {
					if !containsFold(m.flags, fl) {
						m.flags = append(m.flags, fl)
					}
				}
			case strings.HasPrefix(mode, "-FLAGS"):
				var kept []string
				for _, fl := range m.flags {
					if !containsFold(flags, fl) {
						kept = append(kept, fl)
					}
				}
				m.flags = kept
			default:
				m.flags = append([]string(nil), flags...)
			}
			if !strings.Contains(mode, ".SILENT") {
				writeLine(fmt.Sprintf("* %d FETCH (FLAGS (%s))", idx+1, strings.Join(m.flags, " ")))
			}
		}
		writeLine(tag + " OK STORE completed")

	case "COPY":
		seqSet, dest, _ := strings.Cut(args, " ")
		dest = unquoteMock(dest)
		dstFolder, ok := s.folders[dest]
		if !ok {
			writeLine(tag + " NO [TRYCREATE] dest folder missing")
			return
		}
		for idx, m := range f.messages {
			id := uint32(idx + 1)
			if byUID {
				id = m.uid
			}
			if !inMockSet(id, seqSet) {
				continue
			}
			cp := *m
			cp.uid = dstFolder.uidNext
			dstFolder.uidNext++
			dstFolder.messages = append(dstFolder.messages, &cp)
		}
		writeLine(tag + " OK COPY completed")

	case "MOVE":
		if !s.allowMove {
			writeLine(tag + " BAD MOVE not supported")
			return
		}
		seqSet, dest, _ := strings.Cut(args, " ")
		dest = unquoteMock(dest)
		dstFolder, ok := s.folders[dest]
		if !ok {
			writeLine(tag + " NO [TRYCREATE] dest folder missing")
			return
		}
		var kept []*mockMessage
		for idx, m := range f.messages {
			id := uint32(idx + 1)
			if byUID {
				id = m.uid
			}
			if !inMockSet(id, seqSet) {
				kept = append(kept, m)
				continue
			}
			cp := *m
			cp.uid = dstFolder.uidNext
			dstFolder.uidNext++
			dstFolder.messages = append(dstFolder.messages, &cp)
		}
		f.messages = kept
		writeLine(tag + " OK MOVE completed")
	}
}

func matchesMockSearch(m *mockMessage, upperArgs string) bool {
	if upperArgs == "" || upperArgs == "ALL" {
		return true
	}
	if strings.Contains(upperArgs, "UNSEEN") && containsFold(m.flags, `\Seen`) {
		return false
	}
	if strings.Contains(upperArgs, "SEEN") && !strings.Contains(upperArgs, "UNSEEN") && !containsFold(m.flags, `\Seen`) {
		return false
	}
	if idx := strings.Index(upperArgs, `FROM "`); idx >= 0 {
		rest := upperArgs[idx+len(`FROM "`):]
		if end := strings.IndexByte(rest, '"'); end >= 0 {
			needle := rest[:end]
			fromLine := extractMockHeaderLine(m.header, "FROM:")
			if !strings.Contains(strings.ToUpper(fromLine), needle) {
				return false
			}
		}
	}
	if idx := strings.Index(upperArgs, `UID `); idx >= 0 {
		rest := strings.TrimSpace(upperArgs[idx+len("UID "):])
		seqSet, _, _ := strings.Cut(rest, " ")
		if !inMockSet(m.uid, strings.Trim(seqSet, `"`)) {
			return false
		}
	}
	if idx := strings.Index(upperArgs, `HEADER "`); idx >= 0 {
		rest := upperArgs[idx+len(`HEADER "`):]
		if endName := strings.IndexByte(rest, '"'); endName >= 0 {
			hdrName := rest[:endName]
			afterName := strings.TrimSpace(rest[endName+1:])
			if strings.HasPrefix(afterName, `"`) {
				if endVal := strings.IndexByte(afterName[1:], '"'); endVal >= 0 {
					hdrVal := afterName[1 : 1+endVal]
					line := extractMockHeaderLine(m.header, hdrName+":")
					if !strings.Contains(strings.ToUpper(line), hdrVal) {
						return false
					}
				}
			}
		}
	}
	return true
}

func extractMockHeaderLine(rawHeader, upperPrefix string) string {
	for _, line := range strings.Split(rawHeader, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToUpper(trimmed), upperPrefix) {
			return trimmed
		}
	}
	return ""
}

func containsFold(slice []string, target string) bool {
	for _, s := range slice {
		if strings.EqualFold(s, target) {
			return true
		}
	}
	return false
}

func inMockSet(id uint32, seqSet string) bool {
	for _, part := range strings.Split(seqSet, ",") {
		loStr, hiStr, hasColon := strings.Cut(part, ":")
		lo, _ := strconv.ParseUint(loStr, 10, 32)
		if !hasColon {
			if loStr == "*" || uint32(lo) == id {
				return true
			}
			continue
		}
		if hiStr == "*" {
			if id >= uint32(lo) {
				return true
			}
			continue
		}
		hi, _ := strconv.ParseUint(hiStr, 10, 32)
		if id >= uint32(lo) && id <= uint32(hi) {
			return true
		}
	}
	return false
}

func matchListPattern(name, pat string) bool {
	if pat == "*" || pat == "" {
		return true
	}
	if pat == "%" {
		return !strings.Contains(name, "/")
	}
	if strings.HasSuffix(pat, "%") {
		prefix := strings.TrimSuffix(pat, "%")
		if !strings.HasPrefix(name, prefix) {
			return false
		}
		rest := strings.TrimPrefix(name, prefix)
		return !strings.Contains(rest, "/")
	}
	if strings.HasSuffix(pat, "*") {
		return strings.HasPrefix(name, strings.TrimSuffix(pat, "*"))
	}
	return name == pat
}

func unquoteMock(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
		s = strings.ReplaceAll(s, `\"`, `"`)
		s = strings.ReplaceAll(s, `\\`, `\`)
	}
	return s
}

func parseTwoQuoted(s string) (string, string) {
	var out []string
	i := 0
	for i < len(s) {
		for i < len(s) && s[i] == ' ' {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '"' {
			i++
			var b strings.Builder
			for i < len(s) {
				if s[i] == '\\' && i+1 < len(s) {
					b.WriteByte(s[i+1])
					i += 2
					continue
				}
				if s[i] == '"' {
					i++
					break
				}
				b.WriteByte(s[i])
				i++
			}
			out = append(out, b.String())
		} else {
			start := i
			for i < len(s) && s[i] != ' ' {
				i++
			}
			out = append(out, s[start:i])
		}
	}
	for len(out) < 2 {
		out = append(out, "")
	}
	return out[0], out[1]
}
