package imap

import "fmt"

// Format uses the same account summary for every formatting verb.
func (a AccountConfig) Format(f fmt.State, _ rune) { fmt.Fprint(f, a.String()) }

// Format shows configured account names without expanding their fields.
func (c Config) Format(f fmt.State, _ rune) { fmt.Fprint(f, c.String()) }

// Format omits connection settings and buffered protocol data.
func (*Protocol) Format(f fmt.State, _ rune) { fmt.Fprint(f, "imap.Protocol") }

// Format omits credentials and the current connection.
func (*Client) Format(f fmt.State, _ rune) { fmt.Fprint(f, "imap.Client") }

// Format omits the account registry.
func (*ClientManager) Format(f fmt.State, _ rune) { fmt.Fprint(f, "imap.ClientManager") }

// Format omits the account and message content.
func (m Message) Format(f fmt.State, _ rune) { fmt.Fprintf(f, "imap.Message{UID:%d}", m.UID) }
