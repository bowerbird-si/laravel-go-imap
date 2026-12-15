package imap

import "strings"

// Address represents a parsed email address (PHP equivalent: Webklex\PHPIMAP\Address).
type Address struct {
	Personal string
	Mailbox  string
	Host     string
	Mail     string
	Full     string
}

// NewAddress constructs an Address and derives Mail and Full fields identically to webklex/php-imap.
func NewAddress(personal, mailbox, host string) Address {
	a := Address{
		Personal: strings.TrimSpace(personal),
		Mailbox:  strings.TrimSpace(mailbox),
		Host:     strings.TrimSpace(host),
	}
	// Strip ext-imap syntax error markers for parity with PHP Header::parseAddresses().
	if a.Host == ".SYNTAX-ERROR." || a.Host == "UNKNOWN" {
		a.Host = ""
	}
	if a.Mailbox == "UNEXPECTED_DATA_AFTER_ADDRESS" || a.Mailbox == "MISSING_MAILBOX_TERMINATOR" {
		a.Mailbox = ""
	}
	if a.Mailbox != "" && a.Host != "" {
		a.Mail = a.Mailbox + "@" + a.Host
	} else if a.Mailbox != "" {
		a.Mail = a.Mailbox
	}
	if a.Mail != "" && a.Personal != "" {
		a.Full = a.Personal + " <" + a.Mail + ">"
	} else if a.Mail != "" {
		a.Full = a.Mail
	}
	return a
}

// String returns the formatted address (PHP equivalent: Address::__toString()).
func (a Address) String() string {
	return a.Full
}
