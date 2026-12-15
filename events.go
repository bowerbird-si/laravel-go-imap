package imap

// EventKind identifies lifecycle events emitted by Client, Folder, and Message operations
// (PHP equivalent: Webklex\PHPIMAP\Events\* and Webklex\IMAP\Events\*).
type EventKind string

const (
	EventMessageNew      EventKind = "message.new"
	EventMessageMoved    EventKind = "message.moved"
	EventMessageCopied   EventKind = "message.copied"
	EventMessageDeleted  EventKind = "message.deleted"
	EventMessageRestored EventKind = "message.restored"
	EventFolderNew       EventKind = "folder.new"
	EventFolderMoved     EventKind = "folder.moved"
	EventFolderDeleted   EventKind = "folder.deleted"
	EventFlagNew         EventKind = "flag.new"
	EventFlagDeleted     EventKind = "flag.deleted"
)

// Event carries the payload for an IMAP lifecycle event.
type Event struct {
	Kind       EventKind
	Message    *Message
	OldMessage *Message
	NewMessage *Message
	Folder     *Folder
	OldFolder  *Folder
	NewFolder  *Folder
	Flag       string
}

// EventHook receives IMAP lifecycle events emitted by a Client.
type EventHook func(Event)
