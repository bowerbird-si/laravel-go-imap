package laravelimap

import (
	"context"

	"go.laravel.com/event"

	imap "github.com/bowerbird-si/laravel-go-imap"
)

// MessageNewEvent is dispatched when IDLE receives a new message
// (PHP equivalent: Webklex\IMAP\Events\MessageNewEvent).
type MessageNewEvent struct {
	Message *imap.Message
}

// MessageMovedEvent is dispatched when a message is moved
// (PHP equivalent: Webklex\IMAP\Events\MessageMovedEvent).
type MessageMovedEvent struct {
	OldMessage *imap.Message
	NewMessage *imap.Message
}

// MessageCopiedEvent is dispatched when a message is copied
// (PHP equivalent: Webklex\IMAP\Events\MessageCopiedEvent).
type MessageCopiedEvent struct {
	OldMessage *imap.Message
	NewMessage *imap.Message
}

// MessageDeletedEvent is dispatched when a message is deleted
// (PHP equivalent: Webklex\IMAP\Events\MessageDeletedEvent).
type MessageDeletedEvent struct {
	Message *imap.Message
}

// MessageRestoredEvent is dispatched when a deleted message is restored
// (PHP equivalent: Webklex\IMAP\Events\MessageRestoredEvent).
type MessageRestoredEvent struct {
	Message *imap.Message
}

// FolderNewEvent is dispatched when a folder is created
// (PHP equivalent: Webklex\IMAP\Events\FolderNewEvent).
type FolderNewEvent struct {
	Folder *imap.Folder
}

// FolderMovedEvent is dispatched when a folder is renamed or moved
// (PHP equivalent: Webklex\IMAP\Events\FolderMovedEvent).
type FolderMovedEvent struct {
	OldFolder *imap.Folder
	NewFolder *imap.Folder
}

// FolderDeletedEvent is dispatched when a folder is deleted
// (PHP equivalent: Webklex\IMAP\Events\FolderDeletedEvent).
type FolderDeletedEvent struct {
	Folder *imap.Folder
}

// FlagNewEvent is dispatched when a flag is added to a message
// (PHP equivalent: Webklex\IMAP\Events\FlagNewEvent).
type FlagNewEvent struct {
	Message *imap.Message
	Flag    string
}

// FlagDeletedEvent is dispatched when a flag is removed from a message
// (PHP equivalent: Webklex\IMAP\Events\FlagDeletedEvent).
type FlagDeletedEvent struct {
	Message *imap.Message
	Flag    string
}

// dispatchCoreEvent maps a core imap.Event to its Laravel event struct and dispatches it on ctx.
func dispatchCoreEvent(ctx context.Context, ev imap.Event) {
	if ctx == nil {
		return
	}
	switch ev.Kind {
	case imap.EventMessageNew:
		_ = event.Dispatch(ctx, MessageNewEvent{Message: ev.Message})
	case imap.EventMessageMoved:
		_ = event.Dispatch(ctx, MessageMovedEvent{OldMessage: ev.OldMessage, NewMessage: ev.NewMessage})
	case imap.EventMessageCopied:
		_ = event.Dispatch(ctx, MessageCopiedEvent{OldMessage: ev.OldMessage, NewMessage: ev.NewMessage})
	case imap.EventMessageDeleted:
		_ = event.Dispatch(ctx, MessageDeletedEvent{Message: ev.Message})
	case imap.EventMessageRestored:
		_ = event.Dispatch(ctx, MessageRestoredEvent{Message: ev.Message})
	case imap.EventFolderNew:
		_ = event.Dispatch(ctx, FolderNewEvent{Folder: ev.Folder})
	case imap.EventFolderMoved:
		_ = event.Dispatch(ctx, FolderMovedEvent{OldFolder: ev.OldFolder, NewFolder: ev.NewFolder})
	case imap.EventFolderDeleted:
		_ = event.Dispatch(ctx, FolderDeletedEvent{Folder: ev.Folder})
	case imap.EventFlagNew:
		_ = event.Dispatch(ctx, FlagNewEvent{Message: ev.Message, Flag: ev.Flag})
	case imap.EventFlagDeleted:
		_ = event.Dispatch(ctx, FlagDeletedEvent{Message: ev.Message, Flag: ev.Flag})
	}
}
