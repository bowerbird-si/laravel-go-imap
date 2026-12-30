package imap

import (
	"context"
	"strconv"
	"strings"
	"time"
)

// AssignedUID identifies a destination message within one UIDVALIDITY generation.
type AssignedUID struct {
	UIDValidity uint32
	UID         uint32
}

type assignmentKey struct{}
type assignment struct {
	AssignedUID
	source uint32
}

// A single-message operation accepts only a single destination UID.
func (a *assignment) record(command, code string) {
	fields := strings.Fields(code)
	if len(fields) == 0 {
		return
	}
	switch {
	case command == "APPEND" && len(fields) == 3 && strings.EqualFold(fields[0], "APPENDUID"):
	case (command == "COPY" || command == "UID COPY" || command == "MOVE" || command == "UID MOVE") && len(fields) == 4 && strings.EqualFold(fields[0], "COPYUID"):
		source, err := strconv.ParseUint(fields[2], 10, 32)
		if err != nil || uint32(source) != a.source {
			return
		}
	default:
		return
	}
	v, e1 := strconv.ParseUint(fields[1], 10, 32)
	u, e2 := strconv.ParseUint(fields[len(fields)-1], 10, 32)
	if e1 == nil && e2 == nil && v != 0 && u != 0 {
		a.AssignedUID = AssignedUID{uint32(v), uint32(u)}
	}
}

// AppendWithUID returns the APPENDUID assignment, or nil when none was supplied.
func (f *Folder) AppendWithUID(ctx context.Context, raw []byte, flags []string, date *time.Time) (*AssignedUID, error) {
	var a assignment
	if ctx == nil {
		ctx = context.Background()
	}
	if err := f.AppendMessage(context.WithValue(ctx, assignmentKey{}, &a), raw, flags, date); err != nil {
		return nil, err
	}
	if a.UID == 0 {
		return nil, nil
	}
	return &a.AssignedUID, nil
}

// CopyAndFetch returns nil on successful copy when the new message cannot be identified.
func (m *Message) CopyAndFetch(ctx context.Context, dest string) (*Message, error) {
	_, msg, err := m.transfer(ctx, dest, false)
	return msg, err
}

// MoveAndFetch reports source disposition even when the destination cannot be identified.
func (m *Message) MoveAndFetch(ctx context.Context, dest string) (Removal, *Message, error) {
	return m.transfer(ctx, dest, true)
}

func (m *Message) transfer(ctx context.Context, dest string, move bool) (Removal, *Message, error) {
	if m == nil || m.client == nil {
		return "", nil, ErrClosed
	}
	if ctx == nil {
		ctx = context.Background()
	}
	status, err := m.client.CheckFolder(ctx, dest)
	if err != nil {
		return "", nil, err
	}
	a := assignment{source: m.UID}
	writeCtx := context.WithValue(ctx, assignmentKey{}, &a)
	var removal Removal
	if move {
		removal, err = m.MoveWithResult(writeCtx, dest)
	} else {
		err = m.Copy(writeCtx, dest, false)
	}
	if err != nil {
		return "", nil, err
	}
	uid, validity := a.UID, a.UIDValidity
	if uid == 0 {
		if m.MessageID() == "" || status.UIDNext == 0 {
			return removal, nil, nil
		}
		uid, validity = status.UIDNext, status.UIDValidity
	}
	msg, err := NewQuery(m.client, dest).LeaveUnread().GetMessageByUID(ctx, uid)
	if err != nil || msg == nil || (validity != 0 && msg.origin.validity != validity) || (a.UID == 0 && msg.MessageID() != m.MessageID()) {
		return removal, nil, nil
	}
	return removal, msg, nil
}
