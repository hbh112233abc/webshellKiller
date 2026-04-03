package watcher

import "time"

type EventType int

const (
	EventCreate EventType = iota
	EventModify
	EventRemove
)

func (e EventType) String() string {
	switch e {
	case EventCreate:
		return "create"
	case EventModify:
		return "modify"
	case EventRemove:
		return "remove"
	default:
		return "unknown"
	}
}

type FileEvent struct {
	Type      EventType
	FilePath  string
	Timestamp time.Time
}
