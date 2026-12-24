// Copyright (c) 2026 Proton AG
//
// This file is part of Proton Mail Bridge.
//
// Proton Mail Bridge is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Proton Mail Bridge is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with Proton Mail Bridge.  If not, see <https://www.gnu.org/licenses/>.

package jmap

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	pushRingSize   = 256
	pushMinPingSec = 30
	pushMaxPingSec = 300
)

type pushEvent struct {
	id        uint64
	accountID string
	changed   map[string]string // dataType -> newState
}

type pushSubscriber struct {
	accountID string
	types     map[string]struct{} // nil means wildcard (*)
	notifyCh  chan struct{}
	pendingID uint64
	pending   map[string]string
}

// PushHub manages RFC 8620 §7.3 EventSource (SSE) subscriptions per user account.
// Events for each subscriber are coalesced per DataType so high-volume bursts (e.g. mail backfill)
// never drop state changes for other data types (e.g. ContactCard or CalendarEvent).
type PushHub struct {
	mu          sync.Mutex
	nextID      uint64
	ring        []pushEvent
	subscribers map[*pushSubscriber]struct{}
}

// NewPushHub creates an empty PushHub.
func NewPushHub() *PushHub {
	return &PushHub{
		ring:        make([]pushEvent, 0, pushRingSize),
		subscribers: make(map[*pushSubscriber]struct{}),
	}
}

// Publish broadcasts a StateChange for accountID with the given changed dataType->state map.
func (h *PushHub) Publish(accountID string, changed map[string]string) {
	if len(changed) == 0 {
		return
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	h.nextID++
	evt := pushEvent{
		id:        h.nextID,
		accountID: accountID,
		changed:   maps.Clone(changed),
	}

	if len(h.ring) < pushRingSize {
		h.ring = append(h.ring, evt)
	} else {
		copy(h.ring, h.ring[1:])
		h.ring[len(h.ring)-1] = evt
	}

	for sub := range h.subscribers {
		if sub.accountID != accountID {
			continue
		}
		filtered := filterPushChanged(evt.changed, sub.types)
		if len(filtered) == 0 {
			continue
		}
		if sub.pending == nil {
			sub.pending = make(map[string]string, len(filtered))
		}
		maps.Copy(sub.pending, filtered)
		sub.pendingID = evt.id
		select {
		case sub.notifyCh <- struct{}{}:
		default:
		}
	}
}

// drainPending atomically pops the coalesced pending state changes for sub.
func (h *PushHub) drainPending(sub *pushSubscriber) (pushEvent, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()

	if len(sub.pending) == 0 {
		return pushEvent{}, false
	}
	evt := pushEvent{
		id:        sub.pendingID,
		accountID: sub.accountID,
		changed:   sub.pending,
	}
	sub.pending = nil
	return evt, true
}

// subscribe registers a listener, returning missed events strictly newer than lastEventID
// and a boolean indicating whether replay history overflowed (requiring a current-state snapshot).
func (h *PushHub) subscribe(accountID string, types map[string]struct{}, lastEventID uint64) (*pushSubscriber, []pushEvent, bool, uint64) {
	sub := &pushSubscriber{
		accountID: accountID,
		types:     types,
		notifyCh:  make(chan struct{}, 1),
	}

	h.mu.Lock()
	defer h.mu.Unlock()

	var (
		missed         []pushEvent
		replayOverflow bool
		curID          = h.nextID
	)
	if lastEventID > 0 {
		if len(h.ring) > 0 && lastEventID < h.ring[0].id-1 {
			replayOverflow = true
		} else if len(h.ring) == 0 && curID > lastEventID {
			replayOverflow = true
		} else {
			for _, evt := range h.ring {
				if evt.accountID != accountID || evt.id <= lastEventID {
					continue
				}
				if filtered := filterPushChanged(evt.changed, types); len(filtered) > 0 {
					missed = append(missed, pushEvent{id: evt.id, accountID: accountID, changed: filtered})
				}
			}
		}
	}

	h.subscribers[sub] = struct{}{}
	return sub, missed, replayOverflow, curID
}

func (h *PushHub) unsubscribe(sub *pushSubscriber) {
	h.mu.Lock()
	delete(h.subscribers, sub)
	h.mu.Unlock()
}

func filterPushChanged(changed map[string]string, allowed map[string]struct{}) map[string]string {
	if allowed == nil {
		return maps.Clone(changed)
	}
	out := make(map[string]string, len(changed))
	for k, v := range changed {
		if _, ok := allowed[k]; ok {
			out[k] = v
		}
	}
	return out
}

func parseEventSourceTypes(raw string) map[string]struct{} {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "*" {
		return nil
	}
	out := make(map[string]struct{})
	for part := range strings.SplitSeq(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "*" {
			return nil
		}
		if part != "" {
			out[part] = struct{}{}
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseEventSourcePing(raw string) int {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0
	}
	return min(max(n, pushMinPingSec), pushMaxPingSec)
}

func (a *AccountService) currentStateSnapshot(ctx context.Context, types map[string]struct{}) map[string]string {
	if a == nil || a.store == nil {
		return nil
	}
	out := make(map[string]string)
	for _, dt := range knownDataTypes() {
		if types != nil {
			if _, ok := types[dt]; !ok {
				continue
			}
		}
		if st, err := a.store.State(ctx, dt); err == nil && st != "" {
			out[dt] = st
		}
	}
	return out
}

func (s *Server) handleEventSource(w http.ResponseWriter, r *http.Request, acct *AccountService) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	q := r.URL.Query()
	types := parseEventSourceTypes(q.Get("types"))
	closeAfterState := strings.EqualFold(q.Get("closeafter"), "state")
	pingSec := parseEventSourcePing(q.Get("ping"))

	var lastEventID uint64
	if rawID := strings.TrimSpace(r.Header.Get("Last-Event-ID")); rawID != "" {
		if parsed, err := strconv.ParseUint(rawID, 10, 64); err == nil {
			lastEventID = parsed
		}
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	writeState := func(evt pushEvent) error {
		payload, err := json.Marshal(StateChange{
			Type:    "StateChange",
			Changed: map[string]map[string]string{evt.accountID: evt.changed},
		})
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "event: state\nid: %d\ndata: %s\n\n", evt.id, payload)
		if err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}

	writePing := func(interval int) error {
		_, err := fmt.Fprintf(w, "event: ping\ndata: {\"interval\":%d}\n\n", interval)
		if err != nil {
			return err
		}
		flusher.Flush()
		return nil
	}

	ctx := r.Context()
	sub, missed, replayOverflow, curID := s.pushHub.subscribe(acct.AccountID(), types, lastEventID)
	defer s.pushHub.unsubscribe(sub)

	if replayOverflow {
		// Ring buffer overflowed past Last-Event-ID: send a fresh snapshot of all subscribed data types.
		if snap := acct.currentStateSnapshot(ctx, types); len(snap) > 0 {
			if err := writeState(pushEvent{id: max(curID, lastEventID), accountID: acct.AccountID(), changed: snap}); err != nil {
				return
			}
			if closeAfterState {
				return
			}
		}
	} else if len(missed) > 0 {
		merged := make(map[string]string)
		var maxID uint64
		for _, m := range missed {
			maps.Copy(merged, m.changed)
			maxID = max(maxID, m.id)
		}
		if err := writeState(pushEvent{id: maxID, accountID: acct.AccountID(), changed: merged}); err != nil {
			return
		}
		if closeAfterState {
			return
		}
	}

	var pingCh <-chan time.Time
	if pingSec > 0 {
		if err := writePing(pingSec); err != nil {
			return
		}
		ticker := time.NewTicker(time.Duration(pingSec) * time.Second)
		defer ticker.Stop()
		pingCh = ticker.C
	} else {
		if _, err := fmt.Fprint(w, ": connected\n\n"); err != nil {
			return
		}
		flusher.Flush()
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.shutdownCh:
			return
		case <-pingCh:
			if err := writePing(pingSec); err != nil {
				return
			}
		case <-sub.notifyCh:
			evt, ok := s.pushHub.drainPending(sub)
			if !ok {
				continue
			}
			if err := writeState(evt); err != nil {
				return
			}
			if closeAfterState {
				return
			}
		}
	}
}

// knownDataTypes returns the canonical list of all JMAP data types served by Bridge.
func knownDataTypes() []string {
	return slices.Clone([]string{
		DataTypeMailbox,
		DataTypeEmail,
		DataTypeThread,
		DataTypeIdentity,
		DataTypeEmailSubmission,
		DataTypeAddressBook,
		DataTypeContactCard,
		DataTypeCalendar,
		DataTypeCalendarEvent,
		DataTypeParticipantIdentity,
	})
}
