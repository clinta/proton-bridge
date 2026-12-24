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

package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// CalendarRecord represents a Proton calendar indexed locally for JMAP Calendars.
type CalendarRecord struct {
	ID                     string
	MemberID               string
	AddressID              string
	Email                  string
	Name                   string
	Description            string
	Color                  string
	CalType                int // 0=Personal, 1=Subscription, 2=Holidays
	Flags                  int
	Permissions            int
	Display                bool
	Priority               int
	IsDefault              bool
	TimeZone               string
	DefaultAlertsTimedJSON string
	DefaultAlertsAllDay    string
	ModelEventID           string
	Deleted                bool
}

// CalendarEventRecord represents a decrypted Proton calendar event (master, standalone, or single-edit override).
type CalendarEventRecord struct {
	ID                string
	CalendarID        string
	UID               string
	SharedEventID     string
	RecurrenceID      *int64
	RecurrenceIDLocal string
	IsOrganizer       bool
	Permissions       int
	StartTime         int64
	EndTime           int64
	FullDay           bool
	IsRecurring       bool
	ModifyTime        int64
	SharedKeyPacket   string
	CalendarKeyPacket string
	AddressKeyPacket  string
	Title             string
	Description       string
	Location          string
	ParticipantsText  string
	EventJSON         string
	RawVEvent         string
	Deleted           bool
}

// CalendarEventFilter represents a draft-ietf-jmap-calendars CalendarEvent/query filter.
type CalendarEventFilter struct {
	Operator   string                 `json:"operator,omitempty"`
	Conditions []*CalendarEventFilter `json:"conditions,omitempty"`

	InCalendars []string        `json:"inCalendars,omitempty"`
	After       json.RawMessage `json:"after,omitempty"`
	Before      json.RawMessage `json:"before,omitempty"`
	Text        string          `json:"text,omitempty"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	Location    string          `json:"location,omitempty"`
	Owner       string          `json:"owner,omitempty"`
	Attendee    string          `json:"attendee,omitempty"`
	UID         string          `json:"uid,omitempty"`
	IsRecurring *bool           `json:"isRecurring,omitempty"`
}

// UpsertCalendar inserts or updates a calendar row and records a JMAP Calendar change when visible fields changed.
func (s *Store) UpsertCalendar(ctx context.Context, rec CalendarRecord) (bool, string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		prev        CalendarRecord
		prevDisplay int
		prevDef     int
		prevDel     int
	)
	err = tx.QueryRowContext(ctx, `
		SELECT member_id, address_id, email, name, description, color, cal_type, flags,
		       permissions, display, priority, is_default, time_zone,
		       default_alerts_timed_json, default_alerts_allday_json, model_event_id, deleted
		FROM calendars WHERE id = ?`, rec.ID,
	).Scan(
		&prev.MemberID, &prev.AddressID, &prev.Email, &prev.Name, &prev.Description,
		&prev.Color, &prev.CalType, &prev.Flags, &prev.Permissions, &prevDisplay,
		&prev.Priority, &prevDef, &prev.TimeZone,
		&prev.DefaultAlertsTimedJSON, &prev.DefaultAlertsAllDay, &prev.ModelEventID, &prevDel,
	)
	exists := !errors.Is(err, sql.ErrNoRows)
	if err != nil && exists {
		return false, "", err
	}
	prev.Display = prevDisplay != 0
	prev.IsDefault = prevDef != 0

	modelEventID := rec.ModelEventID
	if modelEventID == "" && exists {
		modelEventID = prev.ModelEventID
	}
	if rec.DefaultAlertsTimedJSON == "" {
		rec.DefaultAlertsTimedJSON = "null"
	}
	if rec.DefaultAlertsAllDay == "" {
		rec.DefaultAlertsAllDay = "null"
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO calendars(
			id, member_id, address_id, email, name, description, color, cal_type, flags,
			permissions, display, priority, is_default, time_zone,
			default_alerts_timed_json, default_alerts_allday_json, model_event_id, deleted
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
		ON CONFLICT(id) DO UPDATE SET
			member_id = excluded.member_id,
			address_id = excluded.address_id,
			email = excluded.email,
			name = excluded.name,
			description = excluded.description,
			color = excluded.color,
			cal_type = excluded.cal_type,
			flags = excluded.flags,
			permissions = excluded.permissions,
			display = excluded.display,
			priority = excluded.priority,
			is_default = excluded.is_default,
			time_zone = excluded.time_zone,
			default_alerts_timed_json = excluded.default_alerts_timed_json,
			default_alerts_allday_json = excluded.default_alerts_allday_json,
			model_event_id = excluded.model_event_id,
			deleted = 0`,
		rec.ID, rec.MemberID, rec.AddressID, rec.Email, rec.Name, rec.Description, rec.Color,
		rec.CalType, rec.Flags, rec.Permissions, boolToInt(rec.Display), rec.Priority,
		boolToInt(rec.IsDefault), rec.TimeZone, rec.DefaultAlertsTimedJSON, rec.DefaultAlertsAllDay,
		modelEventID,
	); err != nil {
		return false, "", err
	}

	unchanged := exists && prevDel == 0 &&
		prev.Name == rec.Name &&
		prev.Description == rec.Description &&
		prev.Color == rec.Color &&
		prev.CalType == rec.CalType &&
		prev.Flags == rec.Flags &&
		prev.Permissions == rec.Permissions &&
		prev.Display == rec.Display &&
		prev.Priority == rec.Priority &&
		prev.IsDefault == rec.IsDefault &&
		prev.TimeZone == rec.TimeZone &&
		prev.DefaultAlertsTimedJSON == rec.DefaultAlertsTimedJSON &&
		prev.DefaultAlertsAllDay == rec.DefaultAlertsAllDay

	if unchanged {
		if err := tx.Commit(); err != nil {
			return false, "", err
		}
		return false, "", nil
	}

	action := "updated"
	if !exists || prevDel != 0 {
		action = "created"
	}
	seq, err := s.recordChangeTx(ctx, tx, "Calendar", rec.ID, action)
	if err != nil {
		return false, "", err
	}
	if err := tx.Commit(); err != nil {
		return false, "", err
	}
	return true, s.FormatState(seq), nil
}

// SetCalendarModelEventID persists the latest polled Proton model event cursor for a calendar.
func (s *Store) SetCalendarModelEventID(ctx context.Context, calendarID, eventID string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_, err := s.db.ExecContext(ctx, `UPDATE calendars SET model_event_id = ? WHERE id = ?`, eventID, calendarID)
	return err
}

// SetDefaultCalendar updates is_default across all calendars and records Calendar changes for affected ones.
func (s *Store) SetDefaultCalendar(ctx context.Context, defaultCalID string) (bool, string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, `SELECT id, is_default FROM calendars WHERE deleted = 0`)
	if err != nil {
		return false, "", err
	}
	var changedIDs []string
	for rows.Next() {
		var id string
		var isDef int
		if err := rows.Scan(&id, &isDef); err != nil {
			_ = rows.Close()
			return false, "", err
		}
		wantDef := id == defaultCalID
		if (isDef != 0) != wantDef {
			changedIDs = append(changedIDs, id)
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return false, "", err
	}
	if len(changedIDs) == 0 {
		return false, "", nil
	}

	var lastSeq int64
	for _, id := range changedIDs {
		if _, err := tx.ExecContext(ctx, `UPDATE calendars SET is_default = ? WHERE id = ?`, boolToInt(id == defaultCalID), id); err != nil {
			return false, "", err
		}
		seq, err := s.recordChangeTx(ctx, tx, "Calendar", id, "updated")
		if err != nil {
			return false, "", err
		}
		lastSeq = seq
	}

	if err := tx.Commit(); err != nil {
		return false, "", err
	}
	return true, s.FormatState(lastSeq), nil
}

// SoftDeleteCalendar marks a calendar and its events deleted, recording JMAP changes for both.
func (s *Store) SoftDeleteCalendar(ctx context.Context, id string) (map[string]string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	changed := make(map[string]string)

	// Soft-delete events belonging to this calendar.
	rows, err := tx.QueryContext(ctx, `SELECT rowid, id, recurrence_id FROM calendar_events WHERE calendar_id = ? AND deleted = 0`, id)
	if err != nil {
		return nil, err
	}
	type calEvDel struct {
		rowID int64
		id    string
	}
	var evDel []calEvDel
	for rows.Next() {
		var (
			rowID int64
			eid   string
			recID sql.NullInt64
		)
		if err := rows.Scan(&rowID, &eid, &recID); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if !recID.Valid {
			evDel = append(evDel, calEvDel{rowID: rowID, id: eid})
		}
	}
	_ = rows.Close()

	if _, err := tx.ExecContext(ctx, `UPDATE calendar_events SET deleted = 1 WHERE calendar_id = ? AND deleted = 0`, id); err != nil {
		return nil, err
	}
	for _, ev := range evDel {
		_, _ = tx.ExecContext(ctx, `DELETE FROM calendar_events_fts WHERE rowid = ?`, ev.rowID)
		if seq, err := s.recordChangeTx(ctx, tx, "CalendarEvent", ev.id, "destroyed"); err == nil {
			changed["CalendarEvent"] = s.FormatState(seq)
		}
	}

	res, err := tx.ExecContext(ctx, `UPDATE calendars SET deleted = 1 WHERE id = ? AND deleted = 0`, id)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n > 0 {
		seq, err := s.recordChangeTx(ctx, tx, "Calendar", id, "destroyed")
		if err != nil {
			return nil, err
		}
		changed["Calendar"] = s.FormatState(seq)
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return changed, nil
}

// ReconcileCalendarIDs soft-deletes calendars no longer returned by Proton.
func (s *Store) ReconcileCalendarIDs(ctx context.Context, liveIDs map[string]struct{}) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM calendars WHERE deleted = 0`)
	if err != nil {
		return nil, err
	}
	var toDelete []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if _, ok := liveIDs[id]; !ok {
			toDelete = append(toDelete, id)
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	changed := make(map[string]string)
	for _, id := range toDelete {
		ct, err := s.SoftDeleteCalendar(ctx, id)
		if err != nil {
			return nil, err
		}
		for k, v := range ct {
			changed[k] = v
		}
	}
	return changed, nil
}

// GetCalendars returns calendars by ID (or all active calendars if ids == nil).
func (s *Store) GetCalendars(ctx context.Context, ids []string) ([]CalendarRecord, []string, string, error) {
	state, err := s.State(ctx, "Calendar")
	if err != nil {
		return nil, nil, "", err
	}

	if ids != nil && len(ids) == 0 {
		return []CalendarRecord{}, []string{}, state, nil
	}

	const cols = `id, member_id, address_id, email, name, description, color, cal_type, flags,
		permissions, display, priority, is_default, time_zone,
		default_alerts_timed_json, default_alerts_allday_json, model_event_id`

	if ids == nil {
		rows, err := s.db.QueryContext(ctx,
			`SELECT `+cols+` FROM calendars WHERE deleted = 0 ORDER BY priority ASC, name COLLATE NOCASE ASC, id ASC`,
		)
		if err != nil {
			return nil, nil, "", err
		}
		defer func() { _ = rows.Close() }()
		list, err := scanCalendarRows(rows)
		return list, []string{}, state, err
	}

	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cols+` FROM calendars WHERE deleted = 0 AND id IN (`+strings.Join(placeholders, ",")+`)`,
		args...,
	)
	if err != nil {
		return nil, nil, "", err
	}
	defer func() { _ = rows.Close() }()

	foundList, err := scanCalendarRows(rows)
	if err != nil {
		return nil, nil, "", err
	}
	byID := make(map[string]CalendarRecord, len(foundList))
	for _, c := range foundList {
		byID[c.ID] = c
	}

	out := make([]CalendarRecord, 0, len(foundList))
	notFound := make([]string, 0)
	for _, id := range ids {
		if c, ok := byID[id]; ok {
			out = append(out, c)
		} else {
			notFound = append(notFound, id)
		}
	}
	return out, notFound, state, nil
}

// GetCalendar retrieves a single active calendar by ID.
func (s *Store) GetCalendar(ctx context.Context, id string) (CalendarRecord, bool, error) {
	list, _, _, err := s.GetCalendars(ctx, []string{id})
	if err != nil || len(list) == 0 {
		return CalendarRecord{}, false, err
	}
	return list[0], true, nil
}

// CountCalendarEvents returns the number of active events stored in calendarID.
func (s *Store) CountCalendarEvents(ctx context.Context, calendarID string) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM calendar_events WHERE deleted = 0 AND calendar_id = ?`,
		calendarID,
	).Scan(&count)
	return count, err
}

// UpsertCalendarEvent inserts or updates a calendar event (master, standalone, or single-edit override).
// If rec is a single-edit override (RecurrenceID != nil) and a master event exists for (calendar_id, uid),
// the master event's JMAP change is recorded as "updated" so clients re-fetch the folded recurrenceOverrides.
func (s *Store) UpsertCalendarEvent(ctx context.Context, rec CalendarEventRecord) (bool, string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		prevJSON string
		prevDel  int
	)
	err = tx.QueryRowContext(ctx, `SELECT event_json, deleted FROM calendar_events WHERE id = ?`, rec.ID).Scan(&prevJSON, &prevDel)
	exists := !errors.Is(err, sql.ErrNoRows)
	if err != nil && exists {
		return false, "", err
	}

	var recIDParam any
	if rec.RecurrenceID != nil {
		recIDParam = *rec.RecurrenceID
	}

	if _, err := tx.ExecContext(ctx, `
		INSERT INTO calendar_events(
			id, calendar_id, uid, shared_event_id, recurrence_id, recurrence_id_local,
			is_organizer, permissions, start_time, end_time, full_day, is_recurring, modify_time,
			shared_key_packet, calendar_key_packet, address_key_packet,
			title, description, location, participants_text, event_json, raw_vevent, deleted
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
		ON CONFLICT(id) DO UPDATE SET
			calendar_id = excluded.calendar_id,
			uid = excluded.uid,
			shared_event_id = excluded.shared_event_id,
			recurrence_id = excluded.recurrence_id,
			recurrence_id_local = excluded.recurrence_id_local,
			is_organizer = excluded.is_organizer,
			permissions = excluded.permissions,
			start_time = excluded.start_time,
			end_time = excluded.end_time,
			full_day = excluded.full_day,
			is_recurring = excluded.is_recurring,
			modify_time = excluded.modify_time,
			shared_key_packet = excluded.shared_key_packet,
			calendar_key_packet = excluded.calendar_key_packet,
			address_key_packet = excluded.address_key_packet,
			title = excluded.title,
			description = excluded.description,
			location = excluded.location,
			participants_text = excluded.participants_text,
			event_json = excluded.event_json,
			raw_vevent = excluded.raw_vevent,
			deleted = 0`,
		rec.ID, rec.CalendarID, rec.UID, rec.SharedEventID, recIDParam, rec.RecurrenceIDLocal,
		boolToInt(rec.IsOrganizer), rec.Permissions, rec.StartTime, rec.EndTime,
		boolToInt(rec.FullDay), boolToInt(rec.IsRecurring), rec.ModifyTime,
		rec.SharedKeyPacket, rec.CalendarKeyPacket, rec.AddressKeyPacket,
		rec.Title, rec.Description, rec.Location, rec.ParticipantsText, rec.EventJSON, rec.RawVEvent,
	); err != nil {
		return false, "", err
	}

	if rec.RecurrenceID == nil {
		if err := s.upsertCalendarEventFTSTx(ctx, tx, rec); err != nil {
			return false, "", err
		}
	}

	if exists && prevDel == 0 && prevJSON == rec.EventJSON {
		if err := tx.Commit(); err != nil {
			return false, "", err
		}
		return false, "", nil
	}

	// Determine which JMAP CalendarEvent ID to notify.
	targetID := rec.ID
	action := "updated"
	if !exists || prevDel != 0 {
		action = "created"
	}
	if rec.RecurrenceID != nil && rec.UID != "" {
		var masterID string
		mErr := tx.QueryRowContext(ctx,
			`SELECT id FROM calendar_events WHERE deleted = 0 AND calendar_id = ? AND uid = ? AND recurrence_id IS NULL LIMIT 1`,
			rec.CalendarID, rec.UID,
		).Scan(&masterID)
		if mErr == nil && masterID != "" {
			targetID = masterID
			action = "updated"
		}
	}

	seq, err := s.recordChangeTx(ctx, tx, "CalendarEvent", targetID, action)
	if err != nil {
		return false, "", err
	}
	if err := tx.Commit(); err != nil {
		return false, "", err
	}
	return true, s.FormatState(seq), nil
}

// SoftDeleteCalendarEvent marks an event deleted and records the JMAP CalendarEvent change.
func (s *Store) SoftDeleteCalendarEvent(ctx context.Context, id string) (bool, string, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer func() { _ = tx.Rollback() }()

	var (
		rowID int64
		calID string
		uid   string
		recID sql.NullInt64
	)
	err = tx.QueryRowContext(ctx,
		`SELECT rowid, calendar_id, uid, recurrence_id FROM calendar_events WHERE id = ? AND deleted = 0`, id,
	).Scan(&rowID, &calID, &uid, &recID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}

	if _, err := tx.ExecContext(ctx, `UPDATE calendar_events SET deleted = 1 WHERE id = ?`, id); err != nil {
		return false, "", err
	}
	_, _ = tx.ExecContext(ctx, `DELETE FROM calendar_events_fts WHERE rowid = ?`, rowID)

	targetID := id
	action := "destroyed"
	if recID.Valid && uid != "" {
		var masterID string
		if mErr := tx.QueryRowContext(ctx,
			`SELECT id FROM calendar_events WHERE deleted = 0 AND calendar_id = ? AND uid = ? AND recurrence_id IS NULL LIMIT 1`,
			calID, uid,
		).Scan(&masterID); mErr == nil && masterID != "" {
			targetID = masterID
			action = "updated"
		}
	}

	seq, err := s.recordChangeTx(ctx, tx, "CalendarEvent", targetID, action)
	if err != nil {
		return false, "", err
	}
	if err := tx.Commit(); err != nil {
		return false, "", err
	}
	return true, s.FormatState(seq), nil
}

// ReconcileCalendarEventIDs soft-deletes local events in calendarID no longer present in liveIDs.
func (s *Store) ReconcileCalendarEventIDs(ctx context.Context, calendarID string, liveIDs map[string]struct{}) (bool, string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM calendar_events WHERE calendar_id = ? AND deleted = 0`, calendarID)
	if err != nil {
		return false, "", err
	}
	var toDelete []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return false, "", err
		}
		if _, ok := liveIDs[id]; !ok {
			toDelete = append(toDelete, id)
		}
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return false, "", err
	}

	var (
		anyChanged bool
		lastState  string
	)
	for _, id := range toDelete {
		changed, st, err := s.SoftDeleteCalendarEvent(ctx, id)
		if err != nil {
			return false, "", err
		}
		if changed {
			anyChanged = true
			lastState = st
		}
	}
	return anyChanged, lastState, nil
}

// GetCalendarEvents retrieves top-level JMAP calendar events (excluding child single-edits that have a master).
func (s *Store) GetCalendarEvents(ctx context.Context, ids []string) ([]CalendarEventRecord, []string, string, error) {
	state, err := s.State(ctx, "CalendarEvent")
	if err != nil {
		return nil, nil, "", err
	}

	if ids != nil && len(ids) == 0 {
		return []CalendarEventRecord{}, []string{}, state, nil
	}

	const cols = `e.id, e.calendar_id, e.uid, e.shared_event_id, e.recurrence_id, e.recurrence_id_local,
		e.is_organizer, e.permissions, e.start_time, e.end_time, e.full_day, e.is_recurring, e.modify_time,
		e.shared_key_packet, e.calendar_key_packet, e.address_key_packet,
		e.title, e.description, e.location, e.participants_text, e.event_json, e.raw_vevent`

	const topLevelCond = `(e.recurrence_id IS NULL OR NOT EXISTS (
		SELECT 1 FROM calendar_events m
		WHERE m.deleted = 0 AND m.calendar_id = e.calendar_id AND m.uid = e.uid AND m.recurrence_id IS NULL
	))`

	if ids == nil {
		rows, err := s.db.QueryContext(ctx,
			`SELECT `+cols+` FROM calendar_events e WHERE e.deleted = 0 AND `+topLevelCond+` ORDER BY e.start_time ASC, e.id ASC`,
		)
		if err != nil {
			return nil, nil, "", err
		}
		defer func() { _ = rows.Close() }()
		list, err := scanCalendarEventRows(rows)
		return list, []string{}, state, err
	}

	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cols+` FROM calendar_events e WHERE e.deleted = 0 AND e.id IN (`+strings.Join(placeholders, ",")+`)`,
		args...,
	)
	if err != nil {
		return nil, nil, "", err
	}
	defer func() { _ = rows.Close() }()

	foundList, err := scanCalendarEventRows(rows)
	if err != nil {
		return nil, nil, "", err
	}
	byID := make(map[string]CalendarEventRecord, len(foundList))
	for _, ev := range foundList {
		byID[ev.ID] = ev
	}

	out := make([]CalendarEventRecord, 0, len(foundList))
	notFound := make([]string, 0)
	for _, id := range ids {
		if ev, ok := byID[id]; ok {
			out = append(out, ev)
		} else {
			notFound = append(notFound, id)
		}
	}
	return out, notFound, state, nil
}

// GetCalendarEvent retrieves a single active calendar event by ID.
func (s *Store) GetCalendarEvent(ctx context.Context, id string) (CalendarEventRecord, bool, error) {
	list, _, _, err := s.GetCalendarEvents(ctx, []string{id})
	if err != nil || len(list) == 0 {
		return CalendarEventRecord{}, false, err
	}
	return list[0], true, nil
}

// GetCalendarEventOverrides returns active single-edit child events for a master event's (calendarID, uid).
func (s *Store) GetCalendarEventOverrides(ctx context.Context, calendarID, uid string) ([]CalendarEventRecord, error) {
	if uid == "" {
		return nil, nil
	}
	const cols = `id, calendar_id, uid, shared_event_id, recurrence_id, recurrence_id_local,
		is_organizer, permissions, start_time, end_time, full_day, is_recurring, modify_time,
		shared_key_packet, calendar_key_packet, address_key_packet,
		title, description, location, participants_text, event_json, raw_vevent`

	rows, err := s.db.QueryContext(ctx,
		`SELECT `+cols+` FROM calendar_events WHERE deleted = 0 AND calendar_id = ? AND uid = ? AND recurrence_id IS NOT NULL ORDER BY recurrence_id ASC`,
		calendarID, uid,
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	return scanCalendarEventRows(rows)
}

// QueryCalendarEvents evaluates CalendarEvent/query filtering, sorting, and pagination.
func (s *Store) QueryCalendarEvents(
	ctx context.Context,
	filter *CalendarEventFilter,
	sort []Comparator,
	position int,
	limit *int,
	calculateTotal bool,
) (QueryResult, error) {
	state, err := s.State(ctx, "CalendarEvent")
	if err != nil {
		return QueryResult{}, err
	}

	var args []any
	where := `e.deleted = 0 AND (e.recurrence_id IS NULL OR NOT EXISTS (
		SELECT 1 FROM calendar_events m
		WHERE m.deleted = 0 AND m.calendar_id = e.calendar_id AND m.uid = e.uid AND m.recurrence_id IS NULL
	))`

	if filter != nil {
		clause, fArgs, err := compileCalendarEventFilter(filter)
		if err != nil {
			return QueryResult{}, err
		}
		if clause != "" {
			where += " AND (" + clause + ")"
			args = append(args, fArgs...)
		}
	}

	var total int
	if calculateTotal || position < 0 {
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM calendar_events e WHERE `+where, args...).Scan(&total); err != nil {
			return QueryResult{}, err
		}
	}

	pos := position
	if pos < 0 {
		pos = max(total+pos, 0)
	}

	orderBy := compileCalendarEventSort(sort)
	q := `SELECT e.id FROM calendar_events e WHERE ` + where + ` ORDER BY ` + orderBy
	qArgs := append([]any{}, args...)
	if limit != nil {
		lim := max(*limit, 0)
		q += ` LIMIT ? OFFSET ?`
		qArgs = append(qArgs, lim, pos)
	} else if pos > 0 {
		q += ` LIMIT -1 OFFSET ?`
		qArgs = append(qArgs, pos)
	}

	rows, err := s.db.QueryContext(ctx, q, qArgs...)
	if err != nil {
		return QueryResult{}, err
	}
	defer func() { _ = rows.Close() }()

	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return QueryResult{}, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return QueryResult{}, err
	}

	res := QueryResult{
		QueryState: state,
		Position:   pos,
		IDs:        ids,
	}
	if calculateTotal {
		res.Total = new(total)
	}
	return res, nil
}

func compileCalendarEventFilter(f *CalendarEventFilter) (string, []any, error) {
	if f == nil {
		return "", nil, nil
	}

	if f.Operator != "" {
		op := strings.ToUpper(f.Operator)
		switch op {
		case "AND", "OR":
			if len(f.Conditions) == 0 {
				if op == "AND" {
					return "1=1", nil, nil
				}
				return "1=0", nil, nil
			}
			var parts []string
			var args []any
			for _, child := range f.Conditions {
				c, a, err := compileCalendarEventFilter(child)
				if err != nil {
					return "", nil, err
				}
				if c != "" {
					parts = append(parts, "("+c+")")
					args = append(args, a...)
				}
			}
			if len(parts) == 0 {
				return "1=1", nil, nil
			}
			return strings.Join(parts, " "+op+" "), args, nil

		case "NOT":
			var parts []string
			var args []any
			for _, child := range f.Conditions {
				c, a, err := compileCalendarEventFilter(child)
				if err != nil {
					return "", nil, err
				}
				if c != "" {
					parts = append(parts, "("+c+")")
					args = append(args, a...)
				}
			}
			if len(parts) == 0 {
				return "1=0", nil, nil
			}
			return "NOT (" + strings.Join(parts, " AND ") + ")", args, nil

		default:
			return "", nil, fmt.Errorf("unsupported filter operator %q", f.Operator)
		}
	}

	var parts []string
	var args []any

	if len(f.InCalendars) > 0 {
		ph := make([]string, len(f.InCalendars))
		for i, id := range f.InCalendars {
			ph[i] = "?"
			args = append(args, id)
		}
		parts = append(parts, "e.calendar_id IN ("+strings.Join(ph, ",")+")")
	}
	if len(f.After) > 0 && string(f.After) != "null" {
		ts, err := parseUTCDate(f.After)
		if err != nil {
			return "", nil, err
		}
		// Recurring events may repeat after ts even if their initial occurrence started earlier.
		parts = append(parts, "(e.end_time >= ? OR e.is_recurring = 1)")
		args = append(args, ts)
	}
	if len(f.Before) > 0 && string(f.Before) != "null" {
		ts, err := parseUTCDate(f.Before)
		if err != nil {
			return "", nil, err
		}
		parts = append(parts, "e.start_time <= ?")
		args = append(args, ts)
	}
	if f.UID != "" {
		parts = append(parts, "e.uid = ?")
		args = append(args, f.UID)
	}
	if f.IsRecurring != nil {
		parts = append(parts, "e.is_recurring = ?")
		args = append(args, boolToInt(*f.IsRecurring))
	}
	if f.Title != "" {
		parts = append(parts, "LOWER(e.title) LIKE LOWER(?) ESCAPE '\\'")
		args = append(args, "%"+escapeLike(f.Title)+"%")
	}
	if f.Description != "" {
		parts = append(parts, "LOWER(e.description) LIKE LOWER(?) ESCAPE '\\'")
		args = append(args, "%"+escapeLike(f.Description)+"%")
	}
	if f.Location != "" {
		parts = append(parts, "LOWER(e.location) LIKE LOWER(?) ESCAPE '\\'")
		args = append(args, "%"+escapeLike(f.Location)+"%")
	}
	if f.Owner != "" {
		parts = append(parts, "LOWER(e.participants_text) LIKE LOWER(?) ESCAPE '\\'")
		args = append(args, "%"+escapeLike(f.Owner)+"%")
	}
	if f.Attendee != "" {
		parts = append(parts, "LOWER(e.participants_text) LIKE LOWER(?) ESCAPE '\\'")
		args = append(args, "%"+escapeLike(f.Attendee)+"%")
	}
	if f.Text != "" {
		if ftsQ := buildFTSQuery("", f.Text); ftsQ != "" {
			parts = append(parts, "e.id IN (SELECT event_id FROM calendar_events_fts WHERE calendar_events_fts MATCH ?)")
			args = append(args, ftsQ)
		} else {
			like := "%" + escapeLike(f.Text) + "%"
			parts = append(parts, "(LOWER(e.title) LIKE LOWER(?) ESCAPE '\\' OR LOWER(e.description) LIKE LOWER(?) ESCAPE '\\' OR LOWER(e.location) LIKE LOWER(?) ESCAPE '\\')")
			args = append(args, like, like, like)
		}
	}

	if len(parts) == 0 {
		return "1=1", nil, nil
	}
	return strings.Join(parts, " AND "), args, nil
}

func compileCalendarEventSort(sort []Comparator) string {
	if len(sort) == 0 {
		return "e.start_time ASC, e.id ASC"
	}
	var parts []string
	for _, s := range sort {
		dir := "ASC"
		if !s.IsAscending {
			dir = "DESC"
		}
		switch s.Property {
		case "start", "utcStart":
			parts = append(parts, "e.start_time "+dir)
		case "end", "utcEnd":
			parts = append(parts, "e.end_time "+dir)
		case "uid":
			parts = append(parts, "e.uid "+dir)
		case "updated":
			parts = append(parts, "e.modify_time "+dir)
		case "title":
			parts = append(parts, "e.title COLLATE NOCASE "+dir)
		default:
			parts = append(parts, "e.start_time "+dir)
		}
	}
	parts = append(parts, "e.id ASC")
	return strings.Join(parts, ", ")
}

func (s *Store) upsertCalendarEventFTSTx(ctx context.Context, tx *sql.Tx, rec CalendarEventRecord) error {
	var rowID int64
	if err := tx.QueryRowContext(ctx, `SELECT rowid FROM calendar_events WHERE id = ?`, rec.ID).Scan(&rowID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM calendar_events_fts WHERE rowid = ?`, rowID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO calendar_events_fts(rowid, event_id, title, description, location, participants_text) VALUES(?, ?, ?, ?, ?, ?)`,
		rowID, rec.ID, rec.Title, rec.Description, rec.Location, rec.ParticipantsText,
	)
	return err
}

func scanCalendarRows(rows *sql.Rows) ([]CalendarRecord, error) {
	res := make([]CalendarRecord, 0)
	for rows.Next() {
		var (
			c       CalendarRecord
			display int
			isDef   int
		)
		if err := rows.Scan(
			&c.ID, &c.MemberID, &c.AddressID, &c.Email, &c.Name, &c.Description, &c.Color,
			&c.CalType, &c.Flags, &c.Permissions, &display, &c.Priority, &isDef, &c.TimeZone,
			&c.DefaultAlertsTimedJSON, &c.DefaultAlertsAllDay, &c.ModelEventID,
		); err != nil {
			return nil, err
		}
		c.Display = display != 0
		c.IsDefault = isDef != 0
		res = append(res, c)
	}
	return res, rows.Err()
}

func scanCalendarEventRows(rows *sql.Rows) ([]CalendarEventRecord, error) {
	res := make([]CalendarEventRecord, 0)
	for rows.Next() {
		var (
			ev       CalendarEventRecord
			recID    sql.NullInt64
			isOrg    int
			fullDay  int
			isRec    int
		)
		if err := rows.Scan(
			&ev.ID, &ev.CalendarID, &ev.UID, &ev.SharedEventID, &recID, &ev.RecurrenceIDLocal,
			&isOrg, &ev.Permissions, &ev.StartTime, &ev.EndTime, &fullDay, &isRec, &ev.ModifyTime,
			&ev.SharedKeyPacket, &ev.CalendarKeyPacket, &ev.AddressKeyPacket,
			&ev.Title, &ev.Description, &ev.Location, &ev.ParticipantsText, &ev.EventJSON, &ev.RawVEvent,
		); err != nil {
			return nil, err
		}
		if recID.Valid {
			v := recID.Int64
			ev.RecurrenceID = &v
		}
		ev.IsOrganizer = isOrg != 0
		ev.FullDay = fullDay != 0
		ev.IsRecurring = isRec != 0
		res = append(res, ev)
	}
	return res, rows.Err()
}
