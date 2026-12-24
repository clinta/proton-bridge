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
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/jmap/store"
)

const calendarPollInterval = 30 * time.Second

// --- ParticipantIdentity/* (draft-ietf-jmap-calendars §3) ---

func (a *AccountService) handleParticipantIdentityGet(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID  string   `json:"accountId"`
		IDs        []string `json:"ids"`
		Properties []string `json:"properties"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	state, err := a.store.State(ctx, DataTypeParticipantIdentity)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	// Server-side iTIP/iMIP scheduling (sendSchedulingMessages) is not implemented yet.
	// Returning an empty ParticipantIdentity list tells clients like Flectar Mail that
	// auto-scheduling is unavailable so they send invite/update/reply iMIP emails via JMAP Mail
	// instead of silently dropping invitations.
	notFound := make([]string, 0, len(args.IDs))
	if args.IDs != nil {
		notFound = append(notFound, args.IDs...)
	}

	return okInvocation("ParticipantIdentity/get", callID, map[string]any{
		"accountId": a.userID,
		"state":     state,
		"list":      []any{},
		"notFound":  notFound,
	})
}

func (a *AccountService) handleParticipantIdentityChanges(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID  string `json:"accountId"`
		SinceState string `json:"sinceState"`
		MaxChanges int    `json:"maxChanges"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	page, err := a.store.GetChanges(ctx, DataTypeParticipantIdentity, args.SinceState, args.MaxChanges)
	if errors.Is(err, store.ErrCannotCalculateChanges) {
		return nil, newMethodError("cannotCalculateChanges", "cannot calculate participant identity changes")
	}
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	return okInvocation("ParticipantIdentity/changes", callID, map[string]any{
		"accountId":      a.userID,
		"oldState":       page.OldState,
		"newState":       page.NewState,
		"hasMoreChanges": page.HasMoreChanges,
		"created":        page.Created,
		"updated":        page.Updated,
		"destroyed":      page.Destroyed,
	})
}

// --- Calendar/* (draft-ietf-jmap-calendars §4) ---

func calendarMayWrite(c store.CalendarRecord) bool {
	if c.CalType != ProtonCalTypePersonal {
		return false
	}
	const writeMask = ProtonCalPermSuperOwner | ProtonCalPermOwner | ProtonCalPermAdmin | ProtonCalPermWrite
	return c.Permissions&writeMask != 0
}

func calendarMayAdmin(c store.CalendarRecord) bool {
	if c.CalType != ProtonCalTypePersonal {
		return false
	}
	const adminMask = ProtonCalPermSuperOwner | ProtonCalPermOwner | ProtonCalPermAdmin
	return c.Permissions&adminMask != 0
}

func calendarMayDelete(c store.CalendarRecord) bool {
	if c.CalType == ProtonCalTypeHolidays {
		return true
	}
	const ownerMask = ProtonCalPermSuperOwner | ProtonCalPermOwner
	return c.Permissions&ownerMask != 0
}

func projectCalendar(c store.CalendarRecord, props []string) map[string]any {
	mayWrite := calendarMayWrite(c)
	mayUpdatePrivate := c.CalType == ProtonCalTypePersonal

	var alertsTimed any
	if c.DefaultAlertsTimedJSON != "" && c.DefaultAlertsTimedJSON != "null" {
		_ = json.Unmarshal([]byte(c.DefaultAlertsTimedJSON), &alertsTimed)
	}
	var alertsAllDay any
	if c.DefaultAlertsAllDay != "" && c.DefaultAlertsAllDay != "null" {
		_ = json.Unmarshal([]byte(c.DefaultAlertsAllDay), &alertsAllDay)
	}

	var tz any
	if c.TimeZone != "" {
		tz = c.TimeZone
	}
	var desc any
	if c.Description != "" {
		desc = c.Description
	}
	var color any
	if c.Color != "" {
		color = c.Color
	}

	full := map[string]any{
		"id":                       c.ID,
		"role":                     nil,
		"name":                     cmp.Or(c.Name, "Calendar"),
		"description":              desc,
		"color":                    color,
		"sortOrder":                c.Priority,
		"isSubscribed":             true,
		"isVisible":                c.Display,
		"isDefault":                c.IsDefault,
		"includeInAvailability":    "all",
		"defaultAlertsWithTime":    alertsTimed,
		"defaultAlertsWithoutTime": alertsAllDay,
		"timeZone":                 tz,
		"shareWith":                nil,
		"myRights": map[string]bool{
			"mayReadFreeBusy":  true,
			"mayReadItems":     true,
			"mayWriteOwn":      mayWrite,
			"mayWriteAll":      mayWrite,
			"mayUpdatePrivate": mayUpdatePrivate,
			"mayRSVP":          mayUpdatePrivate,
			"mayAdmin":         calendarMayAdmin(c),
			"mayDelete":        calendarMayDelete(c),
		},
	}

	if props == nil {
		return full
	}
	out := make(map[string]any, len(props)+1)
	out["id"] = c.ID
	for _, p := range props {
		if v, ok := full[p]; ok {
			out[p] = v
		}
	}
	return out
}

func (a *AccountService) handleCalendarGet(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID  string   `json:"accountId"`
		IDs        []string `json:"ids"`
		Properties []string `json:"properties"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	cals, notFound, state, err := a.store.GetCalendars(ctx, args.IDs)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	list := make([]map[string]any, 0, len(cals))
	for _, c := range cals {
		list = append(list, projectCalendar(c, args.Properties))
	}

	return okInvocation("Calendar/get", callID, map[string]any{
		"accountId": a.userID,
		"state":     state,
		"list":      list,
		"notFound":  notFound,
	})
}

func (a *AccountService) handleCalendarChanges(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID  string `json:"accountId"`
		SinceState string `json:"sinceState"`
		MaxChanges int    `json:"maxChanges"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	page, err := a.store.GetChanges(ctx, DataTypeCalendar, args.SinceState, args.MaxChanges)
	if errors.Is(err, store.ErrCannotCalculateChanges) {
		return nil, newMethodError("cannotCalculateChanges", "cannot calculate calendar changes")
	}
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	return okInvocation("Calendar/changes", callID, map[string]any{
		"accountId":      a.userID,
		"oldState":       page.OldState,
		"newState":       page.NewState,
		"hasMoreChanges": page.HasMoreChanges,
		"created":        page.Created,
		"updated":        page.Updated,
		"destroyed":      page.Destroyed,
	})
}

func (a *AccountService) handleCalendarSet(ctx context.Context, rawArgs json.RawMessage, callID string, createdIDs map[string]string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID             string                     `json:"accountId"`
		IfInState             string                     `json:"ifInState"`
		Create                map[string]json.RawMessage `json:"create"`
		Update                map[string]map[string]any  `json:"update"`
		Destroy               []string                   `json:"destroy"`
		OnDestroyRemoveEvents bool                       `json:"onDestroyRemoveEvents"`
		OnSuccessSetIsDefault string                     `json:"onSuccessSetIsDefault"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	oldState, err := a.store.State(ctx, DataTypeCalendar)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}
	if args.IfInState != "" && args.IfInState != oldState {
		return nil, newMethodError("stateMismatch", "Calendar state changed")
	}
	if a.calClient == nil {
		return nil, newMethodError("serverFail", "calendar API client unavailable")
	}

	created := make(map[string]any)
	notCreated := make(map[string]SetError)
	updated := make(map[string]any)
	notUpdated := make(map[string]SetError)
	destroyed := make([]string, 0)
	notDestroyed := make(map[string]SetError)
	changedTypes := make(map[string]string)

	// --- Create ---
	for clientID, rawObj := range args.Create {
		var spec struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			Color       string `json:"color"`
			IsVisible   *bool  `json:"isVisible"`
		}
		if err := json.Unmarshal(rawObj, &spec); err != nil {
			notCreated[clientID] = SetError{Type: "invalidProperties", Description: err.Error()}
			continue
		}
		name := strings.TrimSpace(spec.Name)
		if name == "" {
			notCreated[clientID] = SetError{Type: "invalidProperties", Properties: []string{"name"}, Description: "calendar name is required"}
			continue
		}

		a.identityMu.RLock()
		primaryAddr, addrErr := a.identity.GetPrimaryAddr()
		a.identityMu.RUnlock()
		if addrErr != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: addrErr.Error()}
			continue
		}

		display := 1
		if spec.IsVisible != nil && !*spec.IsVisible {
			display = 0
		}
		color := cmp.Or(strings.TrimSpace(spec.Color), "#8080FF")

		pCal, err := a.calClient.CreateCalendar(ctx, ProtonCreateCalendarReq{
			Name:        name,
			Description: spec.Description,
			Color:       color,
			Display:     display,
			AddressID:   primaryAddr.ID,
		})
		if err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}

		// Set up initial Curve25519 calendar key & passphrase so events can be encrypted right away.
		var setupReq ProtonCalendarSetupReq
		if err := a.withAddrKR(primaryAddr.ID, func(_, addrKR *crypto.KeyRing) error {
			var gErr error
			setupReq, gErr = GenerateCalendarKeySetup(primaryAddr.ID, addrKR)
			return gErr
		}); err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		if err := a.calClient.SetupCalendarKey(ctx, pCal.ID, setupReq); err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}

		// Bootstrap and persist the newly created calendar locally.
		rec := a.buildCalendarRecord(ctx, pCal, "", "")
		if _, st, err := a.store.UpsertCalendar(ctx, rec); err == nil && st != "" {
			changedTypes[DataTypeCalendar] = st
		}

		createdIDs[clientID] = pCal.ID
		created[clientID] = map[string]any{
			"id":           pCal.ID,
			"isSubscribed": true,
			"isVisible":    rec.Display,
			"isDefault":    rec.IsDefault,
		}
	}

	// --- Update ---
	for rawID, patch := range args.Update {
		id := resolveCreationID(rawID, createdIDs)
		cal, found, err := a.store.GetCalendar(ctx, id)
		if err != nil {
			notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		if !found {
			notUpdated[rawID] = SetError{Type: "notFound", Description: "calendar not found"}
			continue
		}

		if sub, ok := patch["isSubscribed"]; ok {
			if b, isBool := sub.(bool); isBool && !b {
				notUpdated[rawID] = SetError{
					Type:        "invalidProperties",
					Properties:  []string{"isSubscribed"},
					Description: "Proton calendars stay subscribed; toggle isVisible instead",
				}
				continue
			}
		}

		var memberReq ProtonUpdateMemberReq
		needMemberUpdate := false
		if v, ok := patch["name"]; ok {
			s, _ := v.(string)
			memberReq.Name = new(s)
			cal.Name = s
			needMemberUpdate = true
		}
		if v, ok := patch["description"]; ok {
			s, _ := v.(string)
			memberReq.Description = new(s)
			cal.Description = s
			needMemberUpdate = true
		}
		if v, ok := patch["color"]; ok {
			s, _ := v.(string)
			memberReq.Color = new(s)
			cal.Color = s
			needMemberUpdate = true
		}
		if v, ok := patch["isVisible"]; ok {
			b, _ := v.(bool)
			d := 0
			if b {
				d = 1
			}
			memberReq.Display = new(d)
			cal.Display = b
			needMemberUpdate = true
		}

		if needMemberUpdate {
			if cal.MemberID == "" {
				notUpdated[rawID] = SetError{Type: "forbidden", Description: "missing calendar member ID"}
				continue
			}
			if _, err := a.calClient.UpdateMember(ctx, cal.ID, cal.MemberID, memberReq); err != nil {
				notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}
		}

		// Default alerts update via PUT /calendar/v1/{id}/settings
		_, hasTimed := patch["defaultAlertsWithTime"]
		_, hasAllDay := patch["defaultAlertsWithoutTime"]
		if hasTimed || hasAllDay {
			var settingsReq ProtonCalendarSettings
			if hasTimed {
				alertsMap := asMap(patch["defaultAlertsWithTime"])
				settingsReq.DefaultPartDayNotifications = jscalAlertsToProtonNotifications(alertsMap)
				if b, err := json.Marshal(protonNotificationsToJSCalAlerts(settingsReq.DefaultPartDayNotifications)); err == nil {
					cal.DefaultAlertsTimedJSON = string(b)
				}
			}
			if hasAllDay {
				alertsMap := asMap(patch["defaultAlertsWithoutTime"])
				settingsReq.DefaultFullDayNotifications = jscalAlertsToProtonNotifications(alertsMap)
				if b, err := json.Marshal(protonNotificationsToJSCalAlerts(settingsReq.DefaultFullDayNotifications)); err == nil {
					cal.DefaultAlertsAllDay = string(b)
				}
			}
			if _, err := a.calClient.UpdateCalendarSettings(ctx, cal.ID, settingsReq); err != nil {
				notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}
		}

		if _, st, err := a.store.UpsertCalendar(ctx, cal); err == nil && st != "" {
			changedTypes[DataTypeCalendar] = st
		}
		updated[rawID] = nil
	}

	// --- Destroy ---
	for _, rawID := range args.Destroy {
		id := resolveCreationID(rawID, createdIDs)
		cal, found, err := a.store.GetCalendar(ctx, id)
		if err != nil {
			notDestroyed[rawID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		if !found {
			notDestroyed[rawID] = SetError{Type: "notFound", Description: "calendar not found"}
			continue
		}
		if !calendarMayDelete(cal) {
			notDestroyed[rawID] = SetError{Type: "forbidden", Description: "cannot delete this calendar"}
			continue
		}
		if !args.OnDestroyRemoveEvents {
			count, err := a.store.CountCalendarEvents(ctx, id)
			if err != nil {
				notDestroyed[rawID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}
			if count > 0 {
				notDestroyed[rawID] = SetError{Type: "calendarHasEvent", Description: "calendar contains events and onDestroyRemoveEvents is false"}
				continue
			}
			// Authoritatively verify against Proton so unsynced calendars cannot be wiped accidentally.
			remoteEvs, err := a.calClient.ListCalendarEvents(ctx, id)
			if err != nil {
				notDestroyed[rawID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}
			if len(remoteEvs) > 0 {
				notDestroyed[rawID] = SetError{Type: "calendarHasEvent", Description: "calendar contains events and onDestroyRemoveEvents is false"}
				continue
			}
		}
		if err := a.calClient.DeleteCalendar(ctx, id, cal.CalType); err != nil {
			notDestroyed[rawID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		a.dropCalendarKeys(id)
		if ct, err := a.store.SoftDeleteCalendar(ctx, id); err == nil {
			maps.Copy(changedTypes, ct)
		}
		destroyed = append(destroyed, id)
	}

	// --- onSuccessSetIsDefault ---
	if args.OnSuccessSetIsDefault != "" && len(notCreated) == 0 && len(notUpdated) == 0 && len(notDestroyed) == 0 {
		targetID := resolveCreationID(args.OnSuccessSetIsDefault, createdIDs)
		if _, found, err := a.store.GetCalendar(ctx, targetID); err == nil && found {
			if err := a.calClient.UpdateUserSettings(ctx, targetID); err == nil {
				if changed, st, err := a.store.SetDefaultCalendar(ctx, targetID); err == nil && changed {
					changedTypes[DataTypeCalendar] = st
				}
			}
		}
	}

	newState, err := a.store.State(ctx, DataTypeCalendar)
	if err != nil {
		newState = oldState
	}
	if len(changedTypes) > 0 {
		a.publishState(changedTypes)
	}

	return okInvocation("Calendar/set", callID, map[string]any{
		"accountId":    a.userID,
		"oldState":     oldState,
		"newState":     newState,
		"created":      created,
		"updated":      updated,
		"destroyed":    destroyed,
		"notCreated":   notCreated,
		"notUpdated":   notUpdated,
		"notDestroyed": notDestroyed,
	})
}

// --- CalendarEvent/* (draft-ietf-jmap-calendars §5) ---

func (a *AccountService) handleCalendarEventGet(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID  string   `json:"accountId"`
		IDs        []string `json:"ids"`
		Properties []string `json:"properties"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	// Fast path for empty ids probe (Flectar Mail checks {"ids": [], "properties": ["version"]} for JSCalendar 2.0!).
	if args.IDs != nil && len(args.IDs) == 0 {
		state, err := a.store.State(ctx, DataTypeCalendarEvent)
		if err != nil {
			return nil, newMethodError("serverFail", err.Error())
		}
		return okInvocation("CalendarEvent/get", callID, map[string]any{
			"accountId": a.userID,
			"state":     state,
			"list":      []any{},
			"notFound":  []string{},
		})
	}

	recs, notFound, state, err := a.store.GetCalendarEvents(ctx, args.IDs)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	list := make([]map[string]any, 0, len(recs))
	for _, rec := range recs {
		var evMap map[string]any
		if err := json.Unmarshal([]byte(rec.EventJSON), &evMap); err != nil {
			continue
		}
		evMap["id"] = rec.ID
		evMap["@type"] = "Event"
		evMap["version"] = jsCalendarVersion
		evMap["calendarIds"] = map[string]bool{rec.CalendarID: true}

		if rec.RecurrenceID == nil && rec.IsRecurring {
			if children, err := a.store.GetCalendarEventOverrides(ctx, rec.CalendarID, rec.UID); err == nil && len(children) > 0 {
				FoldOverridesIntoEvent(evMap, children)
			}
		}

		list = append(list, projectCalendarEvent(evMap, args.Properties))
	}

	return okInvocation("CalendarEvent/get", callID, map[string]any{
		"accountId": a.userID,
		"state":     state,
		"list":      list,
		"notFound":  notFound,
	})
}

func projectCalendarEvent(ev map[string]any, props []string) map[string]any {
	if props == nil {
		return ev
	}
	out := make(map[string]any, len(props)+1)
	if id, ok := ev["id"]; ok {
		out["id"] = id
	}
	for _, p := range props {
		if v, ok := ev[p]; ok {
			out[p] = v
		}
	}
	return out
}

func (a *AccountService) handleCalendarEventChanges(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID  string `json:"accountId"`
		SinceState string `json:"sinceState"`
		MaxChanges int    `json:"maxChanges"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	page, err := a.store.GetChanges(ctx, DataTypeCalendarEvent, args.SinceState, args.MaxChanges)
	if errors.Is(err, store.ErrCannotCalculateChanges) {
		return nil, newMethodError("cannotCalculateChanges", "cannot calculate calendar event changes")
	}
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	return okInvocation("CalendarEvent/changes", callID, map[string]any{
		"accountId":      a.userID,
		"oldState":       page.OldState,
		"newState":       page.NewState,
		"hasMoreChanges": page.HasMoreChanges,
		"created":        page.Created,
		"updated":        page.Updated,
		"destroyed":      page.Destroyed,
	})
}

func (a *AccountService) handleCalendarEventQuery(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID      string                     `json:"accountId"`
		Filter         *store.CalendarEventFilter `json:"filter"`
		Sort           []store.Comparator         `json:"sort"`
		Position       int                        `json:"position"`
		Limit          *int                       `json:"limit"`
		CalculateTotal bool                       `json:"calculateTotal"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	res, err := a.store.QueryCalendarEvents(ctx, args.Filter, args.Sort, args.Position, args.Limit, args.CalculateTotal)
	if err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}

	payload := map[string]any{
		"accountId":           a.userID,
		"queryState":          res.QueryState,
		"canCalculateChanges": false,
		"position":            res.Position,
		"ids":                 res.IDs,
	}
	if res.Total != nil {
		payload["total"] = *res.Total
	}
	return okInvocation("CalendarEvent/query", callID, payload)
}

func (a *AccountService) handleCalendarEventSet(ctx context.Context, rawArgs json.RawMessage, callID string, createdIDs map[string]string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID              string                     `json:"accountId"`
		IfInState              string                     `json:"ifInState"`
		Create                 map[string]json.RawMessage `json:"create"`
		Update                 map[string]map[string]any  `json:"update"`
		Destroy                []string                   `json:"destroy"`
		SendSchedulingMessages bool                       `json:"sendSchedulingMessages"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}
	if args.SendSchedulingMessages {
		return nil, newMethodError("forbidden", "server-side calendar scheduling is not supported; retry with sendSchedulingMessages: false")
	}

	oldState, err := a.store.State(ctx, DataTypeCalendarEvent)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}
	if args.IfInState != "" && args.IfInState != oldState {
		return nil, newMethodError("stateMismatch", "CalendarEvent state changed")
	}
	if a.calClient == nil {
		return nil, newMethodError("serverFail", "calendar API client unavailable")
	}

	created := make(map[string]any)
	notCreated := make(map[string]SetError)
	updated := make(map[string]any)
	notUpdated := make(map[string]SetError)
	destroyed := make([]string, 0)
	notDestroyed := make(map[string]SetError)
	var lastState string

	// --- Create ---
	for clientID, rawEv := range args.Create {
		var evMap map[string]any
		if err := json.Unmarshal(rawEv, &evMap); err != nil {
			notCreated[clientID] = SetError{Type: "invalidProperties", Description: err.Error()}
			continue
		}

		calID, calErr := extractSingleCalendarID(evMap, createdIDs)
		if calErr != nil {
			notCreated[clientID] = *calErr
			continue
		}
		cal, found, err := a.store.GetCalendar(ctx, calID)
		if err != nil || !found {
			notCreated[clientID] = SetError{Type: "invalidProperties", Properties: []string{"calendarIds"}, Description: "calendar not found"}
			continue
		}
		if !calendarMayWrite(cal) {
			notCreated[clientID] = SetError{Type: "forbidden", Description: "calendar is read-only"}
			continue
		}

		uid := strings.TrimSpace(stringField(evMap, "uid"))
		if uid == "" {
			uid = generateProtonCalendarUID()
			evMap["uid"] = uid
		}

		overrideChildren, oErr := BuildOverrideChildEvents(evMap)
		if oErr != nil {
			notCreated[clientID] = SetError{Type: "invalidProperties", Properties: []string{"recurrenceOverrides"}, Description: oErr.Error()}
			continue
		}
		defaultOrg := cmp.Or(cal.Email, a.PrimaryEmail())
		var childValErr error
		for _, occKey := range sortedKeys(overrideChildren) {
			if _, err := JSCalendarToProtonParts(overrideChildren[occKey], defaultOrg); err != nil {
				childValErr = err
				break
			}
		}
		if childValErr != nil {
			notCreated[clientID] = SetError{Type: "invalidProperties", Properties: []string{"recurrenceOverrides"}, Description: childValErr.Error()}
			continue
		}

		createdEv, setErr := a.pushNewProtonEvent(ctx, cal, evMap)
		if setErr != nil {
			notCreated[clientID] = *setErr
			continue
		}

		rec, err := a.decodeAndStoreProtonEvent(ctx, cal, createdEv)
		if err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		if len(overrideChildren) > 0 {
			if setErr := a.syncRecurrenceOverrideChildren(ctx, cal, rec.UID, overrideChildren); setErr != nil {
				notCreated[clientID] = *setErr
				continue
			}
		}
		if st, sErr := a.store.State(ctx, DataTypeCalendarEvent); sErr == nil {
			lastState = st
		}

		createdIDs[clientID] = createdEv.ID
		created[clientID] = map[string]any{
			"id":  createdEv.ID,
			"uid": rec.UID,
		}
	}

	// --- Update ---
	for rawID, patch := range args.Update {
		id := resolveCreationID(rawID, createdIDs)
		rec, found, err := a.store.GetCalendarEvent(ctx, id)
		if err != nil {
			notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		if !found {
			notUpdated[rawID] = SetError{Type: "notFound", Description: "calendar event not found"}
			continue
		}

		cal, calFound, err := a.store.GetCalendar(ctx, rec.CalendarID)
		if err != nil || !calFound {
			notUpdated[rawID] = SetError{Type: "serverFail", Description: "owning calendar not found"}
			continue
		}

		var evMap map[string]any
		if err := json.Unmarshal([]byte(rec.EventJSON), &evMap); err != nil {
			notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		evMap["calendarIds"] = map[string]bool{rec.CalendarID: true}
		if rec.RecurrenceID == nil && rec.IsRecurring {
			if children, cErr := a.store.GetCalendarEventOverrides(ctx, rec.CalendarID, rec.UID); cErr == nil && len(children) > 0 {
				FoldOverridesIntoEvent(evMap, children)
			}
		}
		if err := ApplyJSONPatchObject(evMap, patch); err != nil {
			notUpdated[rawID] = SetError{Type: "invalidPatch", Description: err.Error()}
			continue
		}

		// Case 1: Personal-only patch (alerts / useDefaultAlerts / color) -> PUT /events/{id}/personal.
		if isPersonalOnlyCalendarPatch(patch) {
			if cal.CalType != ProtonCalTypePersonal {
				notUpdated[rawID] = SetError{Type: "forbidden", Description: "cannot customize alerts on non-personal calendar"}
				continue
			}
			var notifs *[]ProtonCalendarNotification
			if useDef, _ := evMap["useDefaultAlerts"].(bool); !useDef {
				converted := jscalAlertsToProtonNotifications(mapField(evMap, "alerts"))
				notifs = &converted
			}
			var colorPtr *string
			if c := stringField(evMap, "color"); c != "" {
				colorPtr = new(c)
			}
			updatedEv, err := a.calClient.UpdatePersonalEventPart(ctx, cal.ID, rec.ID, ProtonPersonalEventReq{
				Notifications: notifs,
				Color:         colorPtr,
			})
			if err != nil {
				notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}
			if updatedEv.ID == "" {
				updatedEv.ID = rec.ID
			}
			// Preserve existing encrypted blobs if response omitted them.
			if len(updatedEv.SharedEvents) == 0 {
				if fetched, fErr := a.calClient.GetCalendarEvent(ctx, cal.ID, rec.ID); fErr == nil {
					updatedEv = fetched
				}
			}
			if _, err := a.decodeAndStoreProtonEvent(ctx, cal, updatedEv); err != nil {
				notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}
			if st, sErr := a.store.State(ctx, DataTypeCalendarEvent); sErr == nil {
				lastState = st
			}
			updated[rawID] = nil
			continue
		}

		// Case 2: Attendee RSVP-only patch (participationStatus for self) -> PUT /events/{id}/attendees/{attendeeID}.
		if selfStatus, isRSVP := a.detectSelfRSVPPatch(patch, evMap); isRSVP {
			liveEv, err := a.calClient.GetCalendarEvent(ctx, cal.ID, rec.ID)
			if err != nil {
				notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}
			attendeeID := a.findSelfAttendeeID(liveEv)
			if attendeeID == "" {
				notUpdated[rawID] = SetError{Type: "forbidden", Description: "self attendee entry not found on event"}
				continue
			}
			updatedEv, err := a.calClient.UpdateAttendeePartstat(ctx, cal.ID, rec.ID, attendeeID, selfStatus, time.Now().Unix())
			if err != nil {
				notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}
			if len(updatedEv.SharedEvents) == 0 {
				if fetched, fErr := a.calClient.GetCalendarEvent(ctx, cal.ID, rec.ID); fErr == nil {
					updatedEv = fetched
				}
			}
			if _, err := a.decodeAndStoreProtonEvent(ctx, cal, updatedEv); err != nil {
				notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}
			if st, sErr := a.store.State(ctx, DataTypeCalendarEvent); sErr == nil {
				lastState = st
			}
			updated[rawID] = nil
			continue
		}

		// Case 3: Full event update (or move to another calendar).
		targetCalID, calErr := extractSingleCalendarID(evMap, createdIDs)
		if calErr != nil {
			notUpdated[rawID] = *calErr
			continue
		}
		targetCal, targetFound, err := a.store.GetCalendar(ctx, targetCalID)
		if err != nil || !targetFound {
			notUpdated[rawID] = SetError{Type: "invalidProperties", Properties: []string{"calendarIds"}, Description: "target calendar not found"}
			continue
		}
		if !calendarMayWrite(targetCal) || !calendarMayWrite(cal) {
			notUpdated[rawID] = SetError{Type: "forbidden", Description: "calendar is read-only"}
			continue
		}

		overrideChildren, oErr := BuildOverrideChildEvents(evMap)
		if oErr != nil {
			notUpdated[rawID] = SetError{Type: "invalidProperties", Properties: []string{"recurrenceOverrides"}, Description: oErr.Error()}
			continue
		}
		defaultOrg := cmp.Or(targetCal.Email, a.PrimaryEmail())
		var childValErr error
		for _, occKey := range sortedKeys(overrideChildren) {
			if _, err := JSCalendarToProtonParts(overrideChildren[occKey], defaultOrg); err != nil {
				childValErr = err
				break
			}
		}
		if childValErr != nil {
			notUpdated[rawID] = SetError{Type: "invalidProperties", Properties: []string{"recurrenceOverrides"}, Description: childValErr.Error()}
			continue
		}

		if targetCal.ID != cal.ID {
			// Move event (and any recurrence override children) between calendars.
			newEv, setErr := a.pushNewProtonEvent(ctx, targetCal, evMap)
			if setErr != nil {
				notUpdated[rawID] = *setErr
				continue
			}
			reasonMove := 1
			moveDelActions := []ProtonSyncEventAction{{ID: rec.ID, DeletionReason: &reasonMove}}
			var oldChildIDs []string
			if rec.RecurrenceID == nil {
				if oldChildren, cErr := a.store.GetCalendarEventOverrides(ctx, cal.ID, rec.UID); cErr == nil {
					for _, ch := range oldChildren {
						moveDelActions = append(moveDelActions, ProtonSyncEventAction{ID: ch.ID, DeletionReason: &reasonMove})
						oldChildIDs = append(oldChildIDs, ch.ID)
					}
				}
			}
			_, _ = a.calClient.SyncMultipleEvents(ctx, cal.ID, ProtonSyncMultipleEventsReq{
				MemberID: cal.MemberID,
				Events:   moveDelActions,
			})
			for _, chID := range oldChildIDs {
				_, _, _ = a.store.SoftDeleteCalendarEvent(ctx, chID)
			}
			_, _, _ = a.store.SoftDeleteCalendarEvent(ctx, rec.ID)
			storedNew, err := a.decodeAndStoreProtonEvent(ctx, targetCal, newEv)
			if err != nil {
				notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}
			if len(overrideChildren) > 0 {
				if setErr := a.syncRecurrenceOverrideChildren(ctx, targetCal, storedNew.UID, overrideChildren); setErr != nil {
					notUpdated[rawID] = *setErr
					continue
				}
			}
			if st, sErr := a.store.State(ctx, DataTypeCalendarEvent); sErr == nil {
				lastState = st
			}
			updated[rawID] = map[string]any{"id": newEv.ID}
			continue
		}

		updatedEv, setErr := a.pushUpdatedProtonEvent(ctx, cal, rec, evMap)
		if setErr != nil {
			notUpdated[rawID] = *setErr
			continue
		}
		storedUpdated, err := a.decodeAndStoreProtonEvent(ctx, cal, updatedEv)
		if err != nil {
			notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		if rec.RecurrenceID == nil {
			if setErr := a.syncRecurrenceOverrideChildren(ctx, cal, cmp.Or(storedUpdated.UID, rec.UID), overrideChildren); setErr != nil {
				notUpdated[rawID] = *setErr
				continue
			}
		}
		if st, sErr := a.store.State(ctx, DataTypeCalendarEvent); sErr == nil {
			lastState = st
		}
		updated[rawID] = nil
	}

	// --- Destroy ---
	type deleteTarget struct {
		rawID string
		id    string
	}
	byCalDelete := make(map[string][]deleteTarget)
	for _, rawID := range args.Destroy {
		id := resolveCreationID(rawID, createdIDs)
		rec, found, err := a.store.GetCalendarEvent(ctx, id)
		if err != nil {
			notDestroyed[rawID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		if !found {
			notDestroyed[rawID] = SetError{Type: "notFound", Description: "calendar event not found"}
			continue
		}
		cal, calFound, err := a.store.GetCalendar(ctx, rec.CalendarID)
		if err != nil || !calFound || !calendarMayWrite(cal) {
			notDestroyed[rawID] = SetError{Type: "forbidden", Description: "calendar is read-only"}
			continue
		}
		byCalDelete[cal.ID] = append(byCalDelete[cal.ID], deleteTarget{rawID: rawID, id: id})
	}

	type deleteActionMeta struct {
		rawID   string
		id      string
		isChild bool
	}
	for calID, targets := range byCalDelete {
		cal, ok, err := a.store.GetCalendar(ctx, calID)
		if err != nil || !ok {
			for _, t := range targets {
				notDestroyed[t.rawID] = SetError{Type: "serverFail", Description: "calendar missing"}
			}
			continue
		}
		reasonNormal := 0
		actions := make([]ProtonSyncEventAction, 0, len(targets))
		metas := make([]deleteActionMeta, 0, len(targets))
		for _, t := range targets {
			actions = append(actions, ProtonSyncEventAction{ID: t.id, DeletionReason: &reasonNormal})
			metas = append(metas, deleteActionMeta{rawID: t.rawID, id: t.id, isChild: false})
			if rec, found, _ := a.store.GetCalendarEvent(ctx, t.id); found && rec.RecurrenceID == nil && rec.IsRecurring {
				if children, err := a.store.GetCalendarEventOverrides(ctx, calID, rec.UID); err == nil {
					for _, ch := range children {
						actions = append(actions, ProtonSyncEventAction{ID: ch.ID, DeletionReason: &reasonNormal})
						metas = append(metas, deleteActionMeta{id: ch.ID, isChild: true})
					}
				}
			}
		}

		resps, err := a.calClient.SyncMultipleEvents(ctx, calID, ProtonSyncMultipleEventsReq{
			MemberID: cal.MemberID,
			Events:   actions,
		})
		if err != nil {
			for _, t := range targets {
				notDestroyed[t.rawID] = SetError{Type: "serverFail", Description: err.Error()}
			}
			continue
		}
		failedIdx := make(map[int]string)
		for _, r := range resps {
			if r.Response.Code != 0 && proton.Code(r.Response.Code) != proton.SuccessCode {
				failedIdx[r.Index] = r.Response.Error
			}
		}
		// Apply only confirmed successes, mapping each response index directly to its submitted action.
		for idx, meta := range metas {
			if !meta.isChild {
				continue
			}
			if _, failed := failedIdx[idx]; failed {
				continue
			}
			_, _, _ = a.store.SoftDeleteCalendarEvent(ctx, meta.id)
		}
		for idx, meta := range metas {
			if meta.isChild {
				continue
			}
			if errMsg, failed := failedIdx[idx]; failed {
				notDestroyed[meta.rawID] = SetError{Type: "serverFail", Description: errMsg}
				continue
			}
			if _, st, err := a.store.SoftDeleteCalendarEvent(ctx, meta.id); err == nil && st != "" {
				lastState = st
			}
			destroyed = append(destroyed, meta.id)
		}
	}

	newState, err := a.store.State(ctx, DataTypeCalendarEvent)
	if err != nil {
		newState = oldState
	}
	if lastState != "" {
		a.publishState(map[string]string{DataTypeCalendarEvent: lastState})
	}

	return okInvocation("CalendarEvent/set", callID, map[string]any{
		"accountId":    a.userID,
		"oldState":     oldState,
		"newState":     newState,
		"created":      created,
		"updated":      updated,
		"destroyed":    destroyed,
		"notCreated":   notCreated,
		"notUpdated":   notUpdated,
		"notDestroyed": notDestroyed,
	})
}

func extractSingleCalendarID(evMap map[string]any, createdIDs map[string]string) (string, *SetError) {
	calIDs := mapField(evMap, "calendarIds")
	if len(calIDs) == 0 {
		return "", &SetError{Type: "invalidProperties", Properties: []string{"calendarIds"}, Description: "calendarIds is required"}
	}
	var chosen string
	for k, v := range calIDs {
		if on, ok := v.(bool); ok && on {
			if chosen != "" {
				return "", &SetError{Type: "invalidProperties", Properties: []string{"calendarIds"}, Description: "Proton events belong to a single calendar"}
			}
			chosen = resolveCreationID(k, createdIDs)
		}
	}
	if chosen == "" {
		return "", &SetError{Type: "invalidProperties", Properties: []string{"calendarIds"}, Description: "at least one calendarId must be true"}
	}
	return chosen, nil
}

func isPersonalOnlyCalendarPatch(patch map[string]any) bool {
	if len(patch) == 0 {
		return false
	}
	for k := range patch {
		top, _, _ := strings.Cut(k, "/")
		switch top {
		case "alerts", "useDefaultAlerts", "color":
		default:
			return false
		}
	}
	return true
}

func (a *AccountService) detectSelfRSVPPatch(patch map[string]any, updatedEv map[string]any) (int, bool) {
	if len(patch) == 0 {
		return 0, false
	}
	a.identityMu.RLock()
	ownEmails := make(map[string]struct{}, len(a.identity.AddressesSorted))
	for _, addr := range a.identity.AddressesSorted {
		ownEmails[strings.ToLower(addr.Email)] = struct{}{}
	}
	a.identityMu.RUnlock()

	var targetStatus string
	participants := mapField(updatedEv, "participants")
	for k, v := range patch {
		parts := strings.Split(k, "/")
		if len(parts) != 3 || parts[0] != "participants" || parts[2] != "participationStatus" {
			return 0, false
		}
		pObj := asMap(participants[parts[1]])
		if pObj == nil {
			return 0, false
		}
		email := canonicalizeAttendeeEmail(stringField(pObj, "calendarAddress"))
		if _, isSelf := ownEmails[email]; !isSelf {
			return 0, false
		}
		s, ok := v.(string)
		if !ok {
			return 0, false
		}
		targetStatus = s
	}
	if targetStatus == "" {
		return 0, false
	}
	return jscalPartstatToProton(targetStatus), true
}

func (a *AccountService) findSelfAttendeeID(ev ProtonCalendarEvent) string {
	a.identityMu.RLock()
	ownEmails := make([]string, 0, len(a.identity.AddressesSorted))
	for _, addr := range a.identity.AddressesSorted {
		ownEmails = append(ownEmails, addr.Email)
	}
	a.identityMu.RUnlock()

	tokens := make(map[string]struct{}, len(ownEmails))
	for _, email := range ownEmails {
		tokens[protonAttendeeToken(ev.UID, email)] = struct{}{}
	}
	var list []ProtonCalendarAttendee
	if ev.AttendeesInfo != nil {
		list = ev.AttendeesInfo.Attendees
	} else {
		list = ev.Attendees
	}
	for _, att := range list {
		if _, ok := tokens[att.Token]; ok && att.ID != "" {
			return att.ID
		}
	}
	return ""
}

func (a *AccountService) syncRecurrenceOverrideChildren(
	ctx context.Context,
	cal store.CalendarRecord,
	masterUID string,
	desiredChildren map[string]map[string]any,
) *SetError {
	existing, err := a.store.GetCalendarEventOverrides(ctx, cal.ID, masterUID)
	if err != nil {
		return &SetError{Type: "serverFail", Description: err.Error()}
	}
	if len(existing) == 0 && len(desiredChildren) == 0 {
		return nil
	}

	existingByOcc := make(map[string]store.CalendarEventRecord, len(existing))
	for _, ch := range existing {
		if ch.RecurrenceIDLocal != "" {
			existingByOcc[ch.RecurrenceIDLocal] = ch
		}
	}

	// Create or update desired detached RECURRENCE-ID child events.
	for _, occKey := range sortedKeys(desiredChildren) {
		childMap := desiredChildren[occKey]
		if prev, ok := existingByOcc[occKey]; ok {
			updatedChild, setErr := a.pushUpdatedProtonEvent(ctx, cal, prev, childMap)
			if setErr != nil {
				return setErr
			}
			if _, err := a.decodeAndStoreProtonEvent(ctx, cal, updatedChild); err != nil {
				return &SetError{Type: "serverFail", Description: err.Error()}
			}
		} else {
			createdChild, setErr := a.pushNewProtonEvent(ctx, cal, childMap)
			if setErr != nil {
				return setErr
			}
			if _, err := a.decodeAndStoreProtonEvent(ctx, cal, createdChild); err != nil {
				return &SetError{Type: "serverFail", Description: err.Error()}
			}
		}
	}

	// Remove detached child events that are no longer in desiredChildren.
	var toDelete []store.CalendarEventRecord
	for _, occKey := range sortedKeys(existingByOcc) {
		if _, keep := desiredChildren[occKey]; !keep {
			toDelete = append(toDelete, existingByOcc[occKey])
		}
	}
	if len(toDelete) > 0 {
		reasonNormal := 0
		actions := make([]ProtonSyncEventAction, len(toDelete))
		for i, prev := range toDelete {
			actions[i] = ProtonSyncEventAction{ID: prev.ID, DeletionReason: &reasonNormal}
		}
		resps, err := a.calClient.SyncMultipleEvents(ctx, cal.ID, ProtonSyncMultipleEventsReq{
			MemberID: cal.MemberID,
			Events:   actions,
		})
		if err != nil {
			return &SetError{Type: "serverFail", Description: err.Error()}
		}
		failedIdx := make(map[int]string)
		for _, r := range resps {
			if r.Response.Code != 0 && proton.Code(r.Response.Code) != proton.SuccessCode {
				failedIdx[r.Index] = r.Response.Error
			}
		}
		for i, prev := range toDelete {
			if errMsg, failed := failedIdx[i]; failed {
				return &SetError{Type: "serverFail", Description: errMsg}
			}
			if _, _, err := a.store.SoftDeleteCalendarEvent(ctx, prev.ID); err != nil {
				return &SetError{Type: "serverFail", Description: err.Error()}
			}
		}
	}

	return nil
}

func (a *AccountService) pushNewProtonEvent(ctx context.Context, cal store.CalendarRecord, evMap map[string]any) (ProtonCalendarEvent, *SetError) {
	plainParts, err := JSCalendarToProtonParts(evMap, cmp.Or(cal.Email, a.PrimaryEmail()))
	if err != nil {
		return ProtonCalendarEvent{}, &SetError{Type: "invalidProperties", Description: err.Error()}
	}

	var syncData *ProtonSyncEventData
	if err := a.withCalendarKeys(ctx, cal, func(keys *UnlockedCalendarKeys) error {
		return a.withAddrKR(cal.AddressID, func(_, addrKR *crypto.KeyRing) error {
			var eErr error
			syncData, eErr = EncryptCalendarEventParts(plainParts, keys.AllKR, keys.PrimaryKR, addrKR, "", "", "", false)
			return eErr
		})
	}); err != nil {
		return ProtonCalendarEvent{}, &SetError{Type: "serverFail", Description: err.Error()}
	}

	resps, err := a.calClient.SyncMultipleEvents(ctx, cal.ID, ProtonSyncMultipleEventsReq{
		MemberID: cal.MemberID,
		Events:   []ProtonSyncEventAction{{Overwrite: 1, Event: syncData}},
	})
	if err != nil {
		return ProtonCalendarEvent{}, &SetError{Type: "serverFail", Description: err.Error()}
	}
	if len(resps) == 0 || resps[0].Response.Event == nil {
		desc := "Proton SyncMultipleEvents returned no event"
		if len(resps) > 0 && resps[0].Response.Error != "" {
			desc = resps[0].Response.Error
		}
		return ProtonCalendarEvent{}, &SetError{Type: "serverFail", Description: desc}
	}
	if resps[0].Response.Code != 0 && proton.Code(resps[0].Response.Code) != proton.SuccessCode {
		return ProtonCalendarEvent{}, &SetError{Type: "serverFail", Description: resps[0].Response.Error}
	}
	return *resps[0].Response.Event, nil
}

func (a *AccountService) pushUpdatedProtonEvent(
	ctx context.Context,
	cal store.CalendarRecord,
	existing store.CalendarEventRecord,
	evMap map[string]any,
) (ProtonCalendarEvent, *SetError) {
	plainParts, err := JSCalendarToProtonParts(evMap, cmp.Or(cal.Email, a.PrimaryEmail()))
	if err != nil {
		return ProtonCalendarEvent{}, &SetError{Type: "invalidProperties", Description: err.Error()}
	}

	var syncData *ProtonSyncEventData
	if err := a.withCalendarKeys(ctx, cal, func(keys *UnlockedCalendarKeys) error {
		return a.withAddrKR(cal.AddressID, func(_, addrKR *crypto.KeyRing) error {
			var eErr error
			syncData, eErr = EncryptCalendarEventParts(
				plainParts, keys.AllKR, keys.PrimaryKR, addrKR,
				existing.AddressKeyPacket, existing.SharedKeyPacket, existing.CalendarKeyPacket,
				true,
			)
			return eErr
		})
	}); err != nil {
		return ProtonCalendarEvent{}, &SetError{Type: "serverFail", Description: err.Error()}
	}

	resps, err := a.calClient.SyncMultipleEvents(ctx, cal.ID, ProtonSyncMultipleEventsReq{
		MemberID: cal.MemberID,
		Events:   []ProtonSyncEventAction{{ID: existing.ID, Event: syncData}},
	})
	if err != nil {
		return ProtonCalendarEvent{}, &SetError{Type: "serverFail", Description: err.Error()}
	}
	if len(resps) == 0 || resps[0].Response.Event == nil {
		desc := "Proton SyncMultipleEvents returned no updated event"
		if len(resps) > 0 && resps[0].Response.Error != "" {
			desc = resps[0].Response.Error
		}
		return ProtonCalendarEvent{}, &SetError{Type: "serverFail", Description: desc}
	}
	if resps[0].Response.Code != 0 && proton.Code(resps[0].Response.Code) != proton.SuccessCode {
		return ProtonCalendarEvent{}, &SetError{Type: "serverFail", Description: resps[0].Response.Error}
	}
	return *resps[0].Response.Event, nil
}

func generateProtonCalendarUID() string {
	var b [21]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:]) + "@proton.me"
}

// --- Calendar Sync, Key Cache & Per-Calendar Model Event Loop ---

// withCachedCalendarKeys invokes fn with the cached keyring (or nil if uncached) while holding
// calKeysMu.RLock so concurrent key refreshes or shutdown clearing cannot zero private key material mid-use.
func (a *AccountService) withCachedCalendarKeys(calID string, fn func(*UnlockedCalendarKeys) error) error {
	a.calKeysMu.RLock()
	defer a.calKeysMu.RUnlock()
	return fn(a.calKeys[calID])
}

// withCalendarKeys ensures calendar keys are unlocked and cached, then invokes fn while holding calKeysMu.RLock.
func (a *AccountService) withCalendarKeys(ctx context.Context, cal store.CalendarRecord, fn func(*UnlockedCalendarKeys) error) error {
	a.calKeysMu.RLock()
	if cached := a.calKeys[cal.ID]; cached != nil {
		err := fn(cached)
		a.calKeysMu.RUnlock()
		return err
	}
	a.calKeysMu.RUnlock()

	bootstrap, err := a.calClient.BootstrapCalendar(ctx, cal.ID)
	if err != nil {
		return fmt.Errorf("unlock calendar keys: %w", err)
	}
	member := a.pickOwnMember(bootstrap.Members, cal.MemberID)
	a.identityMu.RLock()
	idState := a.identity.Clone()
	a.identityMu.RUnlock()

	keys, err := UnlockCalendarKeyRing(bootstrap, member, idState, a.keyPassProvider.KeyPass())
	if err != nil {
		return fmt.Errorf("unlock calendar keys: %w", err)
	}

	a.calKeysMu.Lock()
	if existing := a.calKeys[cal.ID]; existing != nil {
		// Another goroutine unlocked and cached keys first; discard ours and use the cached copy.
		keys.ClearPrivateParams()
	} else {
		a.calKeys[cal.ID] = keys
	}
	a.calKeysMu.Unlock()

	a.calKeysMu.RLock()
	defer a.calKeysMu.RUnlock()
	cached := a.calKeys[cal.ID]
	if cached == nil {
		return errors.New("calendar keys invalidated concurrently")
	}
	return fn(cached)
}

func (a *AccountService) setCachedCalendarKeys(calID string, keys *UnlockedCalendarKeys) {
	a.calKeysMu.Lock()
	if prev := a.calKeys[calID]; prev != nil {
		prev.ClearPrivateParams()
	}
	a.calKeys[calID] = keys
	a.calKeysMu.Unlock()
}

func (a *AccountService) dropCalendarKeys(calID string) {
	a.calKeysMu.Lock()
	if prev := a.calKeys[calID]; prev != nil {
		prev.ClearPrivateParams()
	}
	delete(a.calKeys, calID)
	a.calKeysMu.Unlock()
}

func (a *AccountService) clearAllCalendarKeys() {
	a.calKeysMu.Lock()
	for id, k := range a.calKeys {
		k.ClearPrivateParams()
		delete(a.calKeys, id)
	}
	a.calKeysMu.Unlock()
}

func (a *AccountService) pickOwnMember(members []ProtonCalendarMember, hintMemberID string) ProtonCalendarMember {
	if hintMemberID != "" {
		for _, m := range members {
			if m.ID == hintMemberID {
				return m
			}
		}
	}
	a.identityMu.RLock()
	idState := a.identity.Clone()
	a.identityMu.RUnlock()

	for _, m := range members {
		if m.AddressID != "" {
			if _, ok := idState.GetAddrByID(m.AddressID); ok {
				return m
			}
		}
		if m.Email != "" {
			if _, err := idState.GetAddr(m.Email); err == nil {
				return m
			}
		}
	}
	if len(members) > 0 {
		return members[0]
	}
	return ProtonCalendarMember{}
}

func (a *AccountService) buildCalendarRecord(ctx context.Context, pCal ProtonCalendar, defaultCalID, primaryTZ string) store.CalendarRecord {
	var (
		member        ProtonCalendarMember
		timedJSON     = "null"
		allDayJSON    = "null"
	)

	if len(pCal.Members) > 0 {
		member = a.pickOwnMember(pCal.Members, "")
	}

	if bootstrap, err := a.calClient.BootstrapCalendar(ctx, pCal.ID); err == nil {
		if len(bootstrap.Members) > 0 {
			member = a.pickOwnMember(bootstrap.Members, member.ID)
		}
		if len(bootstrap.CalendarSettings.DefaultPartDayNotifications) > 0 {
			if b, err := json.Marshal(protonNotificationsToJSCalAlerts(bootstrap.CalendarSettings.DefaultPartDayNotifications)); err == nil {
				timedJSON = string(b)
			}
		}
		if len(bootstrap.CalendarSettings.DefaultFullDayNotifications) > 0 {
			if b, err := json.Marshal(protonNotificationsToJSCalAlerts(bootstrap.CalendarSettings.DefaultFullDayNotifications)); err == nil {
				allDayJSON = string(b)
			}
		}
		// Unlock and cache calendar keys if present.
		if len(bootstrap.Keys) > 0 && len(bootstrap.Passphrase.MemberPassphrases) > 0 {
			a.identityMu.RLock()
			idState := a.identity.Clone()
			a.identityMu.RUnlock()
			if keys, kErr := UnlockCalendarKeyRing(bootstrap, member, idState, a.keyPassProvider.KeyPass()); kErr == nil {
				a.setCachedCalendarKeys(pCal.ID, keys)
			} else {
				a.log.WithError(kErr).WithField("calendarID", pCal.ID).Debug("Calendar key unlock skipped (may be cleartext/subscribed)")
			}
		}
	}

	display := true
	if member.ID != "" {
		display = member.Display != 0
	} else if pCal.Display == 0 && pCal.Name != "" {
		display = false
	}

	return store.CalendarRecord{
		ID:                     pCal.ID,
		MemberID:               member.ID,
		AddressID:              member.AddressID,
		Email:                  member.Email,
		Name:                   cmp.Or(member.Name, pCal.Name, "Calendar"),
		Description:            cmp.Or(member.Description, pCal.Description),
		Color:                  cmp.Or(member.Color, pCal.Color),
		CalType:                pCal.Type,
		Flags:                  cmp.Or(member.Flags, pCal.Flags),
		Permissions:            member.Permissions,
		Display:                display,
		Priority:               member.Priority,
		IsDefault:              defaultCalID != "" && pCal.ID == defaultCalID,
		TimeZone:               primaryTZ,
		DefaultAlertsTimedJSON: timedJSON,
		DefaultAlertsAllDay:    allDayJSON,
	}
}

func (a *AccountService) decodeAndStoreProtonEvent(ctx context.Context, cal store.CalendarRecord, ev ProtonCalendarEvent) (store.CalendarEventRecord, error) {
	return a.decodeAndStoreProtonEventWithAddrKRs(ctx, cal, ev, nil)
}

// decodeAndStoreProtonEventWithAddrKRs decrypts and stores a Proton calendar event.
// Address private keyrings are ONLY unlocked when ev.AddressKeyPacket is non-empty;
// if addrKRCache is non-nil (e.g. across a full calendar sync), unlocked address keyrings
// are reused across events in the batch instead of re-unlocking per event.
func (a *AccountService) decodeAndStoreProtonEventWithAddrKRs(
	ctx context.Context,
	cal store.CalendarRecord,
	ev ProtonCalendarEvent,
	addrKRCache map[string]*crypto.KeyRing,
) (store.CalendarEventRecord, error) {
	var (
		sharedParts   []string
		calParts      []string
		attendeeParts []string
	)
	needsAddrKey := ev.AddressKeyPacket != nil && *ev.AddressKeyPacket != ""
	addrID := cal.AddressID
	if ev.AddressID != nil && *ev.AddressID != "" {
		addrID = *ev.AddressID
	}

	decErr := a.withCachedCalendarKeys(cal.ID, func(keys *UnlockedCalendarKeys) error {
		var calKR *crypto.KeyRing
		if keys != nil {
			calKR = keys.AllKR
		}
		if !needsAddrKey {
			var err error
			sharedParts, calParts, attendeeParts, err = DecryptCalendarEventParts(ev, calKR, nil)
			return err
		}
		if addrKRCache != nil {
			if cachedKR, ok := addrKRCache[addrID]; ok {
				var err error
				sharedParts, calParts, attendeeParts, err = DecryptCalendarEventParts(ev, calKR, cachedKR)
				if err != nil {
					sharedParts, calParts, attendeeParts, err = DecryptCalendarEventParts(ev, calKR, nil)
				}
				return err
			}
			if unlockedKR, uErr := a.unlockAddrKR(addrID); uErr == nil {
				addrKRCache[addrID] = unlockedKR
				var err error
				sharedParts, calParts, attendeeParts, err = DecryptCalendarEventParts(ev, calKR, unlockedKR)
				if err != nil {
					sharedParts, calParts, attendeeParts, err = DecryptCalendarEventParts(ev, calKR, nil)
				}
				return err
			}
			var err error
			sharedParts, calParts, attendeeParts, err = DecryptCalendarEventParts(ev, calKR, nil)
			return err
		}
		err := a.withAddrKR(addrID, func(_, addrKR *crypto.KeyRing) error {
			var dErr error
			sharedParts, calParts, attendeeParts, dErr = DecryptCalendarEventParts(ev, calKR, addrKR)
			return dErr
		})
		if err != nil {
			// Retry without addrKR if it's a cleartext subscribed/holiday event.
			sharedParts, calParts, attendeeParts, err = DecryptCalendarEventParts(ev, calKR, nil)
		}
		return err
	})
	if decErr != nil {
		return store.CalendarEventRecord{}, decErr
	}

	rec, err := DecodeProtonCalendarEvent(ev, sharedParts, calParts, attendeeParts)
	if err != nil {
		return store.CalendarEventRecord{}, err
	}
	if _, _, err := a.store.UpsertCalendarEvent(ctx, rec); err != nil {
		return store.CalendarEventRecord{}, err
	}
	return rec, nil
}

func (a *AccountService) unlockAddrKR(addressID string) (*crypto.KeyRing, error) {
	a.identityMu.RLock()
	idState := a.identity.Clone()
	a.identityMu.RUnlock()

	addr, ok := idState.GetAddrByID(addressID)
	if !ok {
		var err error
		addr, err = idState.GetPrimaryAddr()
		if err != nil {
			return nil, err
		}
	}
	userKR, err := idState.User.Keys.Unlock(a.keyPassProvider.KeyPass(), nil)
	if err != nil {
		return nil, err
	}
	defer userKR.ClearPrivateParams()

	return addr.Keys.Unlock(nil, userKR)
}

func (a *AccountService) syncCalendars(ctx context.Context) error {
	if a.calClient == nil {
		return nil
	}

	pCals, err := a.calClient.GetCalendars(ctx)
	if err != nil {
		return fmt.Errorf("fetch proton calendars: %w", err)
	}

	var defaultCalID, primaryTZ string
	if settings, sErr := a.calClient.GetUserSettings(ctx); sErr == nil {
		if settings.DefaultCalendarID != nil {
			defaultCalID = *settings.DefaultCalendarID
		}
		primaryTZ = settings.PrimaryTimezone
	}

	liveCalIDs := make(map[string]struct{}, len(pCals))
	changedTypes := make(map[string]string)

	for _, pCal := range pCals {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		liveCalIDs[pCal.ID] = struct{}{}
		existingCal, hadExisting, _ := a.store.GetCalendar(ctx, pCal.ID)
		rec := a.buildCalendarRecord(ctx, pCal, defaultCalID, primaryTZ)
		if hadExisting && existingCal.ModelEventID != "" {
			rec.ModelEventID = existingCal.ModelEventID
		}
		if changed, st, err := a.store.UpsertCalendar(ctx, rec); err == nil && changed {
			changedTypes[DataTypeCalendar] = st
		}

		// On restart when a calendar already has a persisted model_event_id, apply delta
		// model events instead of re-listing and re-decrypting all historical events.
		// pollCalendarModelEvents automatically falls back to syncSingleCalendarEvents if
		// Proton signals Refresh != 0.
		if rec.ModelEventID != "" {
			a.pollCalendarModelEvents(ctx, rec, changedTypes)
		} else if err := a.syncSingleCalendarEvents(ctx, rec, changedTypes); err != nil && ctx.Err() == nil {
			a.log.WithError(err).WithField("calendarID", rec.ID).Debug("Failed to sync events for calendar")
		}
	}

	if recCT, err := a.store.ReconcileCalendarIDs(ctx, liveCalIDs); err == nil {
		maps.Copy(changedTypes, recCT)
	}

	if len(changedTypes) > 0 {
		a.publishState(changedTypes)
	}

	a.log.WithField("calendars", len(pCals)).Info("JMAP calendars sync complete")
	return nil
}

func isProtonNotFoundError(err error) bool {
	if apiErr, ok := errors.AsType[*proton.APIError](err); ok {
		return apiErr.Status == http.StatusNotFound || apiErr.Code == 2501
	}
	return false
}

func (a *AccountService) syncSingleCalendarEvents(ctx context.Context, cal store.CalendarRecord, changedTypes map[string]string) error {
	// Ensure personal calendar keys are unlocked before decrypting events (e.g. after a transient bootstrap failure).
	if cal.CalType == ProtonCalTypePersonal {
		_ = a.withCalendarKeys(ctx, cal, func(_ *UnlockedCalendarKeys) error { return nil })
	}

	// Capture latest model event ID BEFORE listing so changes arriving during initial listing are picked up on next poll.
	latestModelID, modelErr := a.calClient.GetLatestModelEventID(ctx, cal.ID)

	events, err := a.calClient.ListCalendarEvents(ctx, cal.ID)
	if err != nil {
		return err
	}

	addrKRCache := make(map[string]*crypto.KeyRing)
	defer func() {
		for _, kr := range addrKRCache {
			kr.ClearPrivateParams()
		}
	}()

	liveEventIDs := make(map[string]struct{}, len(events))
	var firstApplyErr error
	for _, ev := range events {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		liveEventIDs[ev.ID] = struct{}{}
		if _, err := a.decodeAndStoreProtonEventWithAddrKRs(ctx, cal, ev, addrKRCache); err != nil {
			a.log.WithError(err).WithFields(map[string]any{
				"calendarID": cal.ID,
				"eventID":    ev.ID,
			}).Debug("Failed to decode or store calendar event during sync")
			if firstApplyErr == nil {
				firstApplyErr = err
			}
			continue
		}
	}

	changed, st, err := a.store.ReconcileCalendarEventIDs(ctx, cal.ID, liveEventIDs)
	if err != nil {
		return err
	}
	if changed {
		changedTypes[DataTypeCalendarEvent] = st
	}
	if st, err := a.store.State(ctx, DataTypeCalendarEvent); err == nil && len(events) > 0 {
		changedTypes[DataTypeCalendarEvent] = st
	}

	if firstApplyErr != nil {
		// Do not advance the model event cursor until the snapshot applies cleanly.
		return firstApplyErr
	}
	if modelErr != nil {
		return modelErr
	}
	if latestModelID != "" {
		if err := a.store.SetCalendarModelEventID(ctx, cal.ID, latestModelID); err != nil {
			return err
		}
	}
	return nil
}

func (a *AccountService) runCalendarEventLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-a.metaReady:
	}

	ticker := time.NewTicker(calendarPollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-a.calSyncWake:
			if err := a.syncCalendars(ctx); err != nil && ctx.Err() == nil {
				a.log.WithError(err).Debug("Triggered JMAP calendar sync failed")
			}
		case <-ticker.C:
			a.pollAllCalendarModelEvents(ctx)
		}
	}
}

func (a *AccountService) wakeCalendarSync() {
	select {
	case a.calSyncWake <- struct{}{}:
	default:
	}
}

func (a *AccountService) pollAllCalendarModelEvents(ctx context.Context) {
	if a.calClient == nil || a.store == nil {
		return
	}
	cals, _, _, err := a.store.GetCalendars(ctx, nil)
	if err != nil {
		return
	}

	changedTypes := make(map[string]string)
	for _, cal := range cals {
		if ctx.Err() != nil {
			return
		}
		if cal.ModelEventID == "" {
			// Initial event snapshot has not succeeded yet; retry full calendar listing instead of jumping to latest cursor.
			if err := a.syncSingleCalendarEvents(ctx, cal, changedTypes); err != nil && ctx.Err() == nil {
				a.log.WithError(err).WithField("calendarID", cal.ID).Debug("Retrying initial calendar snapshot failed")
			}
			continue
		}
		a.pollCalendarModelEvents(ctx, cal, changedTypes)
	}

	if len(changedTypes) > 0 {
		a.publishState(changedTypes)
	}
}

func (a *AccountService) pollCalendarModelEvents(ctx context.Context, cal store.CalendarRecord, changedTypes map[string]string) {
	cursor := cal.ModelEventID
	for range 20 {
		if ctx.Err() != nil {
			return
		}
		resp, err := a.calClient.GetModelEvents(ctx, cal.ID, cursor)
		if err != nil {
			return
		}
		if resp.Refresh != 0 {
			_ = a.syncSingleCalendarEvents(ctx, cal, changedTypes)
			return
		}

		for _, ev := range resp.CalendarEvents {
			switch proton.EventAction(ev.Action) {
			case proton.EventDelete:
				changed, st, err := a.store.SoftDeleteCalendarEvent(ctx, ev.ID)
				if err != nil {
					a.log.WithError(err).WithFields(map[string]any{"calendarID": cal.ID, "eventID": ev.ID}).Debug("Failed to delete calendar event; keeping poll cursor")
					return
				}
				if changed {
					changedTypes[DataTypeCalendarEvent] = st
				}
			case proton.EventCreate, proton.EventUpdate, proton.EventUpdateFlags:
				fullEv, fErr := a.calClient.GetCalendarEvent(ctx, cal.ID, ev.ID)
				if fErr != nil {
					if isProtonNotFoundError(fErr) {
						if changed, st, delErr := a.store.SoftDeleteCalendarEvent(ctx, ev.ID); delErr == nil && changed {
							changedTypes[DataTypeCalendarEvent] = st
						}
						continue
					}
					a.log.WithError(fErr).WithFields(map[string]any{"calendarID": cal.ID, "eventID": ev.ID}).Debug("Failed to fetch calendar event; keeping poll cursor")
					return
				}
				if cal.CalType == ProtonCalTypePersonal {
					_ = a.withCalendarKeys(ctx, cal, func(_ *UnlockedCalendarKeys) error { return nil })
				}
				if _, dErr := a.decodeAndStoreProtonEvent(ctx, cal, fullEv); dErr != nil {
					a.log.WithError(dErr).WithFields(map[string]any{"calendarID": cal.ID, "eventID": ev.ID}).Debug("Failed to decode/store calendar event; keeping poll cursor")
					return
				}
				if st, sErr := a.store.State(ctx, DataTypeCalendarEvent); sErr == nil {
					changedTypes[DataTypeCalendarEvent] = st
				}
			}
		}

		for _, sEv := range resp.CalendarSettings {
			if sEv.CalendarSettings != nil {
				if len(sEv.CalendarSettings.DefaultPartDayNotifications) > 0 {
					if b, err := json.Marshal(protonNotificationsToJSCalAlerts(sEv.CalendarSettings.DefaultPartDayNotifications)); err == nil {
						cal.DefaultAlertsTimedJSON = string(b)
					}
				}
				if len(sEv.CalendarSettings.DefaultFullDayNotifications) > 0 {
					if b, err := json.Marshal(protonNotificationsToJSCalAlerts(sEv.CalendarSettings.DefaultFullDayNotifications)); err == nil {
						cal.DefaultAlertsAllDay = string(b)
					}
				}
				changed, st, err := a.store.UpsertCalendar(ctx, cal)
				if err != nil {
					a.log.WithError(err).WithField("calendarID", cal.ID).Debug("Failed to store calendar settings; keeping poll cursor")
					return
				}
				if changed {
					changedTypes[DataTypeCalendar] = st
				}
			}
		}

		for _, mEv := range resp.CalendarMembers {
			if mEv.Member != nil && mEv.Member.ID == cal.MemberID {
				cal.Name = cmp.Or(mEv.Member.Name, cal.Name)
				cal.Description = mEv.Member.Description
				cal.Color = cmp.Or(mEv.Member.Color, cal.Color)
				cal.Display = mEv.Member.Display != 0
				cal.Permissions = mEv.Member.Permissions
				cal.Priority = mEv.Member.Priority
				changed, st, err := a.store.UpsertCalendar(ctx, cal)
				if err != nil {
					a.log.WithError(err).WithField("calendarID", cal.ID).Debug("Failed to store calendar member update; keeping poll cursor")
					return
				}
				if changed {
					changedTypes[DataTypeCalendar] = st
				}
			}
		}

		// All changes in this page succeeded; safe to advance the cursor.
		if resp.CalendarModelEventID != "" && resp.CalendarModelEventID != cursor {
			cursor = resp.CalendarModelEventID
			if err := a.store.SetCalendarModelEventID(ctx, cal.ID, cursor); err != nil {
				a.log.WithError(err).WithField("calendarID", cal.ID).Debug("Failed to persist calendar poll cursor")
				return
			}
		}
		if resp.More == 0 {
			break
		}
	}
}
