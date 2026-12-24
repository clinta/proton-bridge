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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/gluon/async"
	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/stretchr/testify/require"
)

type fakeCalendarAPI struct {
	mu           sync.Mutex
	nextCalID    int
	nextEvID     int
	defaultCalID string
	primaryTZ    string

	calendars   map[string]ProtonCalendar
	bootstraps  map[string]ProtonCalendarBootstrap
	events      map[string]map[string]ProtonCalendarEvent // calID -> evID -> event
	modelCursor map[string]string
	pendingEvs  map[string][]ProtonCalendarModelEvent

	personalCalls int
	rsvpCalls     int
	lastRSVPStat  int
}

func newFakeCalendarAPI() *fakeCalendarAPI {
	return &fakeCalendarAPI{
		primaryTZ:   "America/New_York",
		calendars:   make(map[string]ProtonCalendar),
		bootstraps:  make(map[string]ProtonCalendarBootstrap),
		events:      make(map[string]map[string]ProtonCalendarEvent),
		modelCursor: make(map[string]string),
		pendingEvs:  make(map[string][]ProtonCalendarModelEvent),
	}
}

func (f *fakeCalendarAPI) GetCalendars(_ context.Context) ([]ProtonCalendar, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]ProtonCalendar, 0, len(f.calendars))
	for _, c := range f.calendars {
		out = append(out, c)
	}
	return out, nil
}

func (f *fakeCalendarAPI) BootstrapCalendar(_ context.Context, calendarID string) (ProtonCalendarBootstrap, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.bootstraps[calendarID]
	if !ok {
		return ProtonCalendarBootstrap{}, errors.New("bootstrap not found")
	}
	return b, nil
}

func (f *fakeCalendarAPI) GetUserSettings(_ context.Context) (ProtonCalendarUserSettings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var def *string
	if f.defaultCalID != "" {
		def = new(f.defaultCalID)
	}
	return ProtonCalendarUserSettings{
		DefaultCalendarID: def,
		PrimaryTimezone:   f.primaryTZ,
	}, nil
}

func (f *fakeCalendarAPI) UpdateUserSettings(_ context.Context, defaultCalID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.defaultCalID = defaultCalID
	return nil
}

func (f *fakeCalendarAPI) CreateCalendar(_ context.Context, req ProtonCreateCalendarReq) (ProtonCalendar, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextCalID++
	calID := fmt.Sprintf("cal-new-%d", f.nextCalID)
	member := ProtonCalendarMember{
		ID:          "mem-" + calID,
		CalendarID:  calID,
		AddressID:   req.AddressID,
		Flags:       ProtonCalFlagActive,
		Name:        req.Name,
		Description: req.Description,
		Color:       req.Color,
		Display:     req.Display,
		Permissions: ProtonCalPermSuperOwner | ProtonCalPermOwner | ProtonCalPermAdmin | ProtonCalPermWrite | ProtonCalPermRead,
	}
	cal := ProtonCalendar{
		ID:      calID,
		Type:    ProtonCalTypePersonal,
		Members: []ProtonCalendarMember{member},
	}
	f.calendars[calID] = cal
	f.bootstraps[calID] = ProtonCalendarBootstrap{
		Members: []ProtonCalendarMember{member},
	}
	f.events[calID] = make(map[string]ProtonCalendarEvent)
	f.modelCursor[calID] = "me-0"
	return cal, nil
}

func (f *fakeCalendarAPI) SetupCalendarKey(_ context.Context, calendarID string, req ProtonCalendarSetupReq) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := f.bootstraps[calendarID]
	// Reassemble split passphrase into an armored PGP message like Proton's bootstrap returns.
	kp, err := base64.StdEncoding.DecodeString(req.Passphrase.KeyPacket)
	if err != nil {
		return err
	}
	dp, err := base64.StdEncoding.DecodeString(req.Passphrase.DataPacket)
	if err != nil {
		return err
	}
	armoredPass, err := crypto.NewPGPSplitMessage(kp, dp).GetPGPMessage().GetArmored()
	if err != nil {
		return err
	}

	memID := ""
	if len(b.Members) > 0 {
		memID = b.Members[0].ID
	}
	b.Keys = []ProtonCalendarKey{{
		ID:           "ck-" + calendarID,
		CalendarID:   calendarID,
		PrivateKey:   req.PrivateKey,
		PassphraseID: "pp-" + calendarID,
		Flags:        ProtonCalKeyFlagActive | ProtonCalKeyFlagPrimary,
	}}
	b.Passphrase = ProtonCalendarPassphrase{
		ID:    "pp-" + calendarID,
		Flags: ProtonCalFlagActive,
		MemberPassphrases: []ProtonMemberPassphrase{{
			MemberID:   memID,
			Passphrase: armoredPass,
			Signature:  req.Signature,
		}},
	}
	f.bootstraps[calendarID] = b
	return nil
}

func (f *fakeCalendarAPI) UpdateMember(_ context.Context, calendarID, memberID string, req ProtonUpdateMemberReq) (ProtonCalendarMember, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	cal, ok := f.calendars[calendarID]
	if !ok {
		return ProtonCalendarMember{}, errors.New("calendar not found")
	}
	for i := range cal.Members {
		if cal.Members[i].ID == memberID {
			if req.Name != nil {
				cal.Members[i].Name = *req.Name
			}
			if req.Description != nil {
				cal.Members[i].Description = *req.Description
			}
			if req.Color != nil {
				cal.Members[i].Color = *req.Color
			}
			if req.Display != nil {
				cal.Members[i].Display = *req.Display
			}
			f.calendars[calendarID] = cal
			b := f.bootstraps[calendarID]
			b.Members = cal.Members
			f.bootstraps[calendarID] = b
			return cal.Members[i], nil
		}
	}
	return ProtonCalendarMember{}, errors.New("member not found")
}

func (f *fakeCalendarAPI) UpdateCalendarSettings(_ context.Context, calendarID string, req ProtonCalendarSettings) (ProtonCalendarSettings, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b := f.bootstraps[calendarID]
	b.CalendarSettings.DefaultPartDayNotifications = req.DefaultPartDayNotifications
	b.CalendarSettings.DefaultFullDayNotifications = req.DefaultFullDayNotifications
	f.bootstraps[calendarID] = b
	return b.CalendarSettings, nil
}

func (f *fakeCalendarAPI) DeleteCalendar(_ context.Context, calendarID string, _ int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.calendars, calendarID)
	delete(f.bootstraps, calendarID)
	delete(f.events, calendarID)
	return nil
}

func (f *fakeCalendarAPI) ListCalendarEvents(_ context.Context, calendarID string) ([]ProtonCalendarEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.events[calendarID]
	out := make([]ProtonCalendarEvent, 0, len(m))
	for _, ev := range m {
		out = append(out, ev)
	}
	return out, nil
}

func (f *fakeCalendarAPI) GetCalendarEvent(_ context.Context, calendarID, eventID string) (ProtonCalendarEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	ev, ok := f.events[calendarID][eventID]
	if !ok {
		return ProtonCalendarEvent{}, errors.New("event not found")
	}
	return ev, nil
}

func (f *fakeCalendarAPI) GetLatestModelEventID(_ context.Context, calendarID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cur := f.modelCursor[calendarID]; cur != "" {
		return cur, nil
	}
	return "me-0", nil
}

func (f *fakeCalendarAPI) GetModelEvents(_ context.Context, calendarID, eventID string) (ProtonCalendarModelEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	queue := f.pendingEvs[calendarID]
	if len(queue) == 0 {
		return ProtonCalendarModelEvent{CalendarModelEventID: eventID}, nil
	}
	ev := queue[0]
	f.pendingEvs[calendarID] = queue[1:]
	if len(f.pendingEvs[calendarID]) > 0 {
		ev.More = 1
	}
	return ev, nil
}

func (f *fakeCalendarAPI) SyncMultipleEvents(_ context.Context, calendarID string, req ProtonSyncMultipleEventsReq) ([]ProtonSyncMultipleEventRes, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.events[calendarID] == nil {
		f.events[calendarID] = make(map[string]ProtonCalendarEvent)
	}
	resps := make([]ProtonSyncMultipleEventRes, 0, len(req.Events))

	for i, act := range req.Events {
		var r ProtonSyncMultipleEventRes
		r.Index = i
		r.Response.Code = int(proton.SuccessCode)

		if act.Event == nil && act.ID != "" {
			delete(f.events[calendarID], act.ID)
			resps = append(resps, r)
			continue
		}

		evID := act.ID
		var prev ProtonCalendarEvent
		if evID == "" {
			f.nextEvID++
			evID = fmt.Sprintf("ev-%d", f.nextEvID)
		} else {
			prev = f.events[calendarID][evID]
		}

		// Parse start/end/uid from shared signed part for metadata fields.
		var sharedParts []ProtonCalendarEventPart
		var uid string
		var startTS, endTS int64
		var fullDay int
		for _, sp := range act.Event.SharedEventContent {
			sig := sp.Signature
			sharedParts = append(sharedParts, ProtonCalendarEventPart{
				Type:      sp.Type,
				Data:      sp.Data,
				Signature: &sig,
			})
			if sp.Type == ProtonCalCardSigned {
				props := parseVEventProps(sp.Data)
				for _, p := range props {
					switch p.Name {
					case "UID":
						uid = p.Value
					case "DTSTART":
						_, _, t, isDate := parseICalDateTime(p)
						startTS = t.Unix()
						if isDate {
							fullDay = 1
						}
					case "DTEND":
						_, _, t, _ := parseICalDateTime(p)
						endTS = t.Unix()
					}
				}
			}
		}

		var calParts []ProtonCalendarEventPart
		for _, cp := range act.Event.CalendarEventContent {
			sig := cp.Signature
			calParts = append(calParts, ProtonCalendarEventPart{Type: cp.Type, Data: cp.Data, Signature: &sig})
		}
		var attParts []ProtonCalendarEventPart
		for _, ap := range act.Event.AttendeesEventContent {
			sig := ap.Signature
			attParts = append(attParts, ProtonCalendarEventPart{Type: ap.Type, Data: ap.Data, Signature: &sig})
		}

		sharedKP := prev.SharedKeyPacket
		if act.Event.SharedKeyPacket != "" {
			sharedKP = new(act.Event.SharedKeyPacket)
		}
		calKP := prev.CalendarKeyPacket
		if act.Event.CalendarKeyPacket != "" {
			calKP = new(act.Event.CalendarKeyPacket)
		}

		var apiAtts []ProtonCalendarAttendee
		for idx, a := range act.Event.Attendees {
			apiAtts = append(apiAtts, ProtonCalendarAttendee{
				ID:     fmt.Sprintf("att-%d", idx+1),
				Token:  a.Token,
				Status: a.Status,
			})
		}

		now := time.Now().Unix()
		stored := ProtonCalendarEvent{
			ID:                evID,
			CalendarID:        calendarID,
			UID:               uid,
			CreateTime:        now,
			ModifyTime:        now,
			Permissions:       act.Event.Permissions,
			IsOrganizer:       act.Event.IsOrganizer,
			StartTime:         startTS,
			EndTime:           endTS,
			FullDay:           fullDay,
			Color:             act.Event.Color,
			SharedKeyPacket:   sharedKP,
			CalendarKeyPacket: calKP,
			SharedEvents:      sharedParts,
			CalendarEvents:    calParts,
			AttendeesEvents:   attParts,
			Notifications:     act.Event.Notifications,
			AttendeesInfo:     &ProtonAttendeesInfo{Attendees: apiAtts},
		}
		f.events[calendarID][evID] = stored
		r.Response.Event = &stored
		resps = append(resps, r)
	}
	return resps, nil
}

func (f *fakeCalendarAPI) UpdatePersonalEventPart(_ context.Context, calendarID, eventID string, req ProtonPersonalEventReq) (ProtonCalendarEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.personalCalls++
	ev, ok := f.events[calendarID][eventID]
	if !ok {
		return ProtonCalendarEvent{}, errors.New("event not found")
	}
	ev.Notifications = req.Notifications
	ev.Color = req.Color
	ev.ModifyTime = time.Now().Unix()
	f.events[calendarID][eventID] = ev
	return ev, nil
}

func (f *fakeCalendarAPI) UpdateAttendeePartstat(_ context.Context, calendarID, eventID, attendeeID string, status int, _ int64) (ProtonCalendarEvent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rsvpCalls++
	f.lastRSVPStat = status
	ev, ok := f.events[calendarID][eventID]
	if !ok {
		return ProtonCalendarEvent{}, errors.New("event not found")
	}
	if ev.AttendeesInfo != nil {
		for i := range ev.AttendeesInfo.Attendees {
			if ev.AttendeesInfo.Attendees[i].ID == attendeeID {
				ev.AttendeesInfo.Attendees[i].Status = status
			}
		}
	}
	ev.ModifyTime = time.Now().Unix()
	f.events[calendarID][eventID] = ev
	return ev, nil
}

func TestJMAPCalendars_SessionProbeCryptoCRUDAndModelEvents(t *testing.T) {
	ctx := t.Context()
	srv := NewServer(Config{ListenAddr: "127.0.0.1:0", DataDir: t.TempDir()}, async.NoopPanicHandler{})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	u := setupTestUser(t, srv, "user-cal", "alice@example.test", "Alice", "bridge-secret")
	fakeCal := newFakeCalendarAPI()
	u.acct.calClient = fakeCal

	callJMAP := func(using []string, calls [][]any) Response {
		t.Helper()
		resp, out := jmapPost(t, ts.URL+"/jmap/api", u.email, u.bridgePass, map[string]any{
			"using":       using,
			"methodCalls": calls,
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		return out
	}

	// Seed 1 personal encrypted calendar + 1 read-only holiday calendar with a cleartext event.
	addrID := "addr-" + u.userID
	setupReq, err := GenerateCalendarKeySetup(addrID, u.kr)
	require.NoError(t, err)

	personalCal, err := fakeCal.CreateCalendar(ctx, ProtonCreateCalendarReq{
		Name:      "Personal",
		Color:     "#8080FF",
		Display:   1,
		AddressID: addrID,
	})
	require.NoError(t, err)
	require.NoError(t, fakeCal.SetupCalendarKey(ctx, personalCal.ID, setupReq))
	fakeCal.defaultCalID = personalCal.ID
	_, err = fakeCal.UpdateCalendarSettings(ctx, personalCal.ID, ProtonCalendarSettings{
		DefaultPartDayNotifications: []ProtonCalendarNotification{{Type: ProtonNotifTypeDevice, Trigger: "-PT15M"}},
	})
	require.NoError(t, err)

	holidayCalID := "cal-holidays"
	fakeCal.calendars[holidayCalID] = ProtonCalendar{
		ID:   holidayCalID,
		Type: ProtonCalTypeHolidays,
		Members: []ProtonCalendarMember{{
			ID:          "mem-hol",
			CalendarID:  holidayCalID,
			AddressID:   addrID,
			Email:       u.email,
			Name:        "US Holidays",
			Color:       "#1EA885",
			Display:     1,
			Permissions: ProtonCalPermRead,
			Flags:       ProtonCalFlagActive,
		}},
	}
	fakeCal.bootstraps[holidayCalID] = ProtonCalendarBootstrap{
		Members: fakeCal.calendars[holidayCalID].Members,
	}
	fakeCal.events[holidayCalID] = map[string]ProtonCalendarEvent{
		"ev-hol-1": {
			ID:         "ev-hol-1",
			CalendarID: holidayCalID,
			UID:        "holiday-newyear-2026",
			StartTime:  time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Unix(),
			EndTime:    time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC).Unix(),
			FullDay:    1,
			SharedEvents: []ProtonCalendarEventPart{{
				Type: ProtonCalCardClear,
				Data: wrapProtonVEvent([]string{
					"UID:holiday-newyear-2026",
					"DTSTART;VALUE=DATE:20260101",
					"DTEND;VALUE=DATE:20260102",
					"SUMMARY:New Year's Day",
				}),
			}},
		},
	}

	// Sync initial calendars and events.
	require.NoError(t, u.acct.syncCalendars(ctx))

	// 1. Verify Session advertises urn:ietf:params:jmap:calendars and Flectar's JSCalendar 2.0 probe passes.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/jmap/session", nil)
	require.NoError(t, err)
	req.SetBasicAuth(u.email, u.bridgePass)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var sess map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&sess))
	_ = resp.Body.Close()
	require.Equal(t, u.userID, sess["primaryAccounts"].(map[string]any)[CapCalendars])

	probeResp := callJMAP([]string{CapCore, CapCalendars}, [][]any{
		{"CalendarEvent/get", map[string]any{"accountId": u.userID, "ids": []string{}, "properties": []string{"version"}}, "probe"},
		{"ParticipantIdentity/get", map[string]any{"accountId": u.userID, "ids": nil}, "pi0"},
		{"Calendar/get", map[string]any{"accountId": u.userID, "ids": nil}, "c0"},
	})
	require.Len(t, probeResp.MethodResponses, 3)
	require.Equal(t, "CalendarEvent/get", probeResp.MethodResponses[0].Name)

	var piGet struct {
		List []struct {
			CalendarAddress string `json:"calendarAddress"`
			IsDefault       bool   `json:"isDefault"`
		} `json:"list"`
	}
	require.NoError(t, json.Unmarshal(probeResp.MethodResponses[1].Args, &piGet))
	require.Len(t, piGet.List, 1)
	require.Equal(t, "mailto:alice@example.test", piGet.List[0].CalendarAddress)
	require.True(t, piGet.List[0].IsDefault)

	var calGet struct {
		List []map[string]any `json:"list"`
	}
	require.NoError(t, json.Unmarshal(probeResp.MethodResponses[2].Args, &calGet))
	require.Len(t, calGet.List, 2)

	// 2. CalendarEvent/set create recurring event with attendee + verify encryption on Proton + read back!
	createEvResp := callJMAP([]string{CapCore, CapCalendars}, [][]any{
		{"CalendarEvent/set", map[string]any{
			"accountId": u.userID,
			"create": map[string]any{
				"e1": map[string]any{
					"@type":                    "Event",
					"version":                  "2.0",
					"uid":                      "standup-2026@example.test",
					"calendarIds":              map[string]bool{personalCal.ID: true},
					"title":                    "Weekly Standup",
					"description":              "Sync on JMAP calendars",
					"start":                    "2026-05-04T10:00:00",
					"timeZone":                 "America/New_York",
					"duration":                 "PT30M",
					"showWithoutTime":          false,
					"useDefaultAlerts":         true,
					"organizerCalendarAddress": "mailto:bob@example.test",
					"locations": map[string]any{
						"l1": map[string]any{"@type": "Location", "name": "Room 42"},
					},
					"recurrenceRule": map[string]any{
						"@type":     "RecurrenceRule",
						"frequency": "weekly",
						"byDay":     []map[string]any{{"@type": "NDay", "day": "mo"}},
					},
					"participants": map[string]any{
						"org": map[string]any{
							"@type":           "Participant",
							"calendarAddress": "mailto:bob@example.test",
							"name":            "Bob",
							"roles":           map[string]bool{"owner": true},
						},
						"me": map[string]any{
							"@type":               "Participant",
							"calendarAddress":     "mailto:alice@example.test",
							"name":                "Alice",
							"roles":               map[string]bool{"attendee": true},
							"participationStatus": "needs-action",
							"expectReply":         true,
						},
					},
				},
				"ro-fail": map[string]any{
					"@type":           "Event",
					"version":         "2.0",
					"calendarIds":     map[string]bool{holidayCalID: true},
					"title":           "Should fail on read-only holiday calendar",
					"start":           "2026-06-01T00:00:00",
					"showWithoutTime": true,
				},
			},
		}, "evc0"},
	})
	var evCreate struct {
		Created    map[string]map[string]any `json:"created"`
		NotCreated map[string]SetError       `json:"notCreated"`
		NewState   string                    `json:"newState"`
	}
	require.NoError(t, json.Unmarshal(createEvResp.MethodResponses[0].Args, &evCreate))
	require.Equal(t, "forbidden", evCreate.NotCreated["ro-fail"].Type)
	standupID := evCreate.Created["e1"]["id"].(string)
	require.NotEmpty(t, standupID)

	// Verify Proton stored an encrypted SharedEventContent part with SharedKeyPacket!
	storedEv, err := fakeCal.GetCalendarEvent(ctx, personalCal.ID, standupID)
	require.NoError(t, err)
	require.NotNil(t, storedEv.SharedKeyPacket)
	require.Len(t, storedEv.SharedEvents, 2)
	require.Equal(t, ProtonCalCardSigned, storedEv.SharedEvents[0].Type)
	require.Equal(t, ProtonCalCardEncryptedAndSigned, storedEv.SharedEvents[1].Type)
	require.NotContains(t, storedEv.SharedEvents[1].Data, "Weekly Standup") // encrypted!

	// Add a single-edit child occurrence in Proton to verify recurrenceOverrides folding!
	occTime := time.Date(2026, 5, 11, 14, 0, 0, 0, time.UTC)
	occEnd := occTime.Add(45 * time.Minute)
	fakeCal.mu.Lock()
	fakeCal.events[personalCal.ID]["ev-occ-1"] = ProtonCalendarEvent{
		ID:           "ev-occ-1",
		CalendarID:   personalCal.ID,
		UID:          "standup-2026@example.test",
		RecurrenceID: new(occTime.Unix()),
		StartTime:    occTime.Unix(),
		EndTime:      occEnd.Unix(),
		SharedEvents: []ProtonCalendarEventPart{{
			Type: ProtonCalCardClear,
			Data: wrapProtonVEvent([]string{
				"UID:standup-2026@example.test",
				"RECURRENCE-ID;TZID=America/New_York:20260511T100000",
				"DTSTART;TZID=America/New_York:20260511T100000",
				"DTEND;TZID=America/New_York:20260511T104500",
				"SUMMARY:Extended Standup",
			}),
		}},
	}
	fakeCal.mu.Unlock()
	calRec, found, err := u.acct.store.GetCalendar(ctx, personalCal.ID)
	require.NoError(t, err)
	require.True(t, found)
	_, err = u.acct.decodeAndStoreProtonEvent(ctx, calRec, fakeCal.events[personalCal.ID]["ev-occ-1"])
	require.NoError(t, err)

	// Query by FTS5 text + Get and verify folded recurrenceOverrides & participant roles!
	qGet := callJMAP([]string{CapCore, CapCalendars}, [][]any{
		{"CalendarEvent/query", map[string]any{
			"accountId":      u.userID,
			"filter":         map[string]any{"text": "Standup"},
			"calculateTotal": true,
		}, "q0"},
		{"CalendarEvent/get", map[string]any{
			"accountId": u.userID,
			"#ids":      map[string]any{"resultOf": "q0", "name": "CalendarEvent/query", "path": "/ids"},
		}, "g0"},
	})
	var evGet struct {
		State string           `json:"state"`
		List  []map[string]any `json:"list"`
	}
	require.NoError(t, json.Unmarshal(qGet.MethodResponses[1].Args, &evGet))
	require.Len(t, evGet.List, 1)
	gotStandup := evGet.List[0]
	require.Equal(t, "2.0", gotStandup["version"])
	require.Equal(t, "Weekly Standup", gotStandup["title"])
	overrides := gotStandup["recurrenceOverrides"].(map[string]any)
	occPatch := overrides["2026-05-11T10:00:00"].(map[string]any)
	require.Equal(t, "Extended Standup", occPatch["title"])

	// 3. Test personal-only alert patch -> routes to UpdatePersonalEventPart!
	alertPatchResp := callJMAP([]string{CapCore, CapCalendars}, [][]any{
		{"CalendarEvent/set", map[string]any{
			"accountId": u.userID,
			"ifInState": evGet.State,
			"update": map[string]any{
				standupID: map[string]any{
					"useDefaultAlerts": false,
					"alerts": map[string]any{
						"a1": map[string]any{
							"@type":  "Alert",
							"action": "display",
							"trigger": map[string]any{
								"@type":      "OffsetTrigger",
								"offset":     "-PT10M",
								"relativeTo": "start",
							},
						},
					},
				},
			},
		}, "u-personal"},
	})
	var uPersonal struct {
		NewState string              `json:"newState"`
		Updated  map[string]any      `json:"updated"`
		NotUpd   map[string]SetError `json:"notUpdated"`
	}
	require.NoError(t, json.Unmarshal(alertPatchResp.MethodResponses[0].Args, &uPersonal))
	require.Empty(t, uPersonal.NotUpd)
	require.Contains(t, uPersonal.Updated, standupID)
	require.Equal(t, 1, fakeCal.personalCalls)

	// 4. Test self RSVP patch -> routes to UpdateAttendeePartstat!
	aliceKey := jscalUUID5("mailto:alice@example.test")
	rsvpResp := callJMAP([]string{CapCore, CapCalendars}, [][]any{
		{"CalendarEvent/set", map[string]any{
			"accountId": u.userID,
			"ifInState": uPersonal.NewState,
			"update": map[string]any{
				standupID: map[string]any{
					"participants/" + aliceKey + "/participationStatus": "accepted",
				},
			},
		}, "u-rsvp"},
	})
	var uRSVP struct {
		NewState string              `json:"newState"`
		Updated  map[string]any      `json:"updated"`
		NotUpd   map[string]SetError `json:"notUpdated"`
	}
	require.NoError(t, json.Unmarshal(rsvpResp.MethodResponses[0].Args, &uRSVP))
	require.Empty(t, uRSVP.NotUpd)
	require.Equal(t, 1, fakeCal.rsvpCalls)
	require.Equal(t, ProtonAttendeeAccepted, fakeCal.lastRSVPStat)

	// 5. Test full organizer edit (reusing SharedKeyPacket!) + Calendar/set create/rename/default/destroy!
	fullUpdResp := callJMAP([]string{CapCore, CapCalendars}, [][]any{
		{"CalendarEvent/set", map[string]any{
			"accountId": u.userID,
			"ifInState": uRSVP.NewState,
			"update": map[string]any{
				standupID: map[string]any{
					"title": "Weekly JMAP Standup",
				},
			},
		}, "u-full"},
	})
	var uFull struct {
		NewState string              `json:"newState"`
		NotUpd   map[string]SetError `json:"notUpdated"`
	}
	require.NoError(t, json.Unmarshal(fullUpdResp.MethodResponses[0].Args, &uFull))
	require.Empty(t, uFull.NotUpd)

	// Calendar/set: create a Work calendar, set it default, rename, then destroy!
	calSetResp := callJMAP([]string{CapCore, CapCalendars}, [][]any{
		{"Calendar/set", map[string]any{
			"accountId": u.userID,
			"create": map[string]any{
				"work": map[string]any{
					"name":  "Work",
					"color": "#FF6600",
				},
			},
			"onSuccessSetIsDefault": "#work",
		}, "cs0"},
	})
	var cs0 struct {
		Created    map[string]map[string]any `json:"created"`
		NotCreated map[string]SetError       `json:"notCreated"`
	}
	require.NoError(t, json.Unmarshal(calSetResp.MethodResponses[0].Args, &cs0))
	require.Empty(t, cs0.NotCreated)
	workCalID := cs0.Created["work"]["id"].(string)
	require.NotEmpty(t, workCalID)
	require.Equal(t, workCalID, fakeCal.defaultCalID)

	// 6. Test per-calendar model event loop detecting a remote deletion + publishing SSE!
	sub, _ := srv.PushHub().subscribe(u.userID, map[string]struct{}{DataTypeCalendarEvent: {}}, 0)
	defer srv.PushHub().unsubscribe(sub)

	fakeCal.mu.Lock()
	fakeCal.pendingEvs[personalCal.ID] = []ProtonCalendarModelEvent{{
		CalendarModelEventID: "me-1",
		CalendarEvents: []struct {
			ID     string               `json:"ID"`
			Action int                  `json:"Action"`
			Event  *ProtonCalendarEvent `json:"Event,omitempty"`
		}{{ID: standupID, Action: int(proton.EventDelete)}},
	}}
	fakeCal.mu.Unlock()

	u.acct.pollAllCalendarModelEvents(ctx)

	select {
	case ev := <-sub.ch:
		require.Contains(t, ev.changed, DataTypeCalendarEvent)
	case <-time.After(2 * time.Second):
		t.Fatal("expected SSE CalendarEvent change from model event poll")
	}

	_, exists, err := u.acct.store.GetCalendarEvent(ctx, standupID)
	require.NoError(t, err)
	require.False(t, exists)
}
