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
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/jmap/protonraw"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/useridentity"
)

// Proton Calendar constants matching ProtonMail/WebClients packages/shared/lib/calendar/constants.ts.
const (
	ProtonCalTypePersonal     = 0
	ProtonCalTypeSubscription = 1
	ProtonCalTypeHolidays     = 2

	ProtonCalPermSuperOwner     = 1
	ProtonCalPermOwner          = 2
	ProtonCalPermAdmin          = 4
	ProtonCalPermReadMemberList = 8
	ProtonCalPermWrite          = 16
	ProtonCalPermRead           = 32
	ProtonCalPermAvailability   = 64

	ProtonCalFlagActive           = 1
	ProtonCalFlagUpdatePassphrase = 2
	ProtonCalFlagResetNeeded      = 4
	ProtonCalFlagIncompleteSetup  = 8
	ProtonCalFlagLostAccess       = 16
	ProtonCalFlagSelfDisabled     = 32
	ProtonCalFlagSuperDisabled    = 64

	ProtonCalKeyFlagActive  = 1
	ProtonCalKeyFlagPrimary = 2

	ProtonCalCardClear              = 0
	ProtonCalCardEncrypted          = 1
	ProtonCalCardSigned             = 2
	ProtonCalCardEncryptedAndSigned = 3

	ProtonAttendeeNeedsAction = 0
	ProtonAttendeeTentative   = 1
	ProtonAttendeeDeclined    = 2
	ProtonAttendeeAccepted    = 3

	ProtonNotifTypeEmail  = 0
	ProtonNotifTypeDevice = 1
)

// ProtonCalendar models GET /calendar/v1?OrderBy=0&ReturnFlags=1 (CalendarWithOwnMembers).
type ProtonCalendar struct {
	ID      string                 `json:"ID"`
	Type    int                    `json:"Type"`
	Owner   *ProtonCalendarOwner   `json:"Owner,omitempty"`
	Members []ProtonCalendarMember `json:"Members,omitempty"`

	// Legacy top-level fields (fallback if Members is empty on older/mock responses).
	Name        string `json:"Name,omitempty"`
	Description string `json:"Description,omitempty"`
	Color       string `json:"Color,omitempty"`
	Display     int    `json:"Display,omitempty"`
	Flags       int    `json:"Flags,omitempty"`
}

type ProtonCalendarOwner struct {
	Email string `json:"Email"`
}

type ProtonCalendarMember struct {
	ID          string `json:"ID"`
	CalendarID  string `json:"CalendarID"`
	AddressID   string `json:"AddressID"`
	Flags       int    `json:"Flags"`
	Name        string `json:"Name"`
	Description string `json:"Description"`
	Email       string `json:"Email"`
	Permissions int    `json:"Permissions"`
	Color       string `json:"Color"`
	Display     int    `json:"Display"`
	Priority    int    `json:"Priority"`
}

type ProtonCalendarKey struct {
	ID           string `json:"ID"`
	CalendarID   string `json:"CalendarID"`
	PrivateKey   string `json:"PrivateKey"`
	PassphraseID string `json:"PassphraseID"`
	Flags        int    `json:"Flags"`
}

type ProtonMemberPassphrase struct {
	MemberID   string `json:"MemberID"`
	Passphrase string `json:"Passphrase"`
	Signature  string `json:"Signature"`
}

type ProtonCalendarPassphrase struct {
	ID                string                   `json:"ID"`
	Flags             int                      `json:"Flags"`
	MemberPassphrases []ProtonMemberPassphrase `json:"MemberPassphrases"`
}

type ProtonCalendarNotification struct {
	Type    int    `json:"Type"`    // 0=Email, 1=Device/Display
	Trigger string `json:"Trigger"` // ISO-8601 duration e.g. "-PT15M"
}

type ProtonCalendarSettings struct {
	ID                          string                       `json:"ID,omitempty"`
	CalendarID                  string                       `json:"CalendarID,omitempty"`
	DefaultEventDuration        int                          `json:"DefaultEventDuration,omitempty"`
	DefaultPartDayNotifications []ProtonCalendarNotification `json:"DefaultPartDayNotifications,omitempty"`
	DefaultFullDayNotifications []ProtonCalendarNotification `json:"DefaultFullDayNotifications,omitempty"`
}

type ProtonCalendarBootstrap struct {
	Keys             []ProtonCalendarKey      `json:"Keys"`
	Passphrase       ProtonCalendarPassphrase `json:"Passphrase"`
	Members          []ProtonCalendarMember   `json:"Members"`
	CalendarSettings ProtonCalendarSettings   `json:"CalendarSettings"`
}

type ProtonCalendarUserSettings struct {
	DefaultCalendarID *string `json:"DefaultCalendarID"`
	PrimaryTimezone   string  `json:"PrimaryTimezone"`
}

type ProtonCalendarEventPart struct {
	Type      int     `json:"Type"`
	Data      string  `json:"Data"`
	Signature *string `json:"Signature,omitempty"`
	Author    string  `json:"Author,omitempty"`
}

type ProtonAttendeeComment struct {
	Message string `json:"Message"`
	Type    int    `json:"Type"`
}

type ProtonCalendarAttendee struct {
	ID         string                 `json:"ID,omitempty"`
	Token      string                 `json:"Token"`
	Status     int                    `json:"Status"`
	UpdateTime *int64                 `json:"UpdateTime,omitempty"`
	Comment    *ProtonAttendeeComment `json:"Comment,omitempty"`
}

type ProtonAttendeesInfo struct {
	Attendees     []ProtonCalendarAttendee `json:"Attendees"`
	MoreAttendees int                      `json:"MoreAttendees"`
}

type ProtonCalendarEvent struct {
	ID                   string                       `json:"ID"`
	SharedEventID        string                       `json:"SharedEventID"`
	CalendarID           string                       `json:"CalendarID"`
	CreateTime           int64                        `json:"CreateTime"`
	ModifyTime           int64                        `json:"ModifyTime"`
	Permissions          int                          `json:"Permissions"`
	IsOrganizer          int                          `json:"IsOrganizer"`
	IsProtonProtonInvite int                          `json:"IsProtonProtonInvite"`
	Author               string                       `json:"Author"`
	Color                *string                      `json:"Color,omitempty"`
	StartTime            int64                        `json:"StartTime"`
	StartTimezone        string                       `json:"StartTimezone"`
	EndTime              int64                        `json:"EndTime"`
	EndTimezone          string                       `json:"EndTimezone"`
	FullDay              int                          `json:"FullDay"`
	RRule                *string                      `json:"RRule,omitempty"`
	UID                  string                       `json:"UID"`
	RecurrenceID         *int64                       `json:"RecurrenceID,omitempty"`
	Exdates              []int64                      `json:"Exdates,omitempty"`
	CalendarKeyPacket    *string                      `json:"CalendarKeyPacket,omitempty"`
	CalendarEvents       []ProtonCalendarEventPart    `json:"CalendarEvents,omitempty"`
	SharedKeyPacket      *string                      `json:"SharedKeyPacket,omitempty"`
	AddressKeyPacket     *string                      `json:"AddressKeyPacket,omitempty"`
	AddressID            *string                      `json:"AddressID,omitempty"`
	SharedEvents         []ProtonCalendarEventPart    `json:"SharedEvents,omitempty"`
	Notifications        *[]ProtonCalendarNotification `json:"Notifications,omitempty"`
	AttendeesEvents      []ProtonCalendarEventPart    `json:"AttendeesEvents,omitempty"`
	AttendeesInfo        *ProtonAttendeesInfo         `json:"AttendeesInfo,omitempty"`
	Attendees            []ProtonCalendarAttendee     `json:"Attendees,omitempty"`
}

type ProtonCreateCalendarReq struct {
	Name        string `json:"Name"`
	Description string `json:"Description"`
	Color       string `json:"Color"`
	Display     int    `json:"Display"`
	AddressID   string `json:"AddressID"`
}

type ProtonCalendarSetupPassphrase struct {
	DataPacket string `json:"DataPacket"`
	KeyPacket  string `json:"KeyPacket"`
}

type ProtonCalendarSetupReq struct {
	AddressID  string                        `json:"AddressID"`
	Signature  string                        `json:"Signature"`
	PrivateKey string                        `json:"PrivateKey"`
	Passphrase ProtonCalendarSetupPassphrase `json:"Passphrase"`
}

type ProtonUpdateMemberReq struct {
	Name        *string `json:"Name,omitempty"`
	Description *string `json:"Description,omitempty"`
	Color       *string `json:"Color,omitempty"`
	Display     *int    `json:"Display,omitempty"`
}

type ProtonSyncEventPart struct {
	Type      int    `json:"Type"`
	Data      string `json:"Data"`
	Signature string `json:"Signature,omitempty"`
}

type ProtonSyncAttendee struct {
	Token  string `json:"Token"`
	Status int    `json:"Status"`
}

type ProtonSyncEventData struct {
	Permissions           int                           `json:"Permissions"`
	IsOrganizer           int                           `json:"IsOrganizer,omitempty"`
	SharedKeyPacket       string                        `json:"SharedKeyPacket,omitempty"`
	SharedEventContent    []ProtonSyncEventPart         `json:"SharedEventContent,omitempty"`
	CalendarKeyPacket     string                        `json:"CalendarKeyPacket,omitempty"`
	CalendarEventContent  []ProtonSyncEventPart         `json:"CalendarEventContent,omitempty"`
	AttendeesEventContent []ProtonSyncEventPart         `json:"AttendeesEventContent,omitempty"`
	Attendees             []ProtonSyncAttendee          `json:"Attendees,omitempty"`
	Notifications         *[]ProtonCalendarNotification `json:"Notifications"`
	Color                 *string                       `json:"Color"`
}

type ProtonSyncEventAction struct {
	ID             string               `json:"ID,omitempty"`
	Overwrite      int                  `json:"Overwrite,omitempty"`
	DeletionReason *int                 `json:"DeletionReason,omitempty"`
	Event          *ProtonSyncEventData `json:"Event,omitempty"`
}

type ProtonSyncMultipleEventsReq struct {
	MemberID string                  `json:"MemberID"`
	IsImport int                     `json:"IsImport,omitempty"`
	Events   []ProtonSyncEventAction `json:"Events"`
}

type ProtonSyncMultipleEventRes struct {
	Index    int `json:"Index"`
	Response struct {
		Code  int                  `json:"Code"`
		Error string               `json:"Error,omitempty"`
		Event *ProtonCalendarEvent `json:"Event,omitempty"`
	} `json:"Response"`
}

type ProtonPersonalEventReq struct {
	Notifications *[]ProtonCalendarNotification `json:"Notifications"`
	Color         *string                       `json:"Color"`
}

type ProtonCalendarModelEvent struct {
	CalendarModelEventID string `json:"CalendarModelEventID"`
	Refresh              int    `json:"Refresh"`
	More                 int    `json:"More"`
	CalendarEvents       []struct {
		ID     string               `json:"ID"`
		Action int                  `json:"Action"`
		Event  *ProtonCalendarEvent `json:"Event,omitempty"`
	} `json:"CalendarEvents"`
	CalendarSettings []struct {
		ID               string                  `json:"ID"`
		Action           int                     `json:"Action"`
		CalendarSettings *ProtonCalendarSettings `json:"CalendarSettings,omitempty"`
	} `json:"CalendarSettings"`
	CalendarMembers []struct {
		ID     string                `json:"ID"`
		Action int                   `json:"Action"`
		Member *ProtonCalendarMember `json:"Member,omitempty"`
	} `json:"CalendarMembers"`
}

// CalendarAPIClient abstracts Proton's /calendar/v1 and /calendar/v2 endpoints.
type CalendarAPIClient interface {
	GetCalendars(ctx context.Context) ([]ProtonCalendar, error)
	BootstrapCalendar(ctx context.Context, calendarID string) (ProtonCalendarBootstrap, error)
	GetUserSettings(ctx context.Context) (ProtonCalendarUserSettings, error)
	UpdateUserSettings(ctx context.Context, defaultCalID string) error
	CreateCalendar(ctx context.Context, req ProtonCreateCalendarReq) (ProtonCalendar, error)
	SetupCalendarKey(ctx context.Context, calendarID string, req ProtonCalendarSetupReq) error
	UpdateMember(ctx context.Context, calendarID, memberID string, req ProtonUpdateMemberReq) (ProtonCalendarMember, error)
	UpdateCalendarSettings(ctx context.Context, calendarID string, req ProtonCalendarSettings) (ProtonCalendarSettings, error)
	DeleteCalendar(ctx context.Context, calendarID string, calType int) error
	ListCalendarEvents(ctx context.Context, calendarID string) ([]ProtonCalendarEvent, error)
	GetCalendarEvent(ctx context.Context, calendarID, eventID string) (ProtonCalendarEvent, error)
	GetLatestModelEventID(ctx context.Context, calendarID string) (string, error)
	GetModelEvents(ctx context.Context, calendarID, eventID string) (ProtonCalendarModelEvent, error)
	SyncMultipleEvents(ctx context.Context, calendarID string, req ProtonSyncMultipleEventsReq) ([]ProtonSyncMultipleEventRes, error)
	UpdatePersonalEventPart(ctx context.Context, calendarID, eventID string, req ProtonPersonalEventReq) (ProtonCalendarEvent, error)
	UpdateAttendeePartstat(ctx context.Context, calendarID, eventID, attendeeID string, status int, updateTime int64) (ProtonCalendarEvent, error)
}

// protonCalendarClient calls Proton's /calendar/v1 and /calendar/v2 endpoints reusing the
// *proton.Client transport, headers, and auto-refreshed session tokens captured by protonraw.Hook.
type protonCalendarClient struct {
	rawClient *proton.Client
	hook      *protonraw.Hook
}

func newProtonCalendarClient(rawClient *proton.Client, hook *protonraw.Hook) *protonCalendarClient {
	return &protonCalendarClient{rawClient: rawClient, hook: hook}
}

func (c *protonCalendarClient) doJSON(ctx context.Context, method, path string, query url.Values, body any, out any) error {
	// Ensure the hook has captured baseURL/auth tokens from at least one go-proton-api request.
	uid, token := c.hook.AuthTokens()
	baseURL, httpClient, appVer, userAgent := c.hook.TransportInfo()
	if (baseURL == "" || uid == "" || token == "") && c.rawClient != nil {
		_, _ = c.rawClient.GetCalendars(ctx)
		uid, token = c.hook.AuthTokens()
		baseURL, httpClient, appVer, userAgent = c.hook.TransportInfo()
	}
	if baseURL == "" || uid == "" || token == "" {
		return errors.New("proton calendar transport or auth token not initialized")
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}

	var reqBytes []byte
	if body != nil {
		var err error
		reqBytes, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}

	attempt := func() (int, []byte, error) {
		uid, token := c.hook.AuthTokens()
		fullURL := strings.TrimRight(baseURL, "/") + path
		if len(query) > 0 {
			fullURL += "?" + query.Encode()
		}

		var rBody io.Reader
		if reqBytes != nil {
			rBody = bytes.NewReader(reqBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, rBody)
		if err != nil {
			return 0, nil, err
		}
		req.Header.Set("x-pm-uid", uid)
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")
		if appVer != "" {
			req.Header.Set("x-pm-appversion", appVer)
		}
		if userAgent != "" {
			req.Header.Set("User-Agent", userAgent)
		}
		if reqBytes != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := httpClient.Do(req)
		if err != nil {
			return 0, nil, err
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(io.LimitReader(resp.Body, 32*1024*1024))
		return resp.StatusCode, data, err
	}

	status, data, err := attempt()
	if err != nil {
		return err
	}
	if status == http.StatusUnauthorized && c.rawClient != nil {
		// Trigger go-proton-api's automatic token refresh and retry once.
		_, _ = c.rawClient.GetCalendars(ctx)
		status, data, err = attempt()
		if err != nil {
			return err
		}
	}
	if status < 200 || status >= 300 {
		var apiErr struct {
			Code  int    `json:"Code"`
			Error string `json:"Error"`
		}
		_ = json.Unmarshal(data, &apiErr)
		return &proton.APIError{
			Status:  status,
			Code:    proton.Code(apiErr.Code),
			Message: apiErr.Error,
		}
	}
	if out != nil && len(data) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("decode %s %s: %w", method, path, err)
		}
	}
	return nil
}

func (c *protonCalendarClient) GetCalendars(ctx context.Context) ([]ProtonCalendar, error) {
	var res struct {
		Calendars []ProtonCalendar `json:"Calendars"`
	}
	q := url.Values{"OrderBy": {"0"}, "ReturnFlags": {"1"}}
	if err := c.doJSON(ctx, http.MethodGet, "/calendar/v1", q, nil, &res); err != nil {
		return nil, err
	}
	return res.Calendars, nil
}

func (c *protonCalendarClient) BootstrapCalendar(ctx context.Context, calendarID string) (ProtonCalendarBootstrap, error) {
	var res ProtonCalendarBootstrap
	if err := c.doJSON(ctx, http.MethodGet, "/calendar/v2/"+calendarID+"/bootstrap", nil, nil, &res); err != nil {
		return ProtonCalendarBootstrap{}, err
	}
	return res, nil
}

func (c *protonCalendarClient) GetUserSettings(ctx context.Context) (ProtonCalendarUserSettings, error) {
	var res struct {
		CalendarUserSettings ProtonCalendarUserSettings `json:"CalendarUserSettings"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/calendar/v1/user-settings", nil, nil, &res); err != nil {
		return ProtonCalendarUserSettings{}, err
	}
	return res.CalendarUserSettings, nil
}

func (c *protonCalendarClient) UpdateUserSettings(ctx context.Context, defaultCalID string) error {
	return c.doJSON(ctx, http.MethodPut, "/calendar/v1/user-settings", nil, map[string]any{
		"DefaultCalendarID": defaultCalID,
	}, nil)
}

func (c *protonCalendarClient) CreateCalendar(ctx context.Context, req ProtonCreateCalendarReq) (ProtonCalendar, error) {
	var res struct {
		Calendar ProtonCalendar `json:"Calendar"`
	}
	if err := c.doJSON(ctx, http.MethodPost, "/calendar/v1", nil, req, &res); err != nil {
		return ProtonCalendar{}, err
	}
	return res.Calendar, nil
}

func (c *protonCalendarClient) SetupCalendarKey(ctx context.Context, calendarID string, req ProtonCalendarSetupReq) error {
	return c.doJSON(ctx, http.MethodPost, "/calendar/v1/"+calendarID+"/keys", nil, req, nil)
}

func (c *protonCalendarClient) UpdateMember(ctx context.Context, calendarID, memberID string, req ProtonUpdateMemberReq) (ProtonCalendarMember, error) {
	var res struct {
		Member ProtonCalendarMember `json:"Member"`
	}
	if err := c.doJSON(ctx, http.MethodPut, "/calendar/v1/"+calendarID+"/members/"+memberID, nil, req, &res); err != nil {
		return ProtonCalendarMember{}, err
	}
	return res.Member, nil
}

func (c *protonCalendarClient) UpdateCalendarSettings(ctx context.Context, calendarID string, req ProtonCalendarSettings) (ProtonCalendarSettings, error) {
	var res struct {
		CalendarSettings ProtonCalendarSettings `json:"CalendarSettings"`
	}
	if err := c.doJSON(ctx, http.MethodPut, "/calendar/v1/"+calendarID+"/settings", nil, req, &res); err != nil {
		return ProtonCalendarSettings{}, err
	}
	return res.CalendarSettings, nil
}

func (c *protonCalendarClient) DeleteCalendar(ctx context.Context, calendarID string, calType int) error {
	path := "/calendar/v1/" + calendarID
	if calType == ProtonCalTypeHolidays {
		path += "/managed"
	}
	return c.doJSON(ctx, http.MethodDelete, path, nil, nil, nil)
}

func (c *protonCalendarClient) ListCalendarEvents(ctx context.Context, calendarID string) ([]ProtonCalendarEvent, error) {
	const pageSize = 100
	var all []ProtonCalendarEvent
	seen := make(map[string]struct{})
	beginID := ""

	for page := 0; page < 1000; page++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		q := url.Values{"PageSize": {strconv.Itoa(pageSize)}}
		if beginID != "" {
			q.Set("BeginID", beginID)
		}
		var res struct {
			Events []ProtonCalendarEvent `json:"Events"`
			More   int                   `json:"More"`
		}
		if err := c.doJSON(ctx, http.MethodGet, "/calendar/v1/"+calendarID+"/events", q, nil, &res); err != nil {
			return nil, err
		}
		if len(res.Events) == 0 {
			break
		}
		added := 0
		for _, ev := range res.Events {
			if _, dup := seen[ev.ID]; dup {
				continue
			}
			seen[ev.ID] = struct{}{}
			all = append(all, ev)
			added++
		}
		lastID := res.Events[len(res.Events)-1].ID
		if added == 0 || (res.More == 0 && len(res.Events) < pageSize) || lastID == beginID {
			break
		}
		beginID = lastID
	}

	return all, nil
}

func (c *protonCalendarClient) GetCalendarEvent(ctx context.Context, calendarID, eventID string) (ProtonCalendarEvent, error) {
	var res struct {
		Event ProtonCalendarEvent `json:"Event"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/calendar/v1/"+calendarID+"/events/"+eventID, nil, nil, &res); err != nil {
		return ProtonCalendarEvent{}, err
	}
	return res.Event, nil
}

func (c *protonCalendarClient) GetLatestModelEventID(ctx context.Context, calendarID string) (string, error) {
	var res struct {
		CalendarModelEventID string `json:"CalendarModelEventID"`
	}
	if err := c.doJSON(ctx, http.MethodGet, "/calendar/v1/"+calendarID+"/modelevents/latest", nil, nil, &res); err != nil {
		return "", err
	}
	return res.CalendarModelEventID, nil
}

func (c *protonCalendarClient) GetModelEvents(ctx context.Context, calendarID, eventID string) (ProtonCalendarModelEvent, error) {
	var res ProtonCalendarModelEvent
	if err := c.doJSON(ctx, http.MethodGet, "/calendar/v1/"+calendarID+"/modelevents/"+eventID, nil, nil, &res); err != nil {
		return ProtonCalendarModelEvent{}, err
	}
	return res, nil
}

func (c *protonCalendarClient) SyncMultipleEvents(ctx context.Context, calendarID string, req ProtonSyncMultipleEventsReq) ([]ProtonSyncMultipleEventRes, error) {
	var res struct {
		Responses []ProtonSyncMultipleEventRes `json:"Responses"`
	}
	if err := c.doJSON(ctx, http.MethodPut, "/calendar/v1/"+calendarID+"/events/sync", nil, req, &res); err != nil {
		return nil, err
	}
	return res.Responses, nil
}

func (c *protonCalendarClient) UpdatePersonalEventPart(ctx context.Context, calendarID, eventID string, req ProtonPersonalEventReq) (ProtonCalendarEvent, error) {
	var res struct {
		Event ProtonCalendarEvent `json:"Event"`
	}
	if err := c.doJSON(ctx, http.MethodPut, "/calendar/v1/"+calendarID+"/events/"+eventID+"/personal", nil, req, &res); err != nil {
		return ProtonCalendarEvent{}, err
	}
	return res.Event, nil
}

func (c *protonCalendarClient) UpdateAttendeePartstat(ctx context.Context, calendarID, eventID, attendeeID string, status int, updateTime int64) (ProtonCalendarEvent, error) {
	var res struct {
		Event ProtonCalendarEvent `json:"Event"`
	}
	body := map[string]any{
		"Status":     status,
		"UpdateTime": updateTime,
	}
	if err := c.doJSON(ctx, http.MethodPut, "/calendar/v1/"+calendarID+"/events/"+eventID+"/attendees/"+attendeeID, nil, body, &res); err != nil {
		return ProtonCalendarEvent{}, err
	}
	return res.Event, nil
}

// --- Calendar Crypto Helpers ---

// UnlockedCalendarKeys holds a calendar's decrypted keyrings for event decryption/encryption.
type UnlockedCalendarKeys struct {
	AllKR     *crypto.KeyRing
	PrimaryKR *crypto.KeyRing
}

// ClearPrivateParams wipes sensitive key material.
func (u *UnlockedCalendarKeys) ClearPrivateParams() {
	if u == nil {
		return
	}
	if u.AllKR != nil {
		u.AllKR.ClearPrivateParams()
	}
	if u.PrimaryKR != nil {
		u.PrimaryKR.ClearPrivateParams()
	}
}

// UnlockCalendarKeyRing decrypts the calendar passphrase using the member's Proton address keyring
// and unlocks all active calendar keys (marking the primary active key for encrypting writes).
func UnlockCalendarKeyRing(
	bootstrap ProtonCalendarBootstrap,
	member ProtonCalendarMember,
	idState *useridentity.State,
	keyPass []byte,
) (*UnlockedCalendarKeys, error) {
	var memberPass *ProtonMemberPassphrase
	for i := range bootstrap.Passphrase.MemberPassphrases {
		if bootstrap.Passphrase.MemberPassphrases[i].MemberID == member.ID {
			memberPass = &bootstrap.Passphrase.MemberPassphrases[i]
			break
		}
	}
	if memberPass == nil {
		return nil, errors.New("calendar member passphrase not found")
	}

	addrID := member.AddressID
	if addrID == "" && member.Email != "" {
		if a, err := idState.GetAddr(member.Email); err == nil {
			addrID = a.ID
		}
	}
	if _, ok := idState.GetAddrByID(addrID); !ok {
		if primary, err := idState.GetPrimaryAddr(); err == nil {
			addrID = primary.ID
		}
	}

	var passphrase []byte
	if err := idState.WithAddrKR(addrID, keyPass, func(_, addrKR *crypto.KeyRing) error {
		msg, err := crypto.NewPGPMessageFromArmored(memberPass.Passphrase)
		if err != nil {
			return fmt.Errorf("parse armored calendar passphrase: %w", err)
		}
		dec, err := addrKR.Decrypt(msg, nil, crypto.GetUnixTime())
		if err != nil {
			return fmt.Errorf("decrypt calendar passphrase: %w", err)
		}
		passphrase = dec.GetBinary()
		return nil
	}); err != nil {
		return nil, err
	}

	allKR, err := crypto.NewKeyRing(nil)
	if err != nil {
		return nil, err
	}
	var primaryKR *crypto.KeyRing

	for _, ck := range bootstrap.Keys {
		locked, err := crypto.NewKeyFromArmored(ck.PrivateKey)
		if err != nil {
			continue
		}
		unlocked, err := locked.Unlock(passphrase)
		if err != nil {
			continue
		}
		if err := allKR.AddKey(unlocked); err != nil {
			continue
		}
		if ck.Flags&ProtonCalKeyFlagPrimary != 0 || (primaryKR == nil && ck.Flags&ProtonCalKeyFlagActive != 0) {
			if pkr, err := crypto.NewKeyRing(unlocked); err == nil {
				primaryKR = pkr
			}
		}
	}

	if allKR.CountEntities() == 0 {
		allKR.ClearPrivateParams()
		return nil, errors.New("no calendar keys could be unlocked")
	}
	if primaryKR == nil {
		if first, err := allKR.FirstKey(); err == nil {
			primaryKR = first
		}
	}

	return &UnlockedCalendarKeys{AllKR: allKR, PrimaryKR: primaryKR}, nil
}

// GenerateCalendarKeySetup generates a fresh Curve25519 calendar key and 32-byte base64 passphrase
// encrypted and signed with addrKR (matching WebClients generateCalendarKeyPayload).
func GenerateCalendarKeySetup(addrID string, addrKR *crypto.KeyRing) (ProtonCalendarSetupReq, error) {
	signKR, err := addrKR.FirstKey()
	if err != nil {
		return ProtonCalendarSetupReq{}, fmt.Errorf("get primary address key: %w", err)
	}

	var rawRand [32]byte
	if _, err := rand.Read(rawRand[:]); err != nil {
		return ProtonCalendarSetupReq{}, err
	}
	passphrase := base64.StdEncoding.EncodeToString(rawRand[:])

	calKey, err := crypto.GenerateKey("Calendar key", "", "x25519", 0)
	if err != nil {
		return ProtonCalendarSetupReq{}, fmt.Errorf("generate calendar key: %w", err)
	}
	lockedCalKey, err := calKey.Lock([]byte(passphrase))
	if err != nil {
		return ProtonCalendarSetupReq{}, fmt.Errorf("lock calendar key: %w", err)
	}
	armoredPrivKey, err := lockedCalKey.Armor()
	if err != nil {
		return ProtonCalendarSetupReq{}, fmt.Errorf("armor calendar key: %w", err)
	}

	sk, err := crypto.GenerateSessionKey()
	if err != nil {
		return ProtonCalendarSetupReq{}, err
	}
	defer sk.Clear()

	plain := crypto.NewPlainMessage([]byte(passphrase))
	dataPacket, err := sk.Encrypt(plain)
	if err != nil {
		return ProtonCalendarSetupReq{}, fmt.Errorf("encrypt calendar passphrase: %w", err)
	}
	keyPacket, err := signKR.EncryptSessionKey(sk)
	if err != nil {
		return ProtonCalendarSetupReq{}, fmt.Errorf("encrypt calendar passphrase session key: %w", err)
	}
	sig, err := signKR.SignDetached(plain)
	if err != nil {
		return ProtonCalendarSetupReq{}, fmt.Errorf("sign calendar passphrase: %w", err)
	}
	armoredSig, err := sig.GetArmored()
	if err != nil {
		return ProtonCalendarSetupReq{}, err
	}

	return ProtonCalendarSetupReq{
		AddressID:  addrID,
		Signature:  armoredSig,
		PrivateKey: armoredPrivKey,
		Passphrase: ProtonCalendarSetupPassphrase{
			DataPacket: base64.StdEncoding.EncodeToString(dataPacket),
			KeyPacket:  base64.StdEncoding.EncodeToString(keyPacket),
		},
	}, nil
}

// DecryptCalendarEventParts decrypts all shared, calendar, and attendee parts of ev and returns
// the decrypted iCalendar snippets plus the decrypted session keys (if any).
func DecryptCalendarEventParts(
	ev ProtonCalendarEvent,
	calKR *crypto.KeyRing,
	addrKR *crypto.KeyRing,
) (sharedParts, calParts, attendeeParts []string, err error) {
	var sharedSK, calSK *crypto.SessionKey

	if ev.AddressKeyPacket != nil && *ev.AddressKeyPacket != "" && addrKR != nil {
		if kp, decErr := base64.StdEncoding.DecodeString(*ev.AddressKeyPacket); decErr == nil {
			sharedSK, _ = addrKR.DecryptSessionKey(kp)
		}
	}
	if sharedSK == nil && ev.SharedKeyPacket != nil && *ev.SharedKeyPacket != "" && calKR != nil {
		if kp, decErr := base64.StdEncoding.DecodeString(*ev.SharedKeyPacket); decErr == nil {
			sharedSK, _ = calKR.DecryptSessionKey(kp)
		}
	}
	if ev.CalendarKeyPacket != nil && *ev.CalendarKeyPacket != "" && calKR != nil {
		if kp, decErr := base64.StdEncoding.DecodeString(*ev.CalendarKeyPacket); decErr == nil {
			calSK, _ = calKR.DecryptSessionKey(kp)
		}
	}
	if sharedSK != nil {
		defer sharedSK.Clear()
	}
	if calSK != nil {
		defer calSK.Clear()
	}

	decodeList := func(parts []ProtonCalendarEventPart, sk *crypto.SessionKey) ([]string, error) {
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			text, decErr := decryptCalendarPart(p, sk)
			if decErr != nil {
				return nil, decErr
			}
			if strings.TrimSpace(text) != "" {
				out = append(out, text)
			}
		}
		return out, nil
	}

	if sharedParts, err = decodeList(ev.SharedEvents, sharedSK); err != nil {
		return nil, nil, nil, fmt.Errorf("decrypt shared calendar parts: %w", err)
	}
	if calParts, err = decodeList(ev.CalendarEvents, calSK); err != nil {
		return nil, nil, nil, fmt.Errorf("decrypt calendar parts: %w", err)
	}
	if attendeeParts, err = decodeList(ev.AttendeesEvents, sharedSK); err != nil {
		return nil, nil, nil, fmt.Errorf("decrypt attendee parts: %w", err)
	}
	return sharedParts, calParts, attendeeParts, nil
}

func decryptCalendarPart(p ProtonCalendarEventPart, sk *crypto.SessionKey) (string, error) {
	switch p.Type {
	case ProtonCalCardClear, ProtonCalCardSigned:
		return p.Data, nil
	case ProtonCalCardEncrypted, ProtonCalCardEncryptedAndSigned:
		if sk == nil {
			return "", errors.New("missing session key for encrypted calendar event part")
		}
		raw, err := base64.StdEncoding.DecodeString(p.Data)
		if err != nil {
			return "", fmt.Errorf("base64 decode encrypted calendar part: %w", err)
		}
		plain, err := sk.Decrypt(raw)
		if err != nil {
			return "", fmt.Errorf("decrypt calendar part: %w", err)
		}
		return plain.GetString(), nil
	default:
		return "", fmt.Errorf("unknown proton calendar part type %d", p.Type)
	}
}

// ProtonEventPlainParts holds the split iCalendar VEVENT strings ready to sign and encrypt.
type ProtonEventPlainParts struct {
	SharedSigned       string
	SharedEncrypted    string
	CalendarSigned     string
	CalendarEncrypted  string
	AttendeesEncrypted string
	AttendeesClear     []ProtonSyncAttendee
	Notifications      *[]ProtonCalendarNotification
	Color              *string
	IsOrganizer        int
	Permissions        int
}

// EncryptCalendarEventParts signs and encrypts split VEVENT parts into a ProtonSyncEventData payload.
// On updates (isUpdate=true), existingAddrKP/existingSharedKP/existingCalKP are decrypted to reuse
// Proton's existing session keys without sending replacement key packets, and an unwrap failure
// returns an error rather than silently minting a new key.
func EncryptCalendarEventParts(
	parts ProtonEventPlainParts,
	calKR *crypto.KeyRing,
	calPrimaryKR *crypto.KeyRing,
	addrSignKR *crypto.KeyRing,
	existingAddrKP string,
	existingSharedKP string,
	existingCalKP string,
	isUpdate bool,
) (*ProtonSyncEventData, error) {
	signKR, err := addrSignKR.FirstKey()
	if err != nil {
		return nil, fmt.Errorf("get signing address key: %w", err)
	}

	var (
		sharedSK    *crypto.SessionKey
		sharedKPB64 string
		calSK       *crypto.SessionKey
		calKPB64    string
	)

	if existingAddrKP != "" && addrSignKR != nil {
		if kp, decErr := base64.StdEncoding.DecodeString(existingAddrKP); decErr == nil {
			sharedSK, _ = addrSignKR.DecryptSessionKey(kp)
		}
	}
	if sharedSK == nil && existingSharedKP != "" && calKR != nil {
		if kp, decErr := base64.StdEncoding.DecodeString(existingSharedKP); decErr == nil {
			sharedSK, _ = calKR.DecryptSessionKey(kp)
		}
	}
	if sharedSK == nil {
		if isUpdate && (existingAddrKP != "" || existingSharedKP != "") {
			return nil, errors.New("cannot update calendar event: failed to unwrap existing shared session key")
		}
		sharedSK, err = crypto.GenerateSessionKey()
		if err != nil {
			return nil, err
		}
		kp, err := calPrimaryKR.EncryptSessionKey(sharedSK)
		if err != nil {
			sharedSK.Clear()
			return nil, fmt.Errorf("encrypt shared session key: %w", err)
		}
		sharedKPB64 = base64.StdEncoding.EncodeToString(kp)
	}
	defer sharedSK.Clear()

	if parts.CalendarEncrypted != "" {
		if existingCalKP != "" && calKR != nil {
			if kp, decErr := base64.StdEncoding.DecodeString(existingCalKP); decErr == nil {
				calSK, _ = calKR.DecryptSessionKey(kp)
			}
		}
		if calSK == nil {
			if isUpdate && existingCalKP != "" {
				return nil, errors.New("cannot update calendar event: failed to unwrap existing calendar session key")
			}
			calSK, err = crypto.GenerateSessionKey()
			if err != nil {
				return nil, err
			}
			kp, err := calPrimaryKR.EncryptSessionKey(calSK)
			if err != nil {
				calSK.Clear()
				return nil, fmt.Errorf("encrypt calendar session key: %w", err)
			}
			calKPB64 = base64.StdEncoding.EncodeToString(kp)
		}
		defer calSK.Clear()
	}

	signPart := func(plain string) (ProtonSyncEventPart, error) {
		sig, err := signKR.SignDetached(crypto.NewPlainMessage([]byte(plain)))
		if err != nil {
			return ProtonSyncEventPart{}, err
		}
		armSig, err := sig.GetArmored()
		if err != nil {
			return ProtonSyncEventPart{}, err
		}
		return ProtonSyncEventPart{
			Type:      ProtonCalCardSigned,
			Data:      plain,
			Signature: armSig,
		}, nil
	}

	encryptPart := func(plain string, sk *crypto.SessionKey) (ProtonSyncEventPart, error) {
		pm := crypto.NewPlainMessage([]byte(plain))
		dataPacket, err := sk.Encrypt(pm)
		if err != nil {
			return ProtonSyncEventPart{}, err
		}
		sig, err := signKR.SignDetached(pm)
		if err != nil {
			return ProtonSyncEventPart{}, err
		}
		armSig, err := sig.GetArmored()
		if err != nil {
			return ProtonSyncEventPart{}, err
		}
		return ProtonSyncEventPart{
			Type:      ProtonCalCardEncryptedAndSigned,
			Data:      base64.StdEncoding.EncodeToString(dataPacket),
			Signature: armSig,
		}, nil
	}

	out := &ProtonSyncEventData{
		Permissions:     parts.Permissions,
		IsOrganizer:     parts.IsOrganizer,
		SharedKeyPacket: sharedKPB64,
		Notifications:   parts.Notifications,
		Color:           parts.Color,
	}
	if out.Permissions == 0 {
		out.Permissions = 3 // DEFAULT_ATTENDEE_PERMISSIONS (SEE | INVITE)
	}

	if parts.SharedSigned != "" {
		sp, err := signPart(parts.SharedSigned)
		if err != nil {
			return nil, fmt.Errorf("sign shared event part: %w", err)
		}
		out.SharedEventContent = append(out.SharedEventContent, sp)
	}
	if parts.SharedEncrypted != "" {
		ep, err := encryptPart(parts.SharedEncrypted, sharedSK)
		if err != nil {
			return nil, fmt.Errorf("encrypt shared event part: %w", err)
		}
		out.SharedEventContent = append(out.SharedEventContent, ep)
	}

	if parts.CalendarSigned != "" {
		sp, err := signPart(parts.CalendarSigned)
		if err != nil {
			return nil, fmt.Errorf("sign calendar event part: %w", err)
		}
		out.CalendarEventContent = append(out.CalendarEventContent, sp)
	}
	if parts.CalendarEncrypted != "" {
		ep, err := encryptPart(parts.CalendarEncrypted, calSK)
		if err != nil {
			return nil, fmt.Errorf("encrypt calendar event part: %w", err)
		}
		out.CalendarKeyPacket = calKPB64
		out.CalendarEventContent = append(out.CalendarEventContent, ep)
	}

	if parts.AttendeesEncrypted != "" {
		ep, err := encryptPart(parts.AttendeesEncrypted, sharedSK)
		if err != nil {
			return nil, fmt.Errorf("encrypt attendees event part: %w", err)
		}
		out.AttendeesEventContent = []ProtonSyncEventPart{ep}
	}
	if len(parts.AttendeesClear) > 0 {
		out.Attendees = parts.AttendeesClear
	}

	return out, nil
}
