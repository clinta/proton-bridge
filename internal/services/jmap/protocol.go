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
	"encoding/json"
	"fmt"
)

const (
	CapCore       = "urn:ietf:params:jmap:core"
	CapMail       = "urn:ietf:params:jmap:mail"
	CapSubmission = "urn:ietf:params:jmap:submission"
	CapContacts   = "urn:ietf:params:jmap:contacts"
	CapCalendars  = "urn:ietf:params:jmap:calendars"

	DataTypeMailbox         = "Mailbox"
	DataTypeEmail           = "Email"
	DataTypeThread          = "Thread"
	DataTypeIdentity        = "Identity"
	DataTypeEmailSubmission = "EmailSubmission"
	DataTypeAddressBook         = "AddressBook"
	DataTypeContactCard         = "ContactCard"
	DataTypeCalendar            = "Calendar"
	DataTypeCalendarEvent       = "CalendarEvent"
	DataTypeParticipantIdentity = "ParticipantIdentity"

	DefaultAddressBookID = "default"

	MaxSizeUpload              = 25 * 1024 * 1024 // 25 MiB (Proton limit)
	MaxConcurrentUpload        = 4
	MaxSizeRequest             = 10 * 1024 * 1024 // 10 MiB
	MaxConcurrentRequests      = 8
	MaxCallsInRequest          = 32
	MaxObjectsInGet            = 500
	MaxObjectsInSet            = 500
	MaxMailboxDepth            = 10
	MaxSizeMailboxName         = 255
	MaxSizeAttachmentsPerEmail = 25 * 1024 * 1024
)

// RFC 7807 Problem Details URNs (RFC 8620 §3.6.1).
const (
	ProblemUnknownCapability = "urn:ietf:params:jmap:error:unknownCapability"
	ProblemNotJSON           = "urn:ietf:params:jmap:error:notJSON"
	ProblemNotRequest        = "urn:ietf:params:jmap:error:notRequest"
	ProblemLimit             = "urn:ietf:params:jmap:error:limit"
)

// ProblemDetails is an RFC 7807 / RFC 8620 §3.6.1 request-level error payload.
type ProblemDetails struct {
	Type   string `json:"type"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
	Limit  string `json:"limit,omitempty"`
}

// Session represents an RFC 8620 §2 JMAP Session resource.
type Session struct {
	Capabilities    map[string]any     `json:"capabilities"`
	Accounts        map[string]Account `json:"accounts"`
	PrimaryAccounts map[string]string  `json:"primaryAccounts"`
	Username        string             `json:"username"`
	APIURL          string             `json:"apiUrl"`
	DownloadURL     string             `json:"downloadUrl"`
	UploadURL       string             `json:"uploadUrl"`
	EventSourceURL  string             `json:"eventSourceUrl"`
	State           string             `json:"state"`
}

// Account is an entry in Session.Accounts (RFC 8620 §2).
type Account struct {
	Name                string         `json:"name"`
	IsPersonal          bool           `json:"isPersonal"`
	IsReadOnly          bool           `json:"isReadOnly"`
	AccountCapabilities map[string]any `json:"accountCapabilities"`
}

// CoreCapabilities is the urn:ietf:params:jmap:core capability object.
type CoreCapabilities struct {
	MaxSizeUpload         int      `json:"maxSizeUpload"`
	MaxConcurrentUpload   int      `json:"maxConcurrentUpload"`
	MaxSizeRequest        int      `json:"maxSizeRequest"`
	MaxConcurrentRequests int      `json:"maxConcurrentRequests"`
	MaxCallsInRequest     int      `json:"maxCallsInRequest"`
	MaxObjectsInGet       int      `json:"maxObjectsInGet"`
	MaxObjectsInSet       int      `json:"maxObjectsInSet"`
	CollationAlgorithms   []string `json:"collationAlgorithms"`
}

// MailCapabilities is the urn:ietf:params:jmap:mail capability object.
type MailCapabilities struct {
	MaxMailboxesPerEmail       *int     `json:"maxMailboxesPerEmail"`
	MaxMailboxDepth            *int     `json:"maxMailboxDepth"`
	MaxSizeMailboxName         int      `json:"maxSizeMailboxName"`
	MaxSizeAttachmentsPerEmail int      `json:"maxSizeAttachmentsPerEmail"`
	EmailQuerySortOptions      []string `json:"emailQuerySortOptions"`
	MayCreateTopLevelMailbox   bool     `json:"mayCreateTopLevelMailbox"`
}

// SubmissionCapabilities is the urn:ietf:params:jmap:submission capability object.
type SubmissionCapabilities struct {
	MaxDelayedSend       int                 `json:"maxDelayedSend"`
	SubmissionExtensions map[string][]string `json:"submissionExtensions"`
}

// ContactsCapabilities is the urn:ietf:params:jmap:contacts account capability object (RFC 9610 §1.4.1).
type ContactsCapabilities struct {
	MaxAddressBooksPerCard *int `json:"maxAddressBooksPerCard"`
	MayCreateAddressBook   bool `json:"mayCreateAddressBook"`
}

// CalendarsCapabilities is the urn:ietf:params:jmap:calendars account capability object.
type CalendarsCapabilities struct {
	MinDateTime              string `json:"minDateTime"`
	MaxDateTime              string `json:"maxDateTime"`
	MaxExpandedQueryDuration string `json:"maxExpandedQueryDuration"`
	MaxParticipantsPerEvent  int    `json:"maxParticipantsPerEvent"`
	MayCreateCalendar        bool   `json:"mayCreateCalendar"`
}

// Request is an RFC 8620 §3.3 JMAP API Request object.
type Request struct {
	Using       []string          `json:"using"`
	MethodCalls []Invocation      `json:"methodCalls"`
	CreatedIDs  map[string]string `json:"createdIds,omitempty"`
}

// Response is an RFC 8620 §3.4 JMAP API Response object.
type Response struct {
	MethodResponses []Invocation      `json:"methodResponses"`
	CreatedIDs      map[string]string `json:"createdIds,omitempty"`
	SessionState    string            `json:"sessionState"`
}

// Invocation is a 3-element JMAP tuple: [name, arguments, callId].
type Invocation struct {
	Name   string
	Args   json.RawMessage
	CallID string
}

// UnmarshalJSON decodes a 3-element JSON array into Invocation.
func (inv *Invocation) UnmarshalJSON(data []byte) error {
	var raw []json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if len(raw) != 3 {
		return fmt.Errorf("invocation must have 3 elements, got %d", len(raw))
	}
	if err := json.Unmarshal(raw[0], &inv.Name); err != nil {
		return fmt.Errorf("invocation name: %w", err)
	}
	inv.Args = raw[1]
	if err := json.Unmarshal(raw[2], &inv.CallID); err != nil {
		return fmt.Errorf("invocation callId: %w", err)
	}
	return nil
}

// MarshalJSON encodes Invocation as a 3-element JSON array.
func (inv Invocation) MarshalJSON() ([]byte, error) {
	args := inv.Args
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	return json.Marshal([]any{inv.Name, args, inv.CallID})
}

// MethodError is an RFC 8620 §3.6.2 method-level error.
type MethodError struct {
	Type        string `json:"type"`
	Description string `json:"description,omitempty"`
}

func (e *MethodError) Error() string {
	if e.Description != "" {
		return e.Type + ": " + e.Description
	}
	return e.Type
}

func newMethodError(typ, desc string) *MethodError {
	return &MethodError{Type: typ, Description: desc}
}

// SetError is an RFC 8620 §5.3 per-object error in /set responses.
type SetError struct {
	Type        string   `json:"type"`
	Description string   `json:"description,omitempty"`
	Properties  []string `json:"properties,omitempty"`
}

// ResultReference is an RFC 8620 §3.7 back-reference object.
type ResultReference struct {
	ResultOf string `json:"resultOf"`
	Name     string `json:"name"`
	Path     string `json:"path"`
}

// UploadResponse is the RFC 8620 §6.1 upload response JSON.
type UploadResponse struct {
	AccountID string `json:"accountId"`
	BlobID    string `json:"blobId"`
	Type      string `json:"type"`
	Size      int64  `json:"size"`
}

// StateChange is the RFC 8620 §7.1 push payload.
type StateChange struct {
	Type    string                       `json:"@type"`
	Changed map[string]map[string]string `json:"changed"`
}
