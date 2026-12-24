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

package protonraw

import (
	"net/http"
	"testing"

	"github.com/ProtonMail/go-proton-api"
	"github.com/stretchr/testify/require"
)

func TestHookObservesConversationIDsPassiveMessagesAndCoreExtras(t *testing.T) {
	h := NewHook()

	var (
		gotMsg    proton.Message
		gotConvID string
		gotExtras CoreEventExtras
	)
	h.SetMessageObserver(func(msg proton.Message, conversationID string) {
		gotMsg = msg
		gotConvID = conversationID
	})
	h.SetCoreExtrasObserver(func(extras CoreEventExtras) {
		gotExtras = extras
	})

	// 1. Metadata list response.
	h.observeResponse(http.MethodPost, "https://mail-api.proton.me/mail/v4/messages", []byte(`{
		"Code": 1000,
		"Messages": [
			{"ID": "m1", "ConversationID": "c1"},
			{"ID": "m2", "ConversationID": "c1"}
		]
	}`))
	cid, ok := h.LookupConversationID("m1")
	require.True(t, ok)
	require.Equal(t, "c1", cid)

	// 2. Single message fetch (e.g. from IMAP sync).
	h.observeResponse(http.MethodGet, "https://mail-api.proton.me/mail/v4/messages/m3", []byte(`{
		"Code": 1000,
		"Message": {
			"ID": "m3",
			"ConversationID": "c3",
			"Subject": "Hello",
			"Body": "-----BEGIN PGP MESSAGE-----\nfake\n-----END PGP MESSAGE-----"
		}
	}`))
	require.Equal(t, "m3", gotMsg.ID)
	require.Equal(t, "c3", gotConvID)

	// 3. Core event loop payload containing Contacts and CalendarMembers.
	h.observeResponse(http.MethodGet, "https://mail-api.proton.me/core/v4/events/ev1", []byte(`{
		"Code": 1000,
		"EventID": "ev2",
		"Messages": [{"ID": "m4", "Action": 1, "Message": {"ID": "m4", "ConversationID": "c4"}}],
		"Contacts": [{"ID": "contact-1", "Action": 1}],
		"CalendarMembers": [{"ID": "member-1", "Action": 2}]
	}`))
	cid4, ok := h.LookupConversationID("m4")
	require.True(t, ok)
	require.Equal(t, "c4", cid4)
	require.Equal(t, "ev2", gotExtras.EventID)
	require.NotEmpty(t, gotExtras.Contacts)
	require.NotEmpty(t, gotExtras.CalendarMembers)
}
