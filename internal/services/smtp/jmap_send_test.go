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

package smtp

import (
	"net/mail"
	"strings"
	"testing"

	"github.com/ProtonMail/go-proton-api"
	"github.com/stretchr/testify/require"
)

func TestParseOutboundMIMEStripsBCCHeaders(t *testing.T) {
	raw := strings.Join([]string{
		"From: Alice <alice@example.test>",
		"To: Bob <bob@example.test>",
		"Cc: Carol <carol@example.test>",
		"Bcc: Secret <secret@example.test>",
		"RESENT-BCC: Hidden <hidden@example.test>",
		"Subject: Confidential",
		"Content-Type: text/plain; charset=utf-8",
		"",
		"Hello Bob and Carol!",
	}, "\r\n")

	parsed, err := parseOutboundMIME([]byte(raw), false, "", "")
	require.NoError(t, err)

	mimeOut := string(parsed.MIMEBody)
	require.Contains(t, mimeOut, "bob@example.test")
	require.Contains(t, mimeOut, "carol@example.test")
	require.NotContains(t, strings.ToLower(mimeOut), "secret@example.test")
	require.NotContains(t, strings.ToLower(mimeOut), "hidden@example.test")
	require.NotContains(t, strings.ToLower(mimeOut), "\nbcc:")
	require.NotContains(t, strings.ToLower(mimeOut), "\nresent-bcc:")
}

func TestSelectRecipientAddressesRespectsExplicitEnvelope(t *testing.T) {
	draft := proton.Message{
		MessageMetadata: proton.MessageMetadata{
			ToList:  []*mail.Address{{Address: "bob@example.test"}},
			CCList:  []*mail.Address{{Address: "carol@example.test"}},
			BCCList: []*mail.Address{{Address: "secret@example.test"}},
		},
	}

	// Explicit subset envelope must NOT union with draft To/Cc/Bcc.
	got, err := selectRecipientAddresses(draft, []string{"carol@example.test", "CAROL@example.test"}, true)
	require.NoError(t, err)
	require.Equal(t, []string{"carol@example.test"}, got)

	// Explicit empty envelope must fail instead of falling back to draft recipients.
	_, err = selectRecipientAddresses(draft, nil, true)
	require.ErrorIs(t, err, ErrInvalidListOfRecipients)

	// Implicit envelope (nil envelope) falls back to draft To/Cc/Bcc.
	got, err = selectRecipientAddresses(draft, nil, false)
	require.NoError(t, err)
	require.Equal(t, []string{"bob@example.test", "carol@example.test", "secret@example.test"}, got)
}
