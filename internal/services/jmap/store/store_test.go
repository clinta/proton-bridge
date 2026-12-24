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
	"encoding/json"
	"net/mail"
	"testing"
	"time"

	"github.com/ProtonMail/go-proton-api"
	"github.com/stretchr/testify/require"
)

func TestStoreMailboxesAndChanges(t *testing.T) {
	ctx := t.Context()
	st, err := Open(t.TempDir(), 1024*1024)
	require.NoError(t, err)
	defer func() { _ = st.Close() }()

	initialState, err := st.State(ctx, "Mailbox")
	require.NoError(t, err)

	labels := []proton.Label{
		{ID: proton.InboxLabel, Name: "Inbox", Type: proton.LabelTypeSystem},
		{ID: proton.DraftsLabel, Name: "Drafts", Type: proton.LabelTypeSystem},
		{ID: proton.SentLabel, Name: "Sent", Type: proton.LabelTypeSystem},
		{ID: proton.TrashLabel, Name: "Trash", Type: proton.LabelTypeSystem},
		{ID: proton.AllMailLabel, Name: "All Mail", Type: proton.LabelTypeSystem}, // virtual, excluded
		{ID: proton.StarredLabel, Name: "Starred", Type: proton.LabelTypeSystem}, // mapped to $flagged, excluded
		{ID: "folder-1", Name: "Projects", Type: proton.LabelTypeFolder},
		{ID: "label-1", Name: "Urgent", Type: proton.LabelTypeLabel},
	}

	ct1, err := st.SyncMailboxes(ctx, labels)
	require.NoError(t, err)
	state1 := ct1["Mailbox"]
	require.NotEmpty(t, state1)
	require.NotEqual(t, initialState, state1)

	mboxes, notFound, _, err := st.GetMailboxes(ctx, nil, false)
	require.NoError(t, err)
	require.Empty(t, notFound)
	require.Len(t, mboxes, 6) // Inbox, Drafts, Sent, Trash, folder-1, label-1

	// Wrong epoch returns ErrCannotCalculateChanges (simulating wiped/rebuilt cache DB).
	_, err = st.GetChanges(ctx, "Mailbox", "deadbeef:0", 100)
	require.ErrorIs(t, err, ErrCannotCalculateChanges)

	// Paginated changes with maxChanges=2 must advance state cleanly.
	page1, err := st.GetChanges(ctx, "Mailbox", initialState, 2)
	require.NoError(t, err)
	require.True(t, page1.HasMoreChanges)
	require.NotEqual(t, page1.OldState, page1.NewState)
	require.Len(t, page1.Created, 2)

	page2, err := st.GetChanges(ctx, "Mailbox", page1.NewState, 100)
	require.NoError(t, err)
	require.False(t, page2.HasMoreChanges)
	require.Equal(t, state1, page2.NewState)
	require.Len(t, page2.Created, 4)

	// Created then destroyed within the same window cancels out.
	_, _, err = st.UpsertMailbox(ctx, proton.Label{ID: "temp-1", Name: "Temp", Type: proton.LabelTypeFolder})
	require.NoError(t, err)
	ct3, err := st.DeleteMailbox(ctx, "temp-1")
	require.NoError(t, err)
	state3 := ct3["Mailbox"]

	delta, err := st.GetChanges(ctx, "Mailbox", state1, 100)
	require.NoError(t, err)
	require.Equal(t, state3, delta.NewState)
	require.Empty(t, delta.Created)
	require.Empty(t, delta.Updated)
	require.Empty(t, delta.Destroyed)
}

func TestStoreFullHistoryFTS5AndQueries(t *testing.T) {
	ctx := t.Context()
	st, err := Open(t.TempDir(), 1024*1024)
	require.NoError(t, err)
	defer func() { _ = st.Close() }()

	_, err = st.SyncMailboxes(ctx, []proton.Label{
		{ID: proton.InboxLabel, Name: "Inbox", Type: proton.LabelTypeSystem},
		{ID: proton.ArchiveLabel, Name: "Archive", Type: proton.LabelTypeSystem},
		{ID: proton.TrashLabel, Name: "Trash", Type: proton.LabelTypeSystem},
	})
	require.NoError(t, err)

	exposed, err := st.GetMailboxIDSet(ctx)
	require.NoError(t, err)

	oldTime := time.Date(2019, 3, 15, 10, 0, 0, 0, time.UTC).Unix()
	newTime := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC).Unix()

	oldMeta := proton.MessageMetadata{
		ID:         "msg-2019",
		AddressID:  "addr-1",
		LabelIDs:   []string{proton.ArchiveLabel, proton.AllMailLabel},
		ExternalID: "2019-tax@example.com",
		Subject:    "2019 Tax Receipt",
		Sender:     &mail.Address{Name: "CPA Office", Address: "cpa@taxes.example"},
		ToList:     []*mail.Address{{Address: "alice@clinta.me"}},
		Time:       oldTime,
		Size:       4096,
		Unread:     false,
	}
	newMeta := proton.MessageMetadata{
		ID:             "msg-2026",
		AddressID:      "addr-1",
		LabelIDs:       []string{proton.InboxLabel, proton.StarredLabel, proton.AllMailLabel},
		ExternalID:     "2026-plan@example.com",
		Subject:        "Weekend Plans",
		Sender:         &mail.Address{Name: "Bob", Address: "bob@clinta.me"},
		ToList:         []*mail.Address{{Address: "alice@clinta.me"}},
		Time:           newTime,
		Size:           1024,
		Unread:         true,
		NumAttachments: 1,
	}
	trashMeta := proton.MessageMetadata{
		ID:         "msg-trash",
		AddressID:  "addr-1",
		LabelIDs:   []string{proton.TrashLabel},
		ExternalID: "trash@example.com",
		Subject:    "Deleted Tax Receipt",
		Sender:     &mail.Address{Address: "spam@bad.example"},
		Time:       newTime - 100,
		Size:       512,
		Unread:     false,
	}

	_, err = st.UpsertEmailMetadataBatch(ctx, []EmailRecord{
		EmailFromProtonMetadata(oldMeta, "conv-old", exposed),
		EmailFromProtonMetadata(newMeta, "conv-new", exposed),
		EmailFromProtonMetadata(trashMeta, "conv-trash", exposed),
	})
	require.NoError(t, err)

	// Unhydrated list returns newest first.
	unhydrated, err := st.ListUnhydratedEmailIDs(ctx, 10)
	require.NoError(t, err)
	require.Equal(t, []string{"msg-2026", "msg-trash", "msg-2019"}, unhydrated)

	// Hydrate all 3 messages (100% full history).
	require.NoError(t, st.UpdateEmailBody(ctx, "msg-2019", HydratedBody{
		RawHeaders: "Message-ID: <2019-tax@example.com>\r\nX-Custom-Tag: ScheduleC\r\n",
		BodyPlain:  "Attached is your 2019 Schedule C deduction summary for quantum-widget.",
		BodyText:   "Attached is your 2019 Schedule C deduction summary for quantum-widget.",
		Preview:    "Attached is your 2019 Schedule C deduction summary",
	}))
	require.NoError(t, st.UpdateEmailBody(ctx, "msg-2026", HydratedBody{
		RawHeaders:    "Message-ID: <2026-plan@example.com>\r\n",
		BodyPlain:     "Let's hike on Saturday morning.",
		BodyText:      "Let's hike on Saturday morning.",
		Preview:       "Let's hike on Saturday morning.",
		HasAttachment: true,
	}))
	require.NoError(t, st.UpdateEmailBody(ctx, "msg-trash", HydratedBody{
		RawHeaders: "Message-ID: <trash@example.com>\r\n",
		BodyPlain:  "quantum-widget in trash",
		BodyText:   "quantum-widget in trash",
		Preview:    "quantum-widget in trash",
	}))

	hydrated, total, err := st.HydrationStats(ctx)
	require.NoError(t, err)
	require.Equal(t, 3, hydrated)
	require.Equal(t, 3, total)

	// FTS5 body search excluding Trash (Flectar's exact pattern) finds the 2019 message!
	filter := json.RawMessage(`{
		"operator": "AND",
		"conditions": [
			{"text": "quantum-widget"},
			{"inMailboxOtherThan": ["3"]}
		]
	}`)
	res, err := st.QueryEmails(ctx, EmailQueryParams{
		Filter:         filter,
		Sort:           []Comparator{{Property: "receivedAt", IsAscending: false}},
		CalculateTotal: true,
	})
	require.NoError(t, err)
	require.Equal(t, []string{"msg-2019"}, res.IDs)
	require.NotNil(t, res.Total)
	require.Equal(t, 1, *res.Total)

	// Header Message-ID query works cleanly.
	midRes, err := st.QueryEmails(ctx, EmailQueryParams{
		Filter: json.RawMessage(`{"header": ["Message-ID", "<2019-tax@example.com>"]}`),
	})
	require.NoError(t, err)
	require.Equal(t, []string{"msg-2019"}, midRes.IDs)

	// Unread + Starred + HasAttachment query matches msg-2026.
	starRes, err := st.QueryEmails(ctx, EmailQueryParams{
		Filter: json.RawMessage(`{"notKeyword": "$seen", "hasKeyword": "$flagged", "hasAttachment": true}`),
	})
	require.NoError(t, err)
	require.Equal(t, []string{"msg-2026"}, starRes.IDs)
}

func TestStoreBlobsAndLRUEviction(t *testing.T) {
	st, err := Open(t.TempDir(), 100) // tiny 100-byte cache cap
	require.NoError(t, err)
	defer func() { _ = st.Close() }()

	blobID, size, err := st.SaveUpload([]byte("hello world"), "text/plain")
	require.NoError(t, err)
	require.Equal(t, int64(11), size)

	data, ct, err := st.ReadUpload(blobID)
	require.NoError(t, err)
	require.Equal(t, "hello world", string(data))
	require.Equal(t, "text/plain", ct)

	// Put 3 blobs of 45 bytes each -> exceeds 100 bytes and evicts oldest down to <= 80 bytes.
	require.NoError(t, st.PutBlobCache("k1", make([]byte, 45)))
	time.Sleep(15 * time.Millisecond)
	require.NoError(t, st.PutBlobCache("k2", make([]byte, 45)))
	time.Sleep(15 * time.Millisecond)
	require.NoError(t, st.PutBlobCache("k3", make([]byte, 45)))

	_, ok1, err := st.GetBlobCache("k1")
	require.NoError(t, err)
	require.False(t, ok1, "oldest entry should have been evicted")

	_, ok3, err := st.GetBlobCache("k3")
	require.NoError(t, err)
	require.True(t, ok3, "newest entry should remain cached")
}

func TestOrphanMailboxFallback(t *testing.T) {
	ctx := t.Context()
	st, err := Open(t.TempDir(), 0)
	require.NoError(t, err)
	defer func() { _ = st.Close() }()

	_, err = st.SyncMailboxes(ctx, []proton.Label{
		{ID: proton.InboxLabel, Name: "Inbox", Type: proton.LabelTypeSystem},
		{ID: proton.DraftsLabel, Name: "Drafts", Type: proton.LabelTypeSystem},
		{ID: proton.SentLabel, Name: "Sent", Type: proton.LabelTypeSystem},
		{ID: proton.ArchiveLabel, Name: "Archive", Type: proton.LabelTypeSystem},
		{ID: "lbl-custom", Name: "Custom", Type: proton.LabelTypeFolder},
	})
	require.NoError(t, err)
	exposed, err := st.GetMailboxIDSet(ctx)
	require.NoError(t, err)

	// Message with only AllMail + unexposed system label (e.g. Snoozed=16) must fall back to Archive.
	rec := EmailFromProtonMetadata(proton.MessageMetadata{
		ID:       "m-virtual-only",
		LabelIDs: []string{proton.AllMailLabel, "16"},
		Flags:    proton.MessageFlagReceived,
		Time:     1700000000,
	}, "conv-1", exposed)
	require.Equal(t, []string{proton.ArchiveLabel}, rec.MailboxIDs)

	// Sent message with only AllSent + AllMail must fall back to Sent.
	recSent := EmailFromProtonMetadata(proton.MessageMetadata{
		ID:       "m-sent-only",
		LabelIDs: []string{proton.AllMailLabel, proton.AllSentLabel},
		Flags:    proton.MessageFlagSent,
		Time:     1700000001,
	}, "conv-2", exposed)
	require.Equal(t, []string{proton.SentLabel}, recSent.MailboxIDs)

	// Deleting the only custom mailbox of an email reassigns it to Archive instead of leaving mailboxIds empty.
	recCustom := EmailFromProtonMetadata(proton.MessageMetadata{
		ID:       "m-custom-only",
		LabelIDs: []string{proton.AllMailLabel, "lbl-custom"},
		Flags:    proton.MessageFlagReceived,
		Time:     1700000002,
	}, "conv-3", exposed)
	_, err = st.UpsertEmailMetadata(ctx, recCustom, false)
	require.NoError(t, err)

	_, err = st.DeleteMailbox(ctx, "lbl-custom")
	require.NoError(t, err)

	got, _, _, err := st.GetEmails(ctx, []string{"m-custom-only"})
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, []string{proton.ArchiveLabel}, got[0].MailboxIDs)
}
