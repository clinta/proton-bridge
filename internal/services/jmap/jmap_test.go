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
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/gluon/async"
	"github.com/ProtonMail/gluon/rfc822"
	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/jmap/store"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/useridentity"
	"github.com/ProtonMail/proton-bridge/v3/internal/usertypes"
	"github.com/ProtonMail/proton-bridge/v3/pkg/algo"
	"github.com/bradenaw/juniper/iterator"
	"github.com/bradenaw/juniper/stream"
	"github.com/stretchr/testify/require"
)

// --- Fake providers and Proton Mail API for full end-to-end JMAP tests ---

type staticSecret []byte

func (s staticSecret) BridgePass() []byte { return s }
func (s staticSecret) KeyPass() []byte    { return s }

type fakeIdentityProvider struct {
	user  proton.User
	addrs []proton.Address
}

func (f fakeIdentityProvider) GetUser(context.Context) (proton.User, error)         { return f.user, nil }
func (f fakeIdentityProvider) GetAddresses(context.Context) ([]proton.Address, error) { return f.addrs, nil }

type fakeMailClient struct {
	mu              sync.Mutex
	kr              *crypto.KeyRing
	labels          []proton.Label
	messages        map[string]proton.Message
	attachments     map[string][]byte // encrypted data packet bytes
	deletedIDs      []string
	nextDraftSeq    int
	sendCount       int
	lastEnvTo       []string
	lastExplicitEnv bool
	lastDraftRaw    []byte
	sendDelay       time.Duration
}

func newFakeMailClient(t *testing.T, kr *crypto.KeyRing) *fakeMailClient {
	t.Helper()
	return &fakeMailClient{
		kr: kr,
		labels: []proton.Label{
			{ID: proton.InboxLabel, Name: "Inbox", Type: proton.LabelTypeSystem},
			{ID: proton.DraftsLabel, Name: "Drafts", Type: proton.LabelTypeSystem},
			{ID: proton.SentLabel, Name: "Sent", Type: proton.LabelTypeSystem},
			{ID: proton.ArchiveLabel, Name: "Archive", Type: proton.LabelTypeSystem},
			{ID: proton.SpamLabel, Name: "Spam", Type: proton.LabelTypeSystem},
			{ID: proton.TrashLabel, Name: "Trash", Type: proton.LabelTypeSystem},
			{ID: proton.AllMailLabel, Name: "All Mail", Type: proton.LabelTypeSystem},
			{ID: proton.StarredLabel, Name: "Starred", Type: proton.LabelTypeSystem},
			{ID: "folder-work", Name: "Work", Type: proton.LabelTypeFolder},
			{ID: "label-vip", Name: "VIP", Type: proton.LabelTypeLabel},
		},
		messages:    make(map[string]proton.Message),
		attachments: make(map[string][]byte),
	}
}

func (f *fakeMailClient) addEncryptedMessage(t *testing.T, msg proton.Message, plainBody string, attPlain map[string][]byte) {
	t.Helper()
	enc, err := f.kr.Encrypt(crypto.NewPlainMessageFromString(plainBody), nil)
	require.NoError(t, err)
	arm, err := enc.GetArmored()
	require.NoError(t, err)
	msg.Body = arm

	for i, att := range msg.Attachments {
		if raw, ok := attPlain[att.ID]; ok {
			encAtt, err := f.kr.EncryptAttachment(crypto.NewPlainMessage(raw), att.Name)
			require.NoError(t, err)
			msg.Attachments[i].KeyPackets = base64.StdEncoding.EncodeToString(encAtt.KeyPacket)
			f.attachments[att.ID] = encAtt.DataPacket
		}
	}

	f.mu.Lock()
	f.messages[msg.ID] = msg
	f.mu.Unlock()
}

func (f *fakeMailClient) GetLabels(_ context.Context, _ ...proton.LabelType) ([]proton.Label, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.labels), nil
}

func (f *fakeMailClient) CreateLabel(_ context.Context, req proton.CreateLabelReq) (proton.Label, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	lbl := proton.Label{
		ID:       "lbl-" + strings.ToLower(req.Name),
		ParentID: req.ParentID,
		Name:     req.Name,
		Color:    req.Color,
		Type:     req.Type,
	}
	f.labels = append(f.labels, lbl)
	return lbl, nil
}

func (f *fakeMailClient) UpdateLabel(_ context.Context, labelID string, req proton.UpdateLabelReq) (proton.Label, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, l := range f.labels {
		if l.ID == labelID {
			f.labels[i].Name = req.Name
			f.labels[i].ParentID = req.ParentID
			f.labels[i].Color = req.Color
			return f.labels[i], nil
		}
	}
	return proton.Label{}, errors.New("not found")
}

func (f *fakeMailClient) DeleteLabel(_ context.Context, labelID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.labels = slices.DeleteFunc(f.labels, func(l proton.Label) bool { return l.ID == labelID })
	return nil
}

func (f *fakeMailClient) GetMessageMetadataPage(_ context.Context, page, pageSize int, filter proton.MessageFilter) ([]proton.MessageMetadata, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if page > 0 {
		return nil, nil
	}
	all := make([]proton.MessageMetadata, 0, len(f.messages))
	for _, m := range f.messages {
		all = append(all, m.MessageMetadata)
	}
	slices.SortFunc(all, func(a, b proton.MessageMetadata) int {
		if filter.Desc {
			if a.Time != b.Time {
				if a.Time > b.Time {
					return -1
				}
				return 1
			}
			return strings.Compare(b.ID, a.ID)
		}
		if a.Time != b.Time {
			if a.Time < b.Time {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})

	start := 0
	if filter.EndID != "" {
		idx := slices.IndexFunc(all, func(m proton.MessageMetadata) bool { return m.ID == filter.EndID })
		if idx < 0 {
			return nil, nil
		}
		// Mirror Proton API behavior: EndID is returned again as the first element of the page.
		start = idx
	}
	end := min(start+pageSize, len(all))
	if pageSize <= 0 {
		end = len(all)
	}
	return all[start:end], nil
}

func (f *fakeMailClient) GetMessage(_ context.Context, messageID string) (proton.Message, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.messages[messageID]
	if !ok {
		return proton.Message{}, &proton.APIError{Status: http.StatusUnprocessableEntity, Message: "not found"}
	}
	return m, nil
}

func (f *fakeMailClient) GetFullMessage(_ context.Context, messageID string, _ proton.Scheduler, _ proton.AttachmentAllocator) (proton.FullMessage, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.messages[messageID]
	if !ok {
		return proton.FullMessage{}, &proton.APIError{Status: http.StatusUnprocessableEntity, Message: "not found"}
	}
	attData := make([][]byte, len(m.Attachments))
	for i, att := range m.Attachments {
		attData[i] = f.attachments[att.ID]
	}
	return proton.FullMessage{Message: m, AttData: attData}, nil
}

func (f *fakeMailClient) GetAttachment(_ context.Context, attachmentID string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.attachments[attachmentID]
	if !ok {
		return nil, errors.New("attachment not found")
	}
	return b, nil
}

func (f *fakeMailClient) MarkMessagesRead(_ context.Context, ids ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		if m, ok := f.messages[id]; ok {
			m.Unread = false
			f.messages[id] = m
		}
	}
	return nil
}

func (f *fakeMailClient) MarkMessagesUnread(_ context.Context, ids ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		if m, ok := f.messages[id]; ok {
			m.Unread = true
			f.messages[id] = m
		}
	}
	return nil
}

func (f *fakeMailClient) MarkMessagesForwarded(_ context.Context, ids ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		if m, ok := f.messages[id]; ok {
			m.IsForwarded = true
			f.messages[id] = m
		}
	}
	return nil
}

func (f *fakeMailClient) MarkMessagesUnForwarded(_ context.Context, ids ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		if m, ok := f.messages[id]; ok {
			m.IsForwarded = false
			f.messages[id] = m
		}
	}
	return nil
}

func (f *fakeMailClient) LabelMessages(_ context.Context, ids []string, labelID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		if m, ok := f.messages[id]; ok {
			if !slices.Contains(m.LabelIDs, labelID) {
				m.LabelIDs = append(m.LabelIDs, labelID)
			}
			f.messages[id] = m
		}
	}
	return nil
}

func (f *fakeMailClient) UnlabelMessages(_ context.Context, ids []string, labelID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		if m, ok := f.messages[id]; ok {
			m.LabelIDs = slices.DeleteFunc(m.LabelIDs, func(l string) bool { return l == labelID })
			f.messages[id] = m
		}
	}
	return nil
}

func (f *fakeMailClient) DeleteMessage(_ context.Context, ids ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, id := range ids {
		delete(f.messages, id)
		f.deletedIDs = append(f.deletedIDs, id)
	}
	return nil
}

func (f *fakeMailClient) ImportMessages(_ context.Context, _ *crypto.KeyRing, _, _ int, reqs ...proton.ImportReq) (proton.ImportResStream, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	res := make([]proton.ImportRes, 0, len(reqs))
	for _, r := range reqs {
		f.nextDraftSeq++
		id := "imp-" + strings.Repeat("x", f.nextDraftSeq)
		enc, err := f.kr.Encrypt(crypto.NewPlainMessage(r.Message), nil)
		if err != nil {
			return nil, err
		}
		arm, err := enc.GetArmored()
		if err != nil {
			return nil, err
		}
		f.messages[id] = proton.Message{
			MessageMetadata: proton.MessageMetadata{
				ID:        id,
				AddressID: r.Metadata.AddressID,
				LabelIDs:  slices.Clone(r.Metadata.LabelIDs),
				Flags:     r.Metadata.Flags,
				Unread:    r.Metadata.Unread,
				Time:      time.Now().Unix(),
				Size:      len(r.Message),
			},
			MIMEType: rfc822.MultipartMixed,
			Body:     arm,
		}
		res = append(res, proton.ImportRes{
			APIError:  proton.APIError{Code: proton.SuccessCode},
			MessageID: id,
		})
	}
	return stream.FromIterator(iterator.Slice(res)), nil
}

func (f *fakeMailClient) CreateDraftFromRFC822(_ context.Context, identity *useridentity.State, _ []byte, _ usertypes.AddressMode, _ string, rawRFC822 []byte) (proton.Message, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextDraftSeq++
	f.lastDraftRaw = slices.Clone(rawRFC822)
	id := "draft-" + strings.Repeat("d", f.nextDraftSeq)

	m, err := mail.ReadMessage(bytes.NewReader(rawRFC822))
	subject := ""
	msgID := ""
	if err == nil {
		subject = m.Header.Get("Subject")
		msgID = strings.Trim(m.Header.Get("Message-ID"), "<>")
	}
	bodyBytes, _ := io.ReadAll(m.Body)
	enc, err := f.kr.Encrypt(crypto.NewPlainMessage(bodyBytes), nil)
	if err != nil {
		return proton.Message{}, err
	}
	arm, err := enc.GetArmored()
	if err != nil {
		return proton.Message{}, err
	}
	primary, _ := identity.GetPrimaryAddr()
	msg := proton.Message{
		MessageMetadata: proton.MessageMetadata{
			ID:         id,
			AddressID:  primary.ID,
			LabelIDs:   []string{proton.DraftsLabel, proton.AllDraftsLabel, proton.AllMailLabel},
			ExternalID: msgID,
			Subject:    subject,
			Sender:     &mail.Address{Name: primary.DisplayName, Address: primary.Email},
			Time:       time.Now().Unix(),
			Size:       len(rawRFC822),
			Unread:     false,
		},
		MIMEType: rfc822.TextPlain,
		Body:     arm,
		Header:   string(rawRFC822),
	}
	f.messages[id] = msg
	return msg, nil
}

func (f *fakeMailClient) SendExistingDraft(_ context.Context, _ *useridentity.State, _ []byte, draftID, _ string, envTo []string, explicitEnvelope bool, _ []byte) (proton.Message, error) {
	f.mu.Lock()
	delay := f.sendDelay
	f.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	msg, ok := f.messages[draftID]
	if !ok {
		return proton.Message{}, errors.New("draft not found")
	}
	f.sendCount++
	f.lastEnvTo = slices.Clone(envTo)
	f.lastExplicitEnv = explicitEnvelope
	msg.Flags = proton.MessageFlagSent
	msg.LabelIDs = []string{proton.SentLabel, proton.AllSentLabel, proton.AllMailLabel}
	msg.Unread = false
	f.messages[draftID] = msg
	return msg, nil
}

func (f *fakeMailClient) SendRawMessage(ctx context.Context, identity *useridentity.State, kp []byte, mode usertypes.AddressMode, authAddrID, fromEmail string, envTo []string, explicitEnvelope bool, rawRFC822 []byte) (proton.Message, error) {
	draft, err := f.CreateDraftFromRFC822(ctx, identity, kp, mode, authAddrID, rawRFC822)
	if err != nil {
		return proton.Message{}, err
	}
	return f.SendExistingDraft(ctx, identity, kp, draft.ID, fromEmail, envTo, explicitEnvelope, rawRFC822)
}

// --- Test harness ---

type testUserEnv struct {
	userID     string
	email      string
	bridgePass string
	acct       *AccountService
	fake       *fakeMailClient
	kr         *crypto.KeyRing
}

func setupTestUser(t *testing.T, srv *Server, userID, email, displayName, rawPass string) *testUserEnv {
	t.Helper()

	keyPass := []byte("keypass-" + userID)
	key, err := crypto.GenerateKey(displayName, email, "x25519", 0)
	require.NoError(t, err)
	lockedKey, err := key.Lock(keyPass)
	require.NoError(t, err)
	rawPriv, err := lockedKey.Serialize()
	require.NoError(t, err)
	kr, err := crypto.NewKeyRing(key)
	require.NoError(t, err)

	pUser := proton.User{
		ID:    userID,
		Name:  strings.Split(email, "@")[0],
		Email: email,
		Keys: proton.Keys{
			{ID: "uk-" + userID, PrivateKey: rawPriv, Primary: true, Active: true},
		},
	}
	pAddrs := []proton.Address{
		{
			ID:          "addr-" + userID,
			Email:       email,
			DisplayName: displayName,
			Status:      proton.AddressStatusEnabled,
			Type:        proton.AddressTypeOriginal,
			Send:        true,
			Receive:     true,
			Order:       1,
			Keys: proton.Keys{
				{ID: "ak-" + userID, PrivateKey: rawPriv, Primary: true, Active: true},
			},
		},
	}

	idState := useridentity.NewState(pUser, pAddrs, fakeIdentityProvider{user: pUser, addrs: pAddrs})
	fake := newFakeMailClient(t, kr)
	bridgePassRaw := []byte(rawPass)
	bridgePassEncoded := string(algo.B64RawEncode(bridgePassRaw))

	acct := NewAccountService(
		userID,
		nil,
		idState,
		staticSecret(bridgePassRaw),
		staticSecret(keyPass),
		nil,
		usertypes.AddressModeCombined,
		async.NoopPanicHandler{},
		srv,
	)
	acct.client = fake
	acct.sender = fake

	st, err := store.Open(acct.dataDir, srv.cfg.BlobCacheMaxBytes)
	require.NoError(t, err)
	acct.store = st
	srv.RegisterAccount(acct)

	t.Cleanup(func() {
		acct.Close()
	})

	return &testUserEnv{
		userID:     userID,
		email:      email,
		bridgePass: bridgePassEncoded,
		acct:       acct,
		fake:       fake,
		kr:         kr,
	}
}

func jmapPost(t *testing.T, url, user, pass string, reqBody any) (*http.Response, Response) {
	t.Helper()
	b, err := json.Marshal(reqBody)
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, bytes.NewReader(b))
	require.NoError(t, err)
	req.SetBasicAuth(user, pass)
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	_ = resp.Body.Close()

	var decoded Response
	if resp.StatusCode == http.StatusOK {
		require.NoError(t, json.Unmarshal(body, &decoded), "body=%s", string(body))
	}
	return resp, decoded
}

func TestDiscoveryAuthAndMultiAccountIsolation(t *testing.T) {
	srv := NewServer(Config{ListenAddr: "127.0.0.1:0", DataDir: t.TempDir()}, async.NoopPanicHandler{})
	alice := setupTestUser(t, srv, "user-alice", "alice@clinta.me", "Alice", "alice-bridge-secret")
	bob := setupTestUser(t, srv, "user-bob", "bob@clinta.me", "Bob", "bob-bridge-secret")

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Unauthenticated /.well-known/jmap redirects with 307 to /jmap/session.
	noRedirectClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/.well-known/jmap", nil)
	require.NoError(t, err)
	resp, err := noRedirectClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusTemporaryRedirect, resp.StatusCode)
	require.Equal(t, "/jmap/session", resp.Header.Get("Location"))

	// 2. Bearer probe (Flectar first attempt) gets 401 + WWW-Authenticate: Basic.
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/jmap/session", nil)
	req.Header.Set("Authorization", "Bearer "+alice.bridgePass)
	resp, err = http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	require.Contains(t, resp.Header.Get("WWW-Authenticate"), "Basic")

	// 3. Basic auth + X-Forwarded-Proto/Host (routed-policyd TLS termination) returns HTTPS session URLs.
	req, _ = http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/jmap/session", nil)
	req.SetBasicAuth(alice.email, alice.bridgePass)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "jmap.clinta.me")
	resp, err = http.DefaultClient.Do(req)
	require.NoError(t, err)
	var session Session
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&session))
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "https://jmap.clinta.me/jmap/api", session.APIURL)
	require.Equal(t, "https://jmap.clinta.me/jmap/upload/{accountId}", session.UploadURL)
	require.Equal(t, "https://jmap.clinta.me/jmap/download/{accountId}/{blobId}/{name}?type={type}", session.DownloadURL)
	require.Equal(t, "https://jmap.clinta.me/jmap/events?types={types}&closeafter={closeafter}&ping={ping}", session.EventSourceURL)
	require.Equal(t, alice.userID, session.PrimaryAccounts[CapMail])
	require.Equal(t, alice.userID, session.PrimaryAccounts[CapSubmission])

	// 4. Multi-account isolation: Alice cannot access Bob's account via API or upload.
	_, apiResp := jmapPost(t, ts.URL+"/jmap/api", alice.email, alice.bridgePass, map[string]any{
		"using": []string{CapCore, CapMail},
		"methodCalls": [][]any{
			{"Mailbox/get", map[string]any{"accountId": bob.userID}, "c0"},
		},
	})
	require.Len(t, apiResp.MethodResponses, 1)
	require.Equal(t, "error", apiResp.MethodResponses[0].Name)
	require.Contains(t, string(apiResp.MethodResponses[0].Args), "accountNotFound")

	upReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/jmap/upload/"+bob.userID, strings.NewReader("nope"))
	upReq.SetBasicAuth(alice.email, alice.bridgePass)
	upResp, err := http.DefaultClient.Do(upReq)
	require.NoError(t, err)
	_ = upResp.Body.Close()
	require.Equal(t, http.StatusForbidden, upResp.StatusCode)

	// 5. Unknown capability returns RFC 7807 Problem Details (HTTP 400).
	badResp, _ := jmapPost(t, ts.URL+"/jmap/api", alice.email, alice.bridgePass, map[string]any{
		"using":       []string{CapCore, "urn:example:unsupported"},
		"methodCalls": [][]any{},
	})
	require.Equal(t, http.StatusBadRequest, badResp.StatusCode)
	require.Contains(t, badResp.Header.Get("Content-Type"), "application/problem+json")
}

func TestMailSyncBackfillFlectarHeadersAttachmentsAndSubmission(t *testing.T) {
	ctx := t.Context()
	srv := NewServer(Config{ListenAddr: "127.0.0.1:0", DataDir: t.TempDir()}, async.NoopPanicHandler{})
	alice := setupTestUser(t, srv, "user-alice", "alice@clinta.me", "Alice", "alice-secret")

	// Seed an old 2019 message with Proton attachment + Flectar headers, plus a recent 2026 message.
	alice.acct.hook.RememberConversationID("msg-2019", "conv-42")
	alice.acct.hook.RememberConversationID("msg-2026", "conv-42")

	alice.fake.addEncryptedMessage(t, proton.Message{
		MessageMetadata: proton.MessageMetadata{
			ID:             "msg-2019",
			AddressID:      "addr-user-alice",
			LabelIDs:       []string{proton.ArchiveLabel, proton.AllMailLabel},
			ExternalID:     "old-2019@sender.example",
			Subject:        "2019 Invoice",
			Sender:         &mail.Address{Name: "Billing", Address: "billing@sender.example"},
			ToList:         []*mail.Address{{Address: "alice@clinta.me"}},
			Time:           time.Date(2019, 5, 1, 12, 0, 0, 0, time.UTC).Unix(),
			Size:           2048,
			Unread:         false,
			NumAttachments: 1,
		},
		MIMEType: rfc822.TextHTML,
		Header: "From: Billing <billing@sender.example>\r\n" +
			"To: alice@clinta.me\r\n" +
			"Subject: 2019 Invoice\r\n" +
			"Message-ID: <old-2019@sender.example>\r\n" +
			"Auto-Submitted: auto-generated\r\n" +
			"Return-Path: <bounce@sender.example>\r\n" +
			"List-Unsubscribe: <mailto:unsub@sender.example>\r\n" +
			"Date: Wed, 01 May 2019 12:00:00 +0000\r\n",
		Attachments: []proton.Attachment{
			{
				ID:          "att-pdf-1",
				Name:        "invoice-2019.pdf",
				Size:        15,
				MIMEType:    "application/pdf",
				Disposition: proton.AttachmentDisposition,
			},
		},
	}, "<p>Hello Alice, find <b>rare-2019-token</b> attached.</p>", map[string][]byte{
		"att-pdf-1": []byte("%PDF-1.4-SAMPLE"),
	})

	alice.fake.addEncryptedMessage(t, proton.Message{
		MessageMetadata: proton.MessageMetadata{
			ID:         "msg-2026",
			AddressID:  "addr-user-alice",
			LabelIDs:   []string{proton.InboxLabel, proton.AllMailLabel},
			ExternalID: "new-2026@sender.example",
			Subject:    "Re: 2019 Invoice",
			Sender:     &mail.Address{Name: "Billing", Address: "billing@sender.example"},
			ToList:     []*mail.Address{{Address: "alice@clinta.me"}},
			Time:       time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC).Unix(),
			Size:       512,
			Unread:     true,
		},
		MIMEType: rfc822.TextPlain,
		Header: "From: Billing <billing@sender.example>\r\n" +
			"Subject: Re: 2019 Invoice\r\n" +
			"Message-ID: <new-2026@sender.example>\r\n" +
			"In-Reply-To: <old-2019@sender.example>\r\n" +
			"References: <old-2019@sender.example>\r\n",
	}, "Following up on 2019 invoice.", nil)

	// Run initial metadata sync + start 100% backfill goroutine.
	require.NoError(t, alice.acct.initialSync(ctx))
	alice.acct.metaOnce.Do(func() { close(alice.acct.metaReady) })
	bfCtx, bfCancel := context.WithCancel(ctx)
	defer bfCancel()
	go alice.acct.runBackfill(bfCtx)

	// Wait until 100% of messages (including 2019) are hydrated by the background backfill.
	require.Eventually(t, func() bool {
		h, tot, err := alice.acct.store.HydrationStats(ctx)
		return err == nil && tot == 2 && h == 2
	}, 5*time.Second, 25*time.Millisecond)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Chained Email/query (FTS5 body search for 2019 token) -> Result Reference Email/get with Flectar headers & bodyValues.
	_, resp := jmapPost(t, ts.URL+"/jmap/api", alice.email, alice.bridgePass, map[string]any{
		"using": []string{CapCore, CapMail},
		"methodCalls": [][]any{
			{
				"Email/query",
				map[string]any{
					"accountId":      alice.userID,
					"filter":         map[string]any{"body": "rare-2019-token"},
					"calculateTotal": true,
				},
				"c0",
			},
			{
				"Email/get",
				map[string]any{
					"accountId": alice.userID,
					"#ids": map[string]any{
						"resultOf": "c0",
						"name":     "Email/query",
						"path":     "/ids",
					},
					"properties": []string{
						"id", "blobId", "threadId", "subject", "preview", "hasAttachment",
						"htmlBody", "attachments", "bodyValues",
						"header:Auto-Submitted:asText",
						"header:Return-Path:asRaw:all",
						"header:List-Unsubscribe:asRaw:all",
					},
					"bodyProperties":      []string{"partId", "blobId", "size", "name", "type", "disposition", "header:Content-Type"},
					"fetchHTMLBodyValues": true,
				},
				"c1",
			},
			{
				"Thread/get",
				map[string]any{
					"accountId": alice.userID,
					"ids":       []string{"conv-42"},
				},
				"c2",
			},
		},
	})
	require.Len(t, resp.MethodResponses, 3)

	var emailGet struct {
		List []map[string]any `json:"list"`
	}
	require.NoError(t, json.Unmarshal(resp.MethodResponses[1].Args, &emailGet))
	require.Len(t, emailGet.List, 1)
	got := emailGet.List[0]
	require.Equal(t, "msg-2019", got["id"])
	require.Equal(t, "conv-42", got["threadId"])
	require.Equal(t, true, got["hasAttachment"])
	require.Equal(t, "auto-generated", got["header:Auto-Submitted:asText"])
	require.Equal(t, []any{" <bounce@sender.example>"}, got["header:Return-Path:asRaw:all"])
	require.Contains(t, got["preview"], "rare-2019-token")

	// Verify attachment download via /jmap/download decrypts the Proton attachment cleanly.
	atts := got["attachments"].([]any)
	require.Len(t, atts, 1)
	attObj := atts[0].(map[string]any)
	attBlobID := attObj["blobId"].(string)
	dlReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/jmap/download/"+alice.userID+"/"+attBlobID+"/invoice-2019.pdf?type=application/pdf", nil)
	dlReq.SetBasicAuth(alice.email, alice.bridgePass)
	dlResp, err := http.DefaultClient.Do(dlReq)
	require.NoError(t, err)
	attBytes, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	require.Equal(t, http.StatusOK, dlResp.StatusCode)
	require.Equal(t, "%PDF-1.4-SAMPLE", string(attBytes))

	// Verify Thread/get groups both messages under Proton ConversationID ordered chronologically.
	var threadGet struct {
		List []struct {
			ID       string   `json:"id"`
			EmailIDs []string `json:"emailIds"`
		} `json:"list"`
	}
	require.NoError(t, json.Unmarshal(resp.MethodResponses[2].Args, &threadGet))
	require.Len(t, threadGet.List, 1)
	require.Equal(t, []string{"msg-2019", "msg-2026"}, threadGet.List[0].EmailIDs)

	// 2. Email/set JSON pointer patches: mark read, star, add custom $mdnsent, move to folder-work.
	_, setResp := jmapPost(t, ts.URL+"/jmap/api", alice.email, alice.bridgePass, map[string]any{
		"using": []string{CapCore, CapMail},
		"methodCalls": [][]any{
			{
				"Email/set",
				map[string]any{
					"accountId": alice.userID,
					"update": map[string]any{
						"msg-2026": map[string]any{
							"keywords/$seen":         true,
							"keywords/$flagged":      true,
							"keywords/$mdnsent":      true,
							"mailboxIds/folder-work": true,
							"mailboxIds/0":           nil,
						},
					},
				},
				"c0",
			},
			{
				"Email/get",
				map[string]any{
					"accountId":  alice.userID,
					"ids":        []string{"msg-2026"},
					"properties": []string{"keywords", "mailboxIds"},
				},
				"c1",
			},
		},
	})
	require.Len(t, setResp.MethodResponses, 2)
	var afterSet struct {
		List []struct {
			Keywords   map[string]bool `json:"keywords"`
			MailboxIDs map[string]bool `json:"mailboxIds"`
		} `json:"list"`
	}
	require.NoError(t, json.Unmarshal(setResp.MethodResponses[1].Args, &afterSet))
	require.True(t, afterSet.List[0].Keywords["$seen"])
	require.True(t, afterSet.List[0].Keywords["$flagged"])
	require.True(t, afterSet.List[0].Keywords["$mdnsent"])
	require.True(t, afterSet.List[0].MailboxIDs["folder-work"])
	require.False(t, afterSet.List[0].MailboxIDs[proton.InboxLabel])

	// 3. Flectar compose & send flow: upload -> Email/import into Drafts -> EmailSubmission/set with onSuccessUpdateEmail.
	rawDraft := "From: Alice <alice@clinta.me>\r\nTo: bob@example.com\r\nSubject: JMAP Test\r\nMessage-ID: <jmap-draft-1@clinta.me>\r\n\r\nSent over JMAP!"
	upReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/jmap/upload/"+alice.userID, strings.NewReader(rawDraft))
	upReq.SetBasicAuth(alice.email, alice.bridgePass)
	upReq.Header.Set("Content-Type", "message/rfc822")
	upResp, err := http.DefaultClient.Do(upReq)
	require.NoError(t, err)
	var uploaded UploadResponse
	require.NoError(t, json.NewDecoder(upResp.Body).Decode(&uploaded))
	_ = upResp.Body.Close()
	require.Equal(t, http.StatusCreated, upResp.StatusCode)

	_, sendResp := jmapPost(t, ts.URL+"/jmap/api", alice.email, alice.bridgePass, map[string]any{
		"using": []string{CapCore, CapMail, CapSubmission},
		"methodCalls": [][]any{
			{
				"Email/import",
				map[string]any{
					"accountId": alice.userID,
					"emails": map[string]any{
						"d1": map[string]any{
							"blobId":     uploaded.BlobID,
							"mailboxIds": map[string]bool{proton.DraftsLabel: true},
							"keywords":   map[string]bool{"$draft": true, "$seen": true},
						},
					},
				},
				"c0",
			},
			{
				"EmailSubmission/set",
				map[string]any{
					"accountId": alice.userID,
					"create": map[string]any{
						"s1": map[string]any{
							"identityId": "addr-user-alice",
							"emailId":    "#d1",
						},
					},
					"onSuccessUpdateEmail": map[string]any{
						"#s1": map[string]any{
							"mailboxIds":      map[string]bool{proton.SentLabel: true},
							"keywords/$draft": nil,
							"keywords/$seen":  true,
						},
					},
				},
				"c1",
			},
		},
	})
	// Expect 3 methodResponses: Email/import ("c0"), EmailSubmission/set ("c1"), and implicit Email/set ("c1").
	require.Len(t, sendResp.MethodResponses, 3)
	require.Equal(t, "Email/import", sendResp.MethodResponses[0].Name)
	require.Equal(t, "EmailSubmission/set", sendResp.MethodResponses[1].Name)
	require.Equal(t, "Email/set", sendResp.MethodResponses[2].Name)
	require.Equal(t, "c1", sendResp.MethodResponses[2].CallID)

	draftID := sendResp.CreatedIDs["d1"]
	require.NotEmpty(t, draftID)
	sentRecs, _, _, err := alice.acct.store.GetEmails(ctx, []string{draftID})
	require.NoError(t, err)
	require.Len(t, sentRecs, 1)
	require.False(t, sentRecs[0].IsDraft)
	require.Contains(t, sentRecs[0].MailboxIDs, proton.SentLabel)

	// 4. Flectar read receipt flow: Email/import into Sent + EmailSubmission/set with onSuccessDestroyEmail.
	upReq2, _ := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/jmap/upload/"+alice.userID, strings.NewReader(rawDraft))
	upReq2.SetBasicAuth(alice.email, alice.bridgePass)
	upReq2.Header.Set("Content-Type", "message/rfc822")
	upResp2, err := http.DefaultClient.Do(upReq2)
	require.NoError(t, err)
	var uploaded2 UploadResponse
	require.NoError(t, json.NewDecoder(upResp2.Body).Decode(&uploaded2))
	_ = upResp2.Body.Close()

	_, mdnResp := jmapPost(t, ts.URL+"/jmap/api", alice.email, alice.bridgePass, map[string]any{
		"using": []string{CapCore, CapMail, CapSubmission},
		"methodCalls": [][]any{
			{
				"Email/import",
				map[string]any{
					"accountId": alice.userID,
					"emails": map[string]any{
						"mdn1": map[string]any{
							"blobId":     uploaded2.BlobID,
							"mailboxIds": map[string]bool{proton.SentLabel: true},
							"keywords":   map[string]bool{"$seen": true},
						},
					},
				},
				"c0",
			},
			{
				"EmailSubmission/set",
				map[string]any{
					"accountId": alice.userID,
					"create": map[string]any{
						"s-mdn": map[string]any{
							"identityId": "addr-user-alice",
							"emailId":    "#mdn1",
						},
					},
					"onSuccessDestroyEmail": []string{"#s-mdn"},
				},
				"c1",
			},
		},
	})
	require.Len(t, mdnResp.MethodResponses, 3)
	mdnEmailID := mdnResp.CreatedIDs["mdn1"]
	rem, _, _, err := alice.acct.store.GetEmails(ctx, []string{mdnEmailID})
	require.NoError(t, err)
	require.Empty(t, rem, "onSuccessDestroyEmail must delete the read receipt email")
}

func TestSSEEventSourcePingFilteringCloseAfterAndReplay(t *testing.T) {
	ctx := t.Context()
	srv := NewServer(Config{ListenAddr: "127.0.0.1:0", DataDir: t.TempDir()}, async.NoopPanicHandler{})
	alice := setupTestUser(t, srv, "user-alice", "alice@clinta.me", "Alice", "alice-secret")

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Open SSE with types=Email,Mailbox & closeafter=state & ping=30.
	sseURL := ts.URL + "/jmap/events?types=Email,Mailbox&closeafter=state&ping=30"
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, sseURL, nil)
	req.SetBasicAuth(alice.email, alice.bridgePass)

	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "text/event-stream", resp.Header.Get("Content-Type"))
	require.Equal(t, "no", resp.Header.Get("X-Accel-Buffering"))

	// Publish an unrequested type first (should be filtered out), then Email+Identity (only Email emitted).
	go func() {
		time.Sleep(30 * time.Millisecond)
		srv.PushHub().Publish(alice.userID, map[string]string{DataTypeIdentity: "e1:1"})
		time.Sleep(20 * time.Millisecond)
		srv.PushHub().Publish(alice.userID, map[string]string{DataTypeEmail: "e1:2", DataTypeIdentity: "e1:2"})
	}()

	var lines []string
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	_ = resp.Body.Close()

	joined := strings.Join(lines, "\n")
	require.Contains(t, joined, "event: ping")
	require.Contains(t, joined, `{"interval":30}`)
	require.Contains(t, joined, "event: state")
	require.Contains(t, joined, `"Email":"e1:2"`)
	require.NotContains(t, joined, "Identity", "unrequested types must be strictly filtered out")

	// Extract event id from first stream, publish another event, and verify Last-Event-ID replay.
	var lastID string
	for _, line := range lines {
		if id, ok := strings.CutPrefix(line, "id: "); ok {
			lastID = strings.TrimSpace(id)
		}
	}
	require.NotEmpty(t, lastID)

	srv.PushHub().Publish(alice.userID, map[string]string{DataTypeMailbox: "e1:9"})

	req2, _ := http.NewRequestWithContext(ctx, http.MethodGet, sseURL, nil)
	req2.SetBasicAuth(alice.email, alice.bridgePass)
	req2.Header.Set("Last-Event-ID", lastID)
	resp2, err := http.DefaultClient.Do(req2)
	require.NoError(t, err)
	body2, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	require.Contains(t, string(body2), `"Mailbox":"e1:9"`)
}

func TestMailboxCRUDMultipartMIMEAndEmptyStateProbes(t *testing.T) {
	ctx := t.Context()
	srv := NewServer(Config{ListenAddr: "127.0.0.1:0", DataDir: t.TempDir()}, async.NoopPanicHandler{})
	alice := setupTestUser(t, srv, "user-alice", "alice@clinta.me", "Alice", "alice-secret")

	// Seed a PGP/MIME multipart/mixed message containing text/plain, text/html, and a text/calendar attachment.
	mimeBody := "MIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n" +
		"--outer\r\n" +
		"Content-Type: multipart/alternative; boundary=\"inner\"\r\n\r\n" +
		"--inner\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\n\r\n" +
		"Plain multipart body\r\n" +
		"--inner\r\n" +
		"Content-Type: text/html; charset=utf-8\r\n\r\n" +
		"<p>HTML multipart body</p>\r\n" +
		"--inner--\r\n" +
		"--outer\r\n" +
		"Content-Type: text/calendar; name=\"invite.ics\"\r\n" +
		"Content-Disposition: attachment; filename=\"invite.ics\"\r\n\r\n" +
		"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nEND:VCALENDAR\r\n" +
		"--outer--\r\n"

	alice.fake.addEncryptedMessage(t, proton.Message{
		MessageMetadata: proton.MessageMetadata{
			ID:         "msg-mime",
			AddressID:  "addr-user-alice",
			LabelIDs:   []string{proton.InboxLabel, proton.AllMailLabel},
			ExternalID: "mime@example.com",
			Subject:    "PGP/MIME Invite",
			Sender:     &mail.Address{Address: "org@example.com"},
			Time:       time.Now().Unix(),
			Size:       len(mimeBody),
			Unread:     true,
		},
		MIMEType: rfc822.MultipartMixed,
		Header:   "From: org@example.com\r\nSubject: PGP/MIME Invite\r\nMessage-ID: <mime@example.com>\r\n",
	}, mimeBody, nil)

	require.NoError(t, alice.acct.initialSync(ctx))

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Core/echo + empty-id state probes (used by Flectar's current_email_state & submission_state)
	// + on-demand foreground hydration of multipart/mixed message + Mailbox/set CRUD.
	_, resp := jmapPost(t, ts.URL+"/jmap/api", alice.email, alice.bridgePass, map[string]any{
		"using": []string{CapCore, CapMail, CapSubmission},
		"methodCalls": [][]any{
			{"Core/echo", map[string]any{"hello": "jmap"}, "c0"},
			{"Email/get", map[string]any{"accountId": alice.userID, "ids": []string{}, "properties": []string{"id"}}, "c1"},
			{"EmailSubmission/get", map[string]any{"accountId": alice.userID, "ids": []string{}}, "c2"},
			{"Identity/get", map[string]any{"accountId": alice.userID, "ids": nil}, "c3"},
			{
				"Email/get",
				map[string]any{
					"accountId":           alice.userID,
					"ids":                 []string{"msg-mime"},
					"properties":          []string{"id", "textBody", "htmlBody", "attachments", "bodyValues"},
					"fetchTextBodyValues": true,
					"fetchHTMLBodyValues": true,
				},
				"c4",
			},
			{
				"Mailbox/set",
				map[string]any{
					"accountId": alice.userID,
					"create":    map[string]any{"m1": map[string]any{"name": "Receipts"}},
					"destroy":   []string{proton.InboxLabel}, // must be refused as system mailbox
				},
				"c5",
			},
		},
	})
	require.Len(t, resp.MethodResponses, 6)
	require.Equal(t, "Core/echo", resp.MethodResponses[0].Name)
	require.Contains(t, string(resp.MethodResponses[0].Args), `"hello":"jmap"`)
	require.Contains(t, string(resp.MethodResponses[1].Args), `"state":"`)
	require.Contains(t, string(resp.MethodResponses[2].Args), `"state":"`)
	require.Contains(t, string(resp.MethodResponses[3].Args), `"alice@clinta.me"`)

	var mimeGet struct {
		List []struct {
			TextBody    []BodyPart           `json:"textBody"`
			HTMLBody    []BodyPart           `json:"htmlBody"`
			Attachments []BodyPart           `json:"attachments"`
			BodyValues  map[string]BodyValue `json:"bodyValues"`
		} `json:"list"`
	}
	require.NoError(t, json.Unmarshal(resp.MethodResponses[4].Args, &mimeGet))
	require.Len(t, mimeGet.List, 1)
	require.Len(t, mimeGet.List[0].TextBody, 1)
	require.Len(t, mimeGet.List[0].HTMLBody, 1)
	require.Len(t, mimeGet.List[0].Attachments, 1)
	require.Equal(t, "text/calendar", mimeGet.List[0].Attachments[0].Type)
	require.Contains(t, mimeGet.List[0].BodyValues[mimeGet.List[0].TextBody[0].PartID].Value, "Plain multipart body")
	require.Contains(t, mimeGet.List[0].BodyValues[mimeGet.List[0].HTMLBody[0].PartID].Value, "<p>HTML multipart body</p>")

	// Download the nested calendar attachment part via /jmap/download.
	icsBlob := mimeGet.List[0].Attachments[0].BlobID
	dlReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/jmap/download/"+alice.userID+"/"+icsBlob+"/invite.ics?type=text/calendar", nil)
	dlReq.SetBasicAuth(alice.email, alice.bridgePass)
	dlResp, err := http.DefaultClient.Do(dlReq)
	require.NoError(t, err)
	icsData, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	require.Equal(t, http.StatusOK, dlResp.StatusCode)
	require.Contains(t, string(icsData), "BEGIN:VCALENDAR")

	// Verify Mailbox/set created "Receipts" and refused destroying Inbox.
	var mboxSet struct {
		Created      map[string]any      `json:"created"`
		NotDestroyed map[string]SetError `json:"notDestroyed"`
	}
	require.NoError(t, json.Unmarshal(resp.MethodResponses[5].Args, &mboxSet))
	require.Contains(t, mboxSet.Created, "m1")
	require.Equal(t, "forbidden", mboxSet.NotDestroyed[proton.InboxLabel].Type)
}

func TestJMAPMail_AstraRegressions(t *testing.T) {
	ctx := t.Context()
	srv := NewServer(Config{ListenAddr: "127.0.0.1:0", DataDir: t.TempDir()}, async.NoopPanicHandler{})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	u := setupTestUser(t, srv, "user-reg", "alice@example.test", "Alice", "bridge-secret")
	require.NoError(t, u.acct.syncLabels(ctx))

	callJMAP := func(calls [][]any) Response {
		t.Helper()
		resp, out := jmapPost(t, ts.URL+"/jmap/api", u.email, u.bridgePass, map[string]any{
			"using":       []string{CapCore, CapMail, CapSubmission},
			"methodCalls": calls,
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		return out
	}

	// #12: Structured Email/set create with attachment blob constructs multipart/mixed,
	// and unsupported custom bodyStructure is rejected.
	attPayload := []byte("quarterly report payload")
	upReq, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL+"/jmap/upload/"+u.userID, bytes.NewReader(attPayload))
	require.NoError(t, err)
	upReq.SetBasicAuth(u.email, u.bridgePass)
	upReq.Header.Set("Content-Type", "text/plain")
	upResp, err := http.DefaultClient.Do(upReq)
	require.NoError(t, err)
	require.Equal(t, http.StatusCreated, upResp.StatusCode)
	var upRes struct {
		BlobID string `json:"blobId"`
	}
	require.NoError(t, json.NewDecoder(upResp.Body).Decode(&upRes))
	_ = upResp.Body.Close()

	crResp := callJMAP([][]any{
		{"Email/set", map[string]any{
			"accountId": u.userID,
			"create": map[string]any{
				"withAtt": map[string]any{
					"mailboxIds": map[string]bool{proton.DraftsLabel: true},
					"keywords":   map[string]bool{"$draft": true},
					"from":       []map[string]any{{"email": u.email}},
					"to":         []map[string]any{{"email": "bob@example.test"}},
					"subject":    "Draft with attachment",
					"textBody":   []map[string]any{{"partId": "1", "type": "text/plain"}},
					"bodyValues": map[string]any{"1": map[string]any{"value": "See attached."}},
					"attachments": []map[string]any{
						{"blobId": upRes.BlobID, "name": "report.txt", "type": "text/plain"},
					},
				},
				"badStruct": map[string]any{
					"mailboxIds":    map[string]bool{proton.DraftsLabel: true},
					"bodyStructure": map[string]any{"type": "multipart/related"},
				},
			},
		}, "c-att"},
	})
	var crRes struct {
		Created    map[string]map[string]any `json:"created"`
		NotCreated map[string]SetError       `json:"notCreated"`
	}
	require.NoError(t, json.Unmarshal(crResp.MethodResponses[0].Args, &crRes))
	require.Equal(t, "invalidProperties", crRes.NotCreated["badStruct"].Type)
	draftID := crRes.Created["withAtt"]["id"].(string)
	require.NotEmpty(t, draftID)

	u.fake.mu.Lock()
	rawCreated := string(u.fake.lastDraftRaw)
	u.fake.mu.Unlock()
	require.Contains(t, rawCreated, "multipart/mixed")
	require.Contains(t, rawCreated, "report.txt")
	require.Contains(t, rawCreated, base64.StdEncoding.EncodeToString(attPayload))

	// #13: Offline draft metadata edit invalidates cached raw draft file and hydrated state.
	require.NoError(t, u.acct.store.SaveDraftRaw(draftID, []byte("stale raw draft")))
	_, hasRawBefore, err := u.acct.store.ReadDraftRaw(draftID)
	require.NoError(t, err)
	require.True(t, hasRawBefore)

	updatedMeta := u.fake.messages[draftID].MessageMetadata
	updatedMeta.Subject = "Edited on Proton webmail"
	updatedMeta.Time += 60
	_, err = u.acct.store.UpsertEmailMetadata(ctx, store.EmailFromProtonMetadata(updatedMeta, "conv-d1", nil), false)
	require.NoError(t, err)
	_, hasRawAfter, err := u.acct.store.ReadDraftRaw(draftID)
	require.NoError(t, err)
	require.False(t, hasRawAfter, "offline draft metadata change must invalidate cached raw draft")

	// #2: Explicit submission envelope with empty rcptTo fails with noRecipients,
	// and explicit subset passes explicitEnvelope=true with only that subset.
	subState, err := u.acct.store.State(ctx, DataTypeEmailSubmission)
	require.NoError(t, err)
	emptyEnvResp := callJMAP([][]any{
		{"EmailSubmission/set", map[string]any{
			"accountId": u.userID,
			"create": map[string]any{
				"s-empty": map[string]any{
					"emailId": draftID,
					"envelope": map[string]any{
						"mailFrom": map[string]any{"email": u.email},
						"rcptTo":   []any{},
					},
				},
			},
		}, "sub-empty"},
	})
	var emptyEnvSet struct {
		NotCreated map[string]SetError `json:"notCreated"`
	}
	require.NoError(t, json.Unmarshal(emptyEnvResp.MethodResponses[0].Args, &emptyEnvSet))
	require.Equal(t, "noRecipients", emptyEnvSet.NotCreated["s-empty"].Type)

	// #11: Two concurrent EmailSubmission/set calls with the same ifInState serialize cleanly:
	// exactly one sends (with explicit subset envelope) and the other gets stateMismatch!
	u.fake.mu.Lock()
	u.fake.sendDelay = 60 * time.Millisecond
	u.fake.mu.Unlock()

	var wg sync.WaitGroup
	results := make([]Response, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			results[idx] = callJMAP([][]any{
				{"EmailSubmission/set", map[string]any{
					"accountId": u.userID,
					"ifInState": subState,
					"create": map[string]any{
						fmt.Sprintf("sub-%d", idx): map[string]any{
							"emailId": draftID,
							"envelope": map[string]any{
								"mailFrom": map[string]any{"email": u.email},
								"rcptTo":   []map[string]any{{"email": "only-subset@example.test"}},
							},
						},
					},
				}, "sub-race"},
			})
		}(i)
	}
	wg.Wait()

	u.fake.mu.Lock()
	u.fake.sendDelay = 0
	sendCount := u.fake.sendCount
	lastExplicit := u.fake.lastExplicitEnv
	lastEnvTo := slices.Clone(u.fake.lastEnvTo)
	u.fake.mu.Unlock()

	require.Equal(t, 1, sendCount, "concurrent ifInState submissions must send at most once")
	require.True(t, lastExplicit)
	require.Equal(t, []string{"only-subset@example.test"}, lastEnvTo)

	var okCount, mismatchCount int
	for _, r := range results {
		switch r.MethodResponses[0].Name {
		case "EmailSubmission/set":
			okCount++
		case "error":
			var mErr MethodError
			require.NoError(t, json.Unmarshal(r.MethodResponses[0].Args, &mErr))
			if mErr.Type == "stateMismatch" {
				mismatchCount++
			}
		}
	}
	require.Equal(t, 1, okCount)
	require.Equal(t, 1, mismatchCount)

	// #21: Message-ID header query must not match another email's References / In-Reply-To headers.
	u.fake.addEncryptedMessage(t, proton.Message{
		MessageMetadata: proton.MessageMetadata{
			ID:         "msg-exact",
			ExternalID: "target-id@example.test",
			Subject:    "Original",
			LabelIDs:   []string{proton.InboxLabel, proton.AllMailLabel},
			Time:       time.Now().Unix(),
		},
		MIMEType: rfc822.TextPlain,
		Header:   "Message-ID: <target-id@example.test>\r\nSubject: Original\r\n",
	}, "original body", nil)
	u.fake.addEncryptedMessage(t, proton.Message{
		MessageMetadata: proton.MessageMetadata{
			ID:         "msg-reply",
			ExternalID: "reply-id@example.test",
			Subject:    "Re: Original",
			LabelIDs:   []string{proton.DraftsLabel, proton.AllMailLabel},
			Time:       time.Now().Unix(),
		},
		MIMEType: rfc822.TextPlain,
		Header:   "Message-ID: <reply-id@example.test>\r\nIn-Reply-To: <target-id@example.test>\r\nReferences: <target-id@example.test>\r\nSubject: Re: Original\r\n",
	}, "reply body", nil)
	_, err = u.acct.store.UpsertEmailMetadata(ctx, store.EmailFromProtonMetadata(u.fake.messages["msg-exact"].MessageMetadata, "conv-1", nil), false)
	require.NoError(t, err)
	_, err = u.acct.store.UpdateEmailBody(ctx, "msg-exact", store.HydratedBody{
		ExternalID: "target-id@example.test",
		RawHeaders: u.fake.messages["msg-exact"].Header,
		Preview:    "original body",
		BodyPlain:  "original body",
		BodyText:   "original body",
	})
	require.NoError(t, err)
	_, err = u.acct.store.UpsertEmailMetadata(ctx, store.EmailFromProtonMetadata(u.fake.messages["msg-reply"].MessageMetadata, "conv-1", nil), false)
	require.NoError(t, err)
	_, err = u.acct.store.UpdateEmailBody(ctx, "msg-reply", store.HydratedBody{
		ExternalID: "reply-id@example.test",
		RawHeaders: u.fake.messages["msg-reply"].Header,
		Preview:    "reply body",
		BodyPlain:  "reply body",
		BodyText:   "reply body",
	})
	require.NoError(t, err)

	qResp := callJMAP([][]any{
		{"Email/query", map[string]any{
			"accountId": u.userID,
			"filter":    map[string]any{"header": []string{"Message-ID", "<target-id@example.test>"}},
		}, "q-mid"},
	})
	var qRes struct {
		IDs []string `json:"ids"`
	}
	require.NoError(t, json.Unmarshal(qResp.MethodResponses[0].Args, &qRes))
	require.Equal(t, []string{"msg-exact"}, qRes.IDs)

	// #20: Destroying a custom mailbox removes membership AND advances Email state.
	_, err = u.acct.store.UpsertEmailMetadata(ctx, store.EmailFromProtonMetadata(proton.MessageMetadata{
		ID:       "msg-in-work",
		Subject:  "Work item",
		LabelIDs: []string{"folder-work", proton.AllMailLabel},
		Time:     time.Now().Unix(),
	}, "conv-work", nil), false)
	require.NoError(t, err)
	emailStateBeforeMboxDel, err := u.acct.store.State(ctx, DataTypeEmail)
	require.NoError(t, err)

	delMboxResp := callJMAP([][]any{
		{"Mailbox/set", map[string]any{
			"accountId":             u.userID,
			"destroy":               []string{"folder-work"},
			"onDestroyRemoveEmails": true,
		}, "m-del"},
		{"Email/changes", map[string]any{
			"accountId":  u.userID,
			"sinceState": emailStateBeforeMboxDel,
		}, "e-ch"},
	})
	var eCh struct {
		Updated []string `json:"updated"`
	}
	require.NoError(t, json.Unmarshal(delMboxResp.MethodResponses[1].Args, &eCh))
	require.Contains(t, eCh.Updated, "msg-in-work")

	// #19: SSE PushHub coalesces bursts per DataType without losing ContactCard changes,
	// and reports replayOverflow when lastEventID falls off the ring buffer.
	hub := NewPushHub()
	sub, _, _, _ := hub.subscribe("acc-1", nil, 0)
	defer hub.unsubscribe(sub)
	hub.Publish("acc-1", map[string]string{DataTypeContactCard: "c-1"})
	for i := range pushRingSize + 20 {
		hub.Publish("acc-1", map[string]string{DataTypeEmail: fmt.Sprintf("e-%d", i)})
	}
	evt, ok := hub.drainPending(sub)
	require.True(t, ok)
	require.Equal(t, "c-1", evt.changed[DataTypeContactCard], "ContactCard change must not be dropped during mail burst")
	require.Equal(t, fmt.Sprintf("e-%d", pushRingSize+19), evt.changed[DataTypeEmail])

	subLate, _, overflow, _ := hub.subscribe("acc-1", nil, 1)
	defer hub.unsubscribe(subLate)
	require.True(t, overflow)

	// #18: Server.DeleteUserData removes on-disk JMAP cache even for disconnected users.
	ghostDir := filepath.Join(srv.cfg.DataDir, "disconnected-ghost")
	require.NoError(t, os.MkdirAll(ghostDir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(ghostDir, "jmap.sqlite"), []byte("cached"), 0o600))
	require.NoError(t, srv.DeleteUserData("disconnected-ghost"))
	_, statErr := os.Stat(ghostDir)
	require.True(t, os.IsNotExist(statErr))
}

func TestJMAPReferenceThreadingEventCreate(t *testing.T) {
	ctx := t.Context()
	srv := NewServer(Config{
		ListenAddr:    "127.0.0.1:0",
		DataDir:       t.TempDir(),
		ThreadingMode: store.ThreadingReferences,
	}, async.NoopPanicHandler{})
	u := setupTestUser(t, srv, "user-ref", "alice@proton.test", "Alice", "secret-pass")
	require.NoError(t, u.acct.syncLabels(ctx))

	_, err := u.acct.store.ConfigureThreading(ctx, store.ThreadingReferences)
	require.NoError(t, err)

	// Seed an initial archived notification and an initial replyable email.
	u.fake.addEncryptedMessage(t, proton.Message{
		MessageMetadata: proton.MessageMetadata{
			ID:         "m-ali-old",
			ExternalID: "ali-old@seller.test",
			Subject:    "You have messages from sellers",
			LabelIDs:   []string{proton.ArchiveLabel, proton.AllMailLabel},
			Time:       1650000000,
		},
		MIMEType: rfc822.TextPlain,
		Header:   "Message-ID: <ali-old@seller.test>\r\nSubject: You have messages from sellers\r\n",
	}, "old notification", nil)
	u.fake.addEncryptedMessage(t, proton.Message{
		MessageMetadata: proton.MessageMetadata{
			ID:         "m-parent",
			ExternalID: "parent@thread.test",
			Subject:    "Project kickoff",
			LabelIDs:   []string{proton.InboxLabel, proton.AllMailLabel},
			Time:       1700000000,
		},
		MIMEType: rfc822.TextPlain,
		Header:   "Message-ID: <parent@thread.test>\r\nSubject: Project kickoff\r\n",
	}, "initial message", nil)

	require.NoError(t, u.acct.HandleMessageEvents(ctx, []proton.MessageEvent{
		{EventItem: proton.EventItem{ID: "m-ali-old", Action: proton.EventCreate}, Message: u.fake.messages["m-ali-old"].MessageMetadata},
		{EventItem: proton.EventItem{ID: "m-parent", Action: proton.EventCreate}, Message: u.fake.messages["m-parent"].MessageMetadata},
	}))

	// Now arrive:
	// 1. A new unrelated notification with the same subject (no In-Reply-To / References).
	// 2. A real reply to m-parent with In-Reply-To: <parent@thread.test>.
	u.fake.addEncryptedMessage(t, proton.Message{
		MessageMetadata: proton.MessageMetadata{
			ID:         "m-ali-new",
			ExternalID: "ali-new@seller.test",
			Subject:    "You have messages from sellers",
			LabelIDs:   []string{proton.InboxLabel, proton.AllMailLabel},
			Time:       1770000000,
		},
		MIMEType: rfc822.TextPlain,
		Header:   "Message-ID: <ali-new@seller.test>\r\nSubject: You have messages from sellers\r\n",
	}, "new notification", nil)
	u.fake.addEncryptedMessage(t, proton.Message{
		MessageMetadata: proton.MessageMetadata{
			ID:         "m-child",
			ExternalID: "child@thread.test",
			Subject:    "Re: Project kickoff",
			LabelIDs:   []string{proton.InboxLabel, proton.AllMailLabel},
			Time:       1770000100,
		},
		MIMEType: rfc822.TextPlain,
		Header:   "Message-ID: <child@thread.test>\r\nIn-Reply-To: <parent@thread.test>\r\nReferences: <parent@thread.test>\r\nSubject: Re: Project kickoff\r\n",
	}, "sounds great", nil)

	require.NoError(t, u.acct.HandleMessageEvents(ctx, []proton.MessageEvent{
		{EventItem: proton.EventItem{ID: "m-ali-new", Action: proton.EventCreate}, Message: u.fake.messages["m-ali-new"].MessageMetadata},
		{EventItem: proton.EventItem{ID: "m-child", Action: proton.EventCreate}, Message: u.fake.messages["m-child"].MessageMetadata},
	}))

	recs, _, _, err := u.acct.store.GetEmails(ctx, []string{"m-ali-old", "m-ali-new", "m-parent", "m-child"})
	require.NoError(t, err)
	byID := make(map[string]store.EmailRecord, len(recs))
	for _, r := range recs {
		byID[r.ID] = r
	}

	require.NotEqual(t, byID["m-ali-old"].ThreadID, byID["m-ali-new"].ThreadID, "same-subject notifications without RFC reply headers must not be grouped")
	require.Equal(t, "r:m-parent", byID["m-parent"].ThreadID)
	require.Equal(t, "r:m-parent", byID["m-child"].ThreadID, "reply must receive parent's RFC threadId immediately on EventCreate")
	require.True(t, byID["m-child"].BodyHydrated, "eager fetch on EventCreate should also hydrate the body")
}
