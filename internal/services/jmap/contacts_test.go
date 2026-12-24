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
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/gluon/async"
	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/emersion/go-vcard"
	"github.com/stretchr/testify/require"
)

type fakeContactsAPI struct {
	mu          sync.Mutex
	nextID      int
	contacts    map[string]proton.Contact
	failGetIDs  map[string]bool
	updateCalls int
}

func newFakeContactsAPI() *fakeContactsAPI {
	return &fakeContactsAPI{
		contacts:   make(map[string]proton.Contact),
		failGetIDs: make(map[string]bool),
	}
}

func (f *fakeContactsAPI) put(c proton.Contact) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.contacts[c.ID] = c
}

func (f *fakeContactsAPI) GetAllContacts(_ context.Context) ([]proton.Contact, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]proton.Contact, 0, len(f.contacts))
	for _, c := range f.contacts {
		// Mirror live Proton GET /contacts/v4 metadata-only list (Cards omitted).
		meta := c
		meta.Cards = nil
		out = append(out, meta)
	}
	return out, nil
}

func (f *fakeContactsAPI) GetContact(_ context.Context, contactID string) (proton.Contact, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failGetIDs[contactID] {
		return proton.Contact{}, errors.New("temporary fetch failure")
	}
	c, ok := f.contacts[contactID]
	if !ok {
		return proton.Contact{}, &proton.APIError{Status: http.StatusNotFound, Message: "not found"}
	}
	return c, nil
}

func (f *fakeContactsAPI) CreateContacts(_ context.Context, req proton.CreateContactsReq) ([]proton.CreateContactsRes, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	res := make([]proton.CreateContactsRes, 0, len(req.Contacts))
	for i, item := range req.Contacts {
		f.nextID++
		id := fmt.Sprintf("contact-%d", f.nextID)
		now := time.Now().Unix()
		c := proton.Contact{
			ContactMetadata: proton.ContactMetadata{
				ID:         id,
				CreateTime: now,
				ModifyTime: now,
				Size:       128,
			},
			ContactCards: proton.ContactCards{
				Cards: item.Cards,
			},
		}
		f.contacts[id] = c
		res = append(res, proton.CreateContactsRes{
			Index: i,
			Response: proton.CreateContactResp{
				APIError: proton.APIError{Code: proton.SuccessCode},
				Contact:  c,
			},
		})
	}
	return res, nil
}

func (f *fakeContactsAPI) UpdateContact(_ context.Context, contactID string, req proton.UpdateContactReq) (proton.Contact, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.updateCalls++

	c, ok := f.contacts[contactID]
	if !ok {
		return proton.Contact{}, errors.New("not found")
	}
	c.Cards = req.Cards
	c.ModifyTime = time.Now().Unix()
	f.contacts[contactID] = c
	return c, nil
}

func (f *fakeContactsAPI) DeleteContacts(_ context.Context, req proton.DeleteContactsReq) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	for _, id := range req.IDs {
		delete(f.contacts, id)
	}
	return nil
}

func buildSignedAndEncryptedProtonContact(
	t *testing.T,
	userKR *crypto.KeyRing,
	id, uid, fn, email, phone string,
	pngBytes []byte,
	labelIDs []string,
) proton.Contact {
	t.Helper()

	signKR, err := userKR.FirstKey()
	require.NoError(t, err)

	signedVC := make(vcard.Card)
	signedVC.AddValue(vcard.FieldVersion, "4.0")
	signedVC.SetValue(vcard.FieldUID, uid)
	signedVC.SetValue(vcard.FieldFormattedName, fn)
	signedVC.Add(vcard.FieldEmail, &vcard.Field{
		Value:  email,
		Group:  "item1",
		Params: vcard.Params{vcard.ParamType: {"work"}, "PROP-ID": {"e1"}},
	})
	signedVC.Add(proton.FieldPMEncrypt, &vcard.Field{Value: "true", Group: "item1"})
	signedVC.Add(proton.FieldPMScheme, &vcard.Field{Value: "pgp-mime", Group: "item1"})
	signedVC.Add(proton.FieldPMSign, &vcard.Field{Value: "true", Group: "item1"})
	signedVC.Add(vcard.FieldKey, &vcard.Field{Value: "data:application/pgp-keys;base64,QUJDRA==", Group: "item1"})

	encVC := make(vcard.Card)
	encVC.AddValue(vcard.FieldVersion, "4.0")
	encVC.Add(vcard.FieldName, &vcard.Field{Value: "Lovelace;Ada;;;"})
	encVC.Add(vcard.FieldTelephone, &vcard.Field{
		Value:  phone,
		Params: vcard.Params{vcard.ParamType: {"cell", "work"}, "PROP-ID": {"p1"}},
	})
	encVC.Add(vcard.FieldOrganization, &vcard.Field{Value: "Analytical Engine Co;Research"})
	encVC.Add(vcard.FieldNote, &vcard.Field{Value: "Pioneer of computing", Params: vcard.Params{"PROP-ID": {"n1"}}})
	encVC.Add(vcard.FieldBirthday, &vcard.Field{Value: "18151210"})
	if len(pngBytes) > 0 {
		encVC.Add(vcard.FieldPhoto, &vcard.Field{
			Value:  "data:image/png;base64," + base64.StdEncoding.EncodeToString(pngBytes),
			Params: vcard.Params{"PROP-ID": {"photo1"}},
		})
	}

	signedText, err := encodeVCardString(signedVC)
	require.NoError(t, err)
	encText, err := encodeVCardString(encVC)
	require.NoError(t, err)

	signedCard, err := signProtonCard(signKR, signedText, proton.CardTypeSigned)
	require.NoError(t, err)
	encCard, err := signProtonCard(signKR, encText, proton.CardTypeEncrypted|proton.CardTypeSigned)
	require.NoError(t, err)

	return proton.Contact{
		ContactMetadata: proton.ContactMetadata{
			ID:         id,
			Name:       fn,
			UID:        uid,
			Size:       512,
			CreateTime: 1700000000,
			ModifyTime: 1700000100,
			LabelIDs:   labelIDs,
			ContactEmails: []proton.ContactEmail{
				{ID: "ce-1", ContactID: id, Name: fn, Email: email, Type: []string{"work"}},
			},
		},
		ContactCards: proton.ContactCards{
			Cards: proton.Cards{signedCard, encCard},
		},
	}
}

func TestJMAPContacts_SessionAddressBookAndCRUD(t *testing.T) {
	ctx := t.Context()
	srv := NewServer(Config{ListenAddr: "127.0.0.1:0", DataDir: t.TempDir()}, async.NoopPanicHandler{})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	u := setupTestUser(t, srv, "user-contacts", "alice@example.test", "Alice", "bridge-secret")
	fakeContacts := newFakeContactsAPI()
	u.acct.contactsClient = fakeContacts

	callJMAP := func(using []string, calls [][]any) Response {
		t.Helper()
		resp, out := jmapPost(t, ts.URL+"/jmap/api", u.email, u.bridgePass, map[string]any{
			"using":       using,
			"methodCalls": calls,
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		return out
	}

	// Add a Proton contact group label so we verify group -> JSContact keywords mapping.
	u.fake.mu.Lock()
	u.fake.labels = append(u.fake.labels, proton.Label{
		ID:   "grp-vip",
		Name: "VIP",
		Type: proton.LabelTypeContactGroup,
	})
	u.fake.mu.Unlock()

	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00}
	ada := buildSignedAndEncryptedProtonContact(
		t, u.kr, "c-ada", "urn:uuid:ada-1815", "Ada Lovelace",
		"ada@example.test", "+1 555 0100", pngBytes, []string{"grp-vip"},
	)
	fakeContacts.put(ada)

	// Run initial contacts metadata sync (simulating AccountService startup).
	require.NoError(t, u.acct.syncContactsMetadata(ctx))

	// 1. Verify Session advertises RFC 9610 Contacts capability with maxAddressBooksPerCard present.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/jmap/session", nil)
	require.NoError(t, err)
	req.SetBasicAuth(u.email, u.bridgePass)
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	var sess map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&sess))
	_ = resp.Body.Close()

	primaryAccounts := sess["primaryAccounts"].(map[string]any)
	require.Equal(t, u.userID, primaryAccounts[CapContacts])

	acctCaps := sess["accounts"].(map[string]any)[u.userID].(map[string]any)["accountCapabilities"].(map[string]any)
	contactCap, ok := acctCaps[CapContacts].(map[string]any)
	require.True(t, ok)
	_, hasMaxBooksKey := contactCap["maxAddressBooksPerCard"]
	require.True(t, hasMaxBooksKey, "RFC 9610 requires maxAddressBooksPerCard key (may be null)")
	require.Equal(t, false, contactCap["mayCreateAddressBook"])

	// 2. AddressBook/get & AddressBook/set (unsubscribe rejected with invalidProperties isSubscribed).
	abResp := callJMAP([]string{CapCore, CapContacts}, [][]any{
		{"AddressBook/get", map[string]any{"accountId": u.userID, "ids": nil}, "ab0"},
		{"AddressBook/set", map[string]any{
			"accountId": u.userID,
			"update":    map[string]any{"default": map[string]any{"isSubscribed": false}},
			"create":    map[string]any{"new1": map[string]any{"name": "Other"}},
		}, "ab1"},
	})
	require.Len(t, abResp.MethodResponses, 2)
	var abGet struct {
		List []struct {
			ID           string `json:"id"`
			Name         string `json:"name"`
			IsDefault    bool   `json:"isDefault"`
			IsSubscribed bool   `json:"isSubscribed"`
		} `json:"list"`
	}
	require.NoError(t, json.Unmarshal(abResp.MethodResponses[0].Args, &abGet))
	require.Len(t, abGet.List, 1)
	require.Equal(t, "default", abGet.List[0].ID)
	require.True(t, abGet.List[0].IsDefault)
	require.True(t, abGet.List[0].IsSubscribed)

	var abSet struct {
		NotCreated map[string]SetError `json:"notCreated"`
		NotUpdated map[string]SetError `json:"notUpdated"`
	}
	require.NoError(t, json.Unmarshal(abResp.MethodResponses[1].Args, &abSet))
	require.Equal(t, "forbidden", abSet.NotCreated["new1"].Type)
	require.Equal(t, "invalidProperties", abSet.NotUpdated["default"].Type)
	require.Equal(t, []string{"isSubscribed"}, abSet.NotUpdated["default"].Properties)

	// 3. ContactCard/get hydrates on-demand, returns JSContact 2.0 + photo blobId + VIP keyword.
	getResp := callJMAP([]string{CapCore, CapContacts}, [][]any{
		{"ContactCard/get", map[string]any{"accountId": u.userID, "ids": []string{}}, "probe"},
		{"ContactCard/query", map[string]any{
			"accountId":      u.userID,
			"filter":         map[string]any{"uid": "urn:uuid:ada-1815"},
			"calculateTotal": true,
		}, "q0"},
		{"ContactCard/get", map[string]any{
			"accountId": u.userID,
			"#ids":      map[string]any{"resultOf": "q0", "name": "ContactCard/query", "path": "/ids"},
		}, "g0"},
	})
	require.Len(t, getResp.MethodResponses, 3)

	var cardGet struct {
		State string           `json:"state"`
		List  []map[string]any `json:"list"`
	}
	require.NoError(t, json.Unmarshal(getResp.MethodResponses[2].Args, &cardGet))
	require.Len(t, cardGet.List, 1)
	adaCard := cardGet.List[0]
	require.Equal(t, "2.0", adaCard["version"])
	require.Equal(t, "Ada Lovelace", adaCard["name"].(map[string]any)["full"])
	require.Equal(t, "ada@example.test", adaCard["emails"].(map[string]any)["e1"].(map[string]any)["address"])
	require.Equal(t, true, adaCard["keywords"].(map[string]any)["VIP"])

	photoEntry := adaCard["media"].(map[string]any)["photo1"].(map[string]any)
	photoBlobID := photoEntry["blobId"].(string)
	require.True(t, strings.HasPrefix(photoBlobID, "c:c-ada:"))

	// Download contact photo blob and verify exact PNG bytes and Content-Type.
	dlReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/jmap/download/"+u.userID+"/"+photoBlobID+"/photo?type=image/png", nil)
	require.NoError(t, err)
	dlReq.SetBasicAuth(u.email, u.bridgePass)
	dlResp, err := http.DefaultClient.Do(dlReq)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, dlResp.StatusCode)
	gotBytes, err := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, pngBytes, gotBytes)

	// 4. ContactCard/set update via JSON Pointer patch preserves Proton X-PM-* & pinned KEY!
	stateBeforeEdit := cardGet.State
	updResp := callJMAP([]string{CapCore, CapContacts}, [][]any{
		{"ContactCard/set", map[string]any{
			"accountId": u.userID,
			"ifInState": stateBeforeEdit,
			"update": map[string]any{
				"c-ada": map[string]any{
					"phones/p1/number": "+1 555 9999",
					"notes/n1/note":    "Updated bio via Flectar",
				},
			},
		}, "u0"},
	})
	var updSet struct {
		OldState string              `json:"oldState"`
		NewState string              `json:"newState"`
		Updated  map[string]any      `json:"updated"`
		NotUpd   map[string]SetError `json:"notUpdated"`
	}
	require.NoError(t, json.Unmarshal(updResp.MethodResponses[0].Args, &updSet))
	require.Empty(t, updSet.NotUpd)
	require.Contains(t, updSet.Updated, "c-ada")
	require.NotEqual(t, updSet.OldState, updSet.NewState)

	// Verify Proton's signed card still has X-PM-ENCRYPT, X-PM-SCHEME, X-PM-SIGN, and pinned KEY!
	storedAda, err := fakeContacts.GetContact(ctx, "c-ada")
	require.NoError(t, err)
	signedCard, ok := storedAda.Cards.Get(proton.CardTypeSigned)
	require.True(t, ok)
	require.Contains(t, signedCard.Data, "X-PM-ENCRYPT:true")
	require.Contains(t, signedCard.Data, "X-PM-SCHEME:pgp-mime")
	require.Contains(t, signedCard.Data, "X-PM-SIGN:true")
	require.Contains(t, signedCard.Data, "QUJDRA==")

	// 5. ContactCard/set create + duplicate UID rejection + ifInState mismatch + destroy.
	createResp := callJMAP([]string{CapCore, CapContacts}, [][]any{
		{"ContactCard/set", map[string]any{
			"accountId": u.userID,
			"create": map[string]any{
				"dup": map[string]any{
					"@type":          "Card",
					"version":        "2.0",
					"uid":            "urn:uuid:ada-1815",
					"addressBookIds": map[string]bool{"default": true},
					"name":           map[string]any{"full": "Duplicate Ada"},
				},
				"new1": map[string]any{
					"@type":          "Card",
					"version":        "2.0",
					"uid":            "urn:uuid:grace-1906",
					"addressBookIds": map[string]bool{"default": true},
					"name":           map[string]any{"full": "Grace Hopper"},
					"emails":         map[string]any{"e1": map[string]any{"address": "grace@navy.example"}},
				},
			},
		}, "c0"},
	})
	var crSet struct {
		Created    map[string]map[string]any `json:"created"`
		NotCreated map[string]SetError       `json:"notCreated"`
		NewState   string                    `json:"newState"`
	}
	require.NoError(t, json.Unmarshal(createResp.MethodResponses[0].Args, &crSet))
	require.Equal(t, "invalidProperties", crSet.NotCreated["dup"].Type)
	require.Equal(t, []string{"uid"}, crSet.NotCreated["dup"].Properties)
	graceID := crSet.Created["new1"]["id"].(string)
	require.NotEmpty(t, graceID)

	// FTS5 text query finds Grace Hopper.
	qResp := callJMAP([]string{CapCore, CapContacts}, [][]any{
		{"ContactCard/query", map[string]any{
			"accountId": u.userID,
			"filter":    map[string]any{"text": "Hopper"},
		}, "q1"},
	})
	var qRes struct {
		IDs []string `json:"ids"`
	}
	require.NoError(t, json.Unmarshal(qResp.MethodResponses[0].Args, &qRes))
	require.Equal(t, []string{graceID}, qRes.IDs)

	// Stale ifInState returns stateMismatch method error.
	mismatchResp := callJMAP([]string{CapCore, CapContacts}, [][]any{
		{"ContactCard/set", map[string]any{
			"accountId": u.userID,
			"ifInState": stateBeforeEdit,
			"destroy":   []string{graceID},
		}, "m0"},
	})
	require.Equal(t, "error", mismatchResp.MethodResponses[0].Name)
	var mErr MethodError
	require.NoError(t, json.Unmarshal(mismatchResp.MethodResponses[0].Args, &mErr))
	require.Equal(t, "stateMismatch", mErr.Type)

	// Destroy Grace Hopper and check ContactCard/changes from stateBeforeEdit.
	delResp := callJMAP([]string{CapCore, CapContacts}, [][]any{
		{"ContactCard/set", map[string]any{
			"accountId": u.userID,
			"ifInState": crSet.NewState,
			"destroy":   []string{graceID},
		}, "d0"},
		{"ContactCard/changes", map[string]any{
			"accountId":  u.userID,
			"sinceState": stateBeforeEdit,
		}, "ch0"},
	})
	var delSet struct {
		Destroyed []string `json:"destroyed"`
	}
	require.NoError(t, json.Unmarshal(delResp.MethodResponses[0].Args, &delSet))
	require.Equal(t, []string{graceID}, delSet.Destroyed)

	var changesRes struct {
		Created   []string `json:"created"`
		Updated   []string `json:"updated"`
		Destroyed []string `json:"destroyed"`
	}
	require.NoError(t, json.Unmarshal(delResp.MethodResponses[1].Args, &changesRes))
	// c-ada was updated; graceID was created AND destroyed within the same window so it cancels out per RFC 8620!
	require.True(t, slices.Contains(changesRes.Updated, "c-ada"))
	require.NotContains(t, changesRes.Created, graceID)
	require.NotContains(t, changesRes.Destroyed, graceID)

	// 6. Verify raw /core/v4/events/* Contact delete event updates SQLite and publishes SSE!
	sub, _, _, _ := srv.PushHub().subscribe(u.userID, map[string]struct{}{DataTypeContactCard: {}}, 0)
	defer srv.PushHub().unsubscribe(sub)

	rawEv, err := json.Marshal([]map[string]any{{"ID": "c-ada", "Action": 0}})
	require.NoError(t, err)
	u.acct.handleRawContactEvents(ctx, rawEv, nil)

	select {
	case <-sub.notifyCh:
		ev, ok := srv.PushHub().drainPending(sub)
		require.True(t, ok)
		require.Contains(t, ev.changed, DataTypeContactCard)
	case <-time.After(2 * time.Second):
		t.Fatal("expected SSE ContactCard state change from raw core event")
	}

	_, found, err := u.acct.store.GetContact(ctx, "c-ada")
	require.NoError(t, err)
	require.False(t, found)
}

func TestJMAPContacts_AstraRegressions(t *testing.T) {
	ctx := t.Context()
	srv := NewServer(Config{ListenAddr: "127.0.0.1:0", DataDir: t.TempDir()}, async.NoopPanicHandler{})
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	u := setupTestUser(t, srv, "user-contacts-reg", "alice@example.test", "Alice", "bridge-secret")
	fakeContacts := newFakeContactsAPI()
	u.acct.contactsClient = fakeContacts

	callJMAP := func(calls [][]any) Response {
		t.Helper()
		resp, out := jmapPost(t, ts.URL+"/jmap/api", u.email, u.bridgePass, map[string]any{
			"using":       []string{CapCore, CapContacts},
			"methodCalls": calls,
		})
		require.Equal(t, http.StatusOK, resp.StatusCode)
		return out
	}

	// #4a: Hydration failure on an unhydrated contact must refuse ContactCard/set update
	// rather than overwriting private/encrypted cards with metadata-only data.
	cFail := buildSignedAndEncryptedProtonContact(t, u.kr, "c-fail", "urn:uuid:fail-1", "Private Contact", "priv@example.test", "+1 555 0001", nil, nil)
	fakeContacts.put(cFail)

	// #10: Contact whose signed card carries an invalid/untrusted PGP signature must not be re-signed on edit.
	otherKey, err := crypto.GenerateKey("Mallory", "mallory@evil.test", "x25519", 0)
	require.NoError(t, err)
	otherKR, err := crypto.NewKeyRing(otherKey)
	require.NoError(t, err)
	cBadSig := buildSignedAndEncryptedProtonContact(t, otherKR, "c-badsig", "urn:uuid:badsig-1", "Tampered Contact", "tamp@example.test", "+1 555 0002", nil, nil)
	// Replace encrypted card with one encrypted for Alice (or keep only the tampered signed card) so decryption succeeds but signature fails verification against Alice's key!
	signedOnly, ok := cBadSig.Cards.Get(proton.CardTypeSigned)
	require.True(t, ok)
	cBadSig.Cards = proton.Cards{signedOnly}
	fakeContacts.put(cBadSig)

	require.NoError(t, u.acct.syncContactsMetadata(ctx))

	// Fail GetContact for c-fail and attempt edits on both contacts.
	fakeContacts.mu.Lock()
	fakeContacts.failGetIDs["c-fail"] = true
	fakeContacts.mu.Unlock()

	updResp := callJMAP([][]any{
		{"ContactCard/set", map[string]any{
			"accountId": u.userID,
			"update": map[string]any{
				"c-fail":   map[string]any{"name/full": "Should Not Overwrite"},
				"c-badsig": map[string]any{"name/full": "Should Not ReSign"},
			},
		}, "u-reg"},
	})
	var updSet struct {
		Updated    map[string]any      `json:"updated"`
		NotUpdated map[string]SetError `json:"notUpdated"`
	}
	require.NoError(t, json.Unmarshal(updResp.MethodResponses[0].Args, &updSet))
	require.Empty(t, updSet.Updated)
	require.Equal(t, "serverFail", updSet.NotUpdated["c-fail"].Type)
	require.Equal(t, "forbidden", updSet.NotUpdated["c-badsig"].Type)
	require.Equal(t, 0, fakeContacts.updateCalls, "neither failed hydration nor unverified signed contact may be PUT to Proton")

	// #4b: DecodeProtonContact must error on malformed vCard data instead of silently skipping it.
	badCard := proton.Contact{
		ContactMetadata: proton.ContactMetadata{ID: "c-badvc", Name: "Broken"},
		ContactCards: proton.ContactCards{
			Cards: proton.Cards{{Type: proton.CardTypeClear, Data: "NOT A VALID VCARD AT ALL"}},
		},
	}
	_, _, err = DecodeProtonContact(badCard, nil, u.kr, nil)
	require.Error(t, err)
}
