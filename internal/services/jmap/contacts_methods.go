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
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/jmap/store"
	"github.com/google/uuid"
)

// ContactsAPIClient is the subset of *proton.Client required by JMAP Contacts (RFC 9610).
type ContactsAPIClient interface {
	GetAllContacts(ctx context.Context) ([]proton.Contact, error)
	GetContact(ctx context.Context, contactID string) (proton.Contact, error)
	CreateContacts(ctx context.Context, req proton.CreateContactsReq) ([]proton.CreateContactsRes, error)
	UpdateContact(ctx context.Context, contactID string, req proton.UpdateContactReq) (proton.Contact, error)
	DeleteContacts(ctx context.Context, req proton.DeleteContactsReq) error
}

// --- AddressBook/* (RFC 9610 §2) ---

func defaultAddressBookObject() map[string]any {
	return map[string]any{
		"id":           DefaultAddressBookID,
		"name":         "Contacts",
		"description":  nil,
		"sortOrder":    0,
		"isDefault":    true,
		"isSubscribed": true,
		"shareWith":    nil,
		"myRights": map[string]bool{
			"mayRead":   true,
			"mayWrite":  true,
			"mayShare":  false,
			"mayDelete": false,
		},
	}
}

func projectAddressBook(props []string) map[string]any {
	full := defaultAddressBookObject()
	if props == nil {
		return full
	}
	out := make(map[string]any, len(props)+1)
	out["id"] = DefaultAddressBookID
	for _, p := range props {
		if v, ok := full[p]; ok {
			out[p] = v
		}
	}
	return out
}

func (a *AccountService) handleAddressBookGet(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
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

	state, err := a.store.State(ctx, DataTypeAddressBook)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	list := make([]map[string]any, 0, 1)
	notFound := make([]string, 0)

	if args.IDs == nil {
		list = append(list, projectAddressBook(args.Properties))
	} else {
		for _, id := range args.IDs {
			if id == DefaultAddressBookID {
				list = append(list, projectAddressBook(args.Properties))
			} else {
				notFound = append(notFound, id)
			}
		}
	}

	return okInvocation("AddressBook/get", callID, map[string]any{
		"accountId": a.userID,
		"state":     state,
		"list":      list,
		"notFound":  notFound,
	})
}

func (a *AccountService) handleAddressBookChanges(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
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

	page, err := a.store.GetChanges(ctx, DataTypeAddressBook, args.SinceState, args.MaxChanges)
	if errors.Is(err, store.ErrCannotCalculateChanges) {
		return nil, newMethodError("cannotCalculateChanges", "cannot calculate address book changes")
	}
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	return okInvocation("AddressBook/changes", callID, map[string]any{
		"accountId":      a.userID,
		"oldState":       page.OldState,
		"newState":       page.NewState,
		"hasMoreChanges": page.HasMoreChanges,
		"created":        page.Created,
		"updated":        page.Updated,
		"destroyed":      page.Destroyed,
	})
}

func (a *AccountService) handleAddressBookSet(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID             string                      `json:"accountId"`
		IfInState             string                      `json:"ifInState"`
		Create                map[string]json.RawMessage  `json:"create"`
		Update                map[string]map[string]any   `json:"update"`
		Destroy               []string                    `json:"destroy"`
		OnSuccessSetIsDefault string                      `json:"onSuccessSetIsDefault"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	state, err := a.store.State(ctx, DataTypeAddressBook)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}
	if args.IfInState != "" && args.IfInState != state {
		return nil, newMethodError("stateMismatch", "AddressBook state changed")
	}

	notCreated := make(map[string]SetError)
	for clientID := range args.Create {
		notCreated[clientID] = SetError{
			Type:        "forbidden",
			Description: "Proton accounts have a single default address book",
		}
	}

	updated := make(map[string]any)
	notUpdated := make(map[string]SetError)
	for id, patch := range args.Update {
		if id != DefaultAddressBookID {
			notUpdated[id] = SetError{Type: "notFound", Description: "address book not found"}
			continue
		}
		if sub, ok := patch["isSubscribed"]; ok {
			if b, isBool := sub.(bool); isBool && !b {
				notUpdated[id] = SetError{
					Type:        "invalidProperties",
					Properties:  []string{"isSubscribed"},
					Description: "the default address book is always subscribed",
				}
				continue
			}
		}
		if _, hasName := patch["name"]; hasName {
			notUpdated[id] = SetError{
				Type:        "forbidden",
				Properties:  []string{"name"},
				Description: "cannot rename the default Proton address book",
			}
			continue
		}
		updated[id] = nil
	}

	notDestroyed := make(map[string]SetError)
	for _, id := range args.Destroy {
		if id == DefaultAddressBookID {
			notDestroyed[id] = SetError{
				Type:        "forbidden",
				Description: "cannot delete the default Proton address book",
			}
		} else {
			notDestroyed[id] = SetError{Type: "notFound", Description: "address book not found"}
		}
	}

	return okInvocation("AddressBook/set", callID, map[string]any{
		"accountId":    a.userID,
		"oldState":     state,
		"newState":     state,
		"created":      map[string]any{},
		"updated":      updated,
		"destroyed":    []string{},
		"notCreated":   notCreated,
		"notUpdated":   notUpdated,
		"notDestroyed": notDestroyed,
	})
}

// --- ContactCard/* (RFC 9610 §3) ---

func (a *AccountService) handleContactCardGet(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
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

	if args.IDs != nil && len(args.IDs) == 0 {
		state, err := a.store.State(ctx, DataTypeContactCard)
		if err != nil {
			return nil, newMethodError("serverFail", err.Error())
		}
		return okInvocation("ContactCard/get", callID, map[string]any{
			"accountId": a.userID,
			"state":     state,
			"list":      []any{},
			"notFound":  []string{},
		})
	}

	recs, notFound, state, err := a.store.GetContacts(ctx, args.IDs)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	list := make([]map[string]any, 0, len(recs))
	for _, rec := range recs {
		if !rec.Hydrated && a.contactsClient != nil {
			if hydratedRec, hErr := a.hydrateContact(ctx, rec.ID); hErr == nil {
				rec = hydratedRec
			}
		}
		var card map[string]any
		if err := json.Unmarshal([]byte(rec.CardJSON), &card); err != nil {
			continue
		}
		// Ensure mandatory RFC 9610 account properties are always present.
		card["id"] = rec.ID
		card["addressBookIds"] = map[string]bool{DefaultAddressBookID: true}
		if _, ok := card["@type"]; !ok {
			card["@type"] = "Card"
		}
		if _, ok := card["version"]; !ok {
			card["version"] = jsContactVersion
		}
		list = append(list, projectContactCard(card, args.Properties))
	}

	// Re-read state in case on-demand hydration updated any cards.
	if latestState, err := a.store.State(ctx, DataTypeContactCard); err == nil {
		state = latestState
	}

	return okInvocation("ContactCard/get", callID, map[string]any{
		"accountId": a.userID,
		"state":     state,
		"list":      list,
		"notFound":  notFound,
	})
}

func projectContactCard(card map[string]any, props []string) map[string]any {
	if props == nil {
		return card
	}
	out := make(map[string]any, len(props)+1)
	if id, ok := card["id"]; ok {
		out["id"] = id
	}
	for _, p := range props {
		if v, ok := card[p]; ok {
			out[p] = v
		}
	}
	return out
}

func (a *AccountService) handleContactCardChanges(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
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

	page, err := a.store.GetChanges(ctx, DataTypeContactCard, args.SinceState, args.MaxChanges)
	if errors.Is(err, store.ErrCannotCalculateChanges) {
		return nil, newMethodError("cannotCalculateChanges", "cannot calculate contact card changes")
	}
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	return okInvocation("ContactCard/changes", callID, map[string]any{
		"accountId":      a.userID,
		"oldState":       page.OldState,
		"newState":       page.NewState,
		"hasMoreChanges": page.HasMoreChanges,
		"created":        page.Created,
		"updated":        page.Updated,
		"destroyed":      page.Destroyed,
	})
}

func (a *AccountService) handleContactCardQuery(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID      string               `json:"accountId"`
		Filter         *store.ContactFilter `json:"filter"`
		Sort           []store.Comparator   `json:"sort"`
		Position       int                  `json:"position"`
		Limit          *int                 `json:"limit"`
		CalculateTotal bool                 `json:"calculateTotal"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	res, err := a.store.QueryContacts(ctx, args.Filter, args.Sort, args.Position, args.Limit, args.CalculateTotal)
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
	return okInvocation("ContactCard/query", callID, payload)
}

func (a *AccountService) handleContactCardSet(ctx context.Context, rawArgs json.RawMessage, callID string, createdIDs map[string]string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID string                     `json:"accountId"`
		IfInState string                     `json:"ifInState"`
		Create    map[string]json.RawMessage `json:"create"`
		Update    map[string]map[string]any  `json:"update"`
		Destroy   []string                   `json:"destroy"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	oldState, err := a.store.State(ctx, DataTypeContactCard)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}
	if args.IfInState != "" && args.IfInState != oldState {
		return nil, newMethodError("stateMismatch", "ContactCard state changed")
	}

	if a.contactsClient == nil {
		return nil, newMethodError("serverFail", "contacts API client unavailable")
	}

	groupNames, _ := a.store.GetContactGroups(ctx)

	created := make(map[string]any)
	notCreated := make(map[string]SetError)
	updated := make(map[string]any)
	notUpdated := make(map[string]SetError)
	destroyed := make([]string, 0)
	notDestroyed := make(map[string]SetError)

	var lastState string

	// --- Create ---
	for clientID, rawCard := range args.Create {
		var cardMap map[string]any
		if err := json.Unmarshal(rawCard, &cardMap); err != nil {
			notCreated[clientID] = SetError{Type: "invalidProperties", Description: err.Error()}
			continue
		}

		if errProp := validateContactAddressBooks(cardMap); errProp != nil {
			notCreated[clientID] = *errProp
			continue
		}

		uid := strings.TrimSpace(stringField(cardMap, "uid"))
		if uid != "" {
			dup, err := a.store.HasContactWithUID(ctx, uid, "")
			if err != nil {
				notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}
			if dup {
				notCreated[clientID] = SetError{
					Type:        "invalidProperties",
					Properties:  []string{"uid"},
					Description: "a contact with this uid already exists",
				}
				continue
			}
		} else {
			uid = "proton-jmap-" + uuid.NewString()
			cardMap["uid"] = uid
		}

		cardMap["@type"] = "Card"
		cardMap["version"] = jsContactVersion
		cardMap["addressBookIds"] = map[string]bool{DefaultAddressBookID: true}

		var protonCards proton.Cards
		err := a.withUserKR(func(userKR *crypto.KeyRing) error {
			var encErr error
			protonCards, _, _, encErr = EncodeProtonContact(cardMap, "", a.resolveContactMediaBlob(ctx), userKR)
			return encErr
		})
		if err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}

		responses, err := a.contactsClient.CreateContacts(ctx, proton.CreateContactsReq{
			Contacts:  []proton.ContactCards{{Cards: protonCards}},
			Overwrite: 0,
			Labels:    0,
		})
		if err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		if len(responses) == 0 {
			notCreated[clientID] = SetError{Type: "serverFail", Description: "empty response from Proton CreateContacts"}
			continue
		}
		if responses[0].Response.Code != 0 && responses[0].Response.Code != proton.SuccessCode {
			notCreated[clientID] = SetError{Type: "serverFail", Description: responses[0].Response.Message}
			continue
		}

		createdContact := responses[0].Response.Contact
		if createdContact.ID == "" {
			notCreated[clientID] = SetError{Type: "serverFail", Description: "Proton CreateContacts omitted contact ID"}
			continue
		}
		if len(createdContact.Cards) == 0 {
			createdContact.Cards = protonCards
		}

		var (
			rec    store.ContactRecord
			photos []store.ContactPhoto
		)
		if err := a.withUserKR(func(userKR *crypto.KeyRing) error {
			var decErr error
			rec, photos, decErr = DecodeProtonContact(createdContact, groupNames, userKR, a.log)
			return decErr
		}); err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}

		if _, st, err := a.store.UpsertContactFull(ctx, rec, photos); err == nil && st != "" {
			lastState = st
		}

		createdIDs[clientID] = createdContact.ID
		created[clientID] = map[string]any{
			"id":             createdContact.ID,
			"uid":            rec.UID,
			"addressBookIds": map[string]bool{DefaultAddressBookID: true},
		}
	}

	// --- Update ---
	for rawID, patch := range args.Update {
		id := resolveCreationID(rawID, createdIDs)
		rec, found, err := a.store.GetContact(ctx, id)
		if err != nil {
			notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		if !found {
			notUpdated[rawID] = SetError{Type: "notFound", Description: "contact not found"}
			continue
		}

		if !rec.Hydrated {
			hydrated, hErr := a.hydrateContact(ctx, id)
			if hErr != nil {
				notUpdated[rawID] = SetError{
					Type:        "serverFail",
					Description: fmt.Sprintf("cannot update contact before full vCard hydration succeeds: %v", hErr),
				}
				continue
			}
			rec = hydrated
		}
		if rec.SignedVCard != "" && !rec.SignedVerified {
			notUpdated[rawID] = SetError{
				Type:        "forbidden",
				Description: "cannot edit contact with unverified Proton signature without risking untrusted key/settings re-signing",
			}
			continue
		}

		var cardMap map[string]any
		if err := json.Unmarshal([]byte(rec.CardJSON), &cardMap); err != nil {
			notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}

		if err := ApplyJSONPatchObject(cardMap, patch); err != nil {
			notUpdated[rawID] = SetError{Type: "invalidPatch", Description: err.Error()}
			continue
		}

		if errProp := validateContactAddressBooks(cardMap); errProp != nil {
			notUpdated[rawID] = *errProp
			continue
		}

		newUID := strings.TrimSpace(stringField(cardMap, "uid"))
		if newUID != "" && newUID != rec.UID {
			dup, err := a.store.HasContactWithUID(ctx, newUID, id)
			if err != nil {
				notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}
			if dup {
				notUpdated[rawID] = SetError{
					Type:        "invalidProperties",
					Properties:  []string{"uid"},
					Description: "a contact with this uid already exists",
				}
				continue
			}
		}

		var protonCards proton.Cards
		err = a.withUserKR(func(userKR *crypto.KeyRing) error {
			var encErr error
			protonCards, _, _, encErr = EncodeProtonContact(cardMap, rec.SignedVCard, a.resolveContactMediaBlob(ctx), userKR)
			return encErr
		})
		if err != nil {
			notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}

		updatedContact, err := a.contactsClient.UpdateContact(ctx, id, proton.UpdateContactReq{
			Cards: protonCards,
		})
		if err != nil {
			notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		if updatedContact.ID == "" {
			updatedContact.ID = id
		}
		if len(updatedContact.Cards) == 0 {
			updatedContact.Cards = protonCards
		}

		var (
			newRec store.ContactRecord
			photos []store.ContactPhoto
		)
		if err := a.withUserKR(func(userKR *crypto.KeyRing) error {
			var decErr error
			newRec, photos, decErr = DecodeProtonContact(updatedContact, groupNames, userKR, a.log)
			return decErr
		}); err != nil {
			notUpdated[rawID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}

		if _, st, err := a.store.UpsertContactFull(ctx, newRec, photos); err == nil && st != "" {
			lastState = st
		}

		updated[rawID] = nil
	}

	// --- Destroy ---
	if len(args.Destroy) > 0 {
		var toDelete []string
		for _, rawID := range args.Destroy {
			id := resolveCreationID(rawID, createdIDs)
			_, found, err := a.store.GetContact(ctx, id)
			if err != nil {
				notDestroyed[rawID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}
			if !found {
				notDestroyed[rawID] = SetError{Type: "notFound", Description: "contact not found"}
				continue
			}
			toDelete = append(toDelete, id)
		}

		if len(toDelete) > 0 {
			if err := a.contactsClient.DeleteContacts(ctx, proton.DeleteContactsReq{IDs: toDelete}); err != nil {
				for _, id := range toDelete {
					notDestroyed[id] = SetError{Type: "serverFail", Description: err.Error()}
				}
			} else {
				for _, id := range toDelete {
					if _, st, err := a.store.SoftDeleteContact(ctx, id); err == nil && st != "" {
						lastState = st
					}
					destroyed = append(destroyed, id)
				}
			}
		}
	}

	newState, err := a.store.State(ctx, DataTypeContactCard)
	if err != nil {
		newState = oldState
	}
	if lastState != "" {
		a.publishState(map[string]string{DataTypeContactCard: lastState})
	}

	return okInvocation("ContactCard/set", callID, map[string]any{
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

func validateContactAddressBooks(card map[string]any) *SetError {
	raw, exists := card["addressBookIds"]
	if !exists {
		return nil
	}
	books, ok := raw.(map[string]any)
	if !ok || len(books) == 0 {
		return &SetError{
			Type:        "invalidProperties",
			Properties:  []string{"addressBookIds"},
			Description: "addressBookIds must contain default",
		}
	}
	hasDefault := false
	for k, v := range books {
		on, isBool := v.(bool)
		if !isBool || !on {
			continue
		}
		if k != DefaultAddressBookID {
			return &SetError{
				Type:        "invalidProperties",
				Properties:  []string{"addressBookIds"},
				Description: fmt.Sprintf("unknown address book %q", k),
			}
		}
		hasDefault = true
	}
	if !hasDefault {
		return &SetError{
			Type:        "invalidProperties",
			Properties:  []string{"addressBookIds"},
			Description: "contact must belong to the default address book",
		}
	}
	return nil
}

func (a *AccountService) resolveContactMediaBlob(ctx context.Context) func(blobID string) ([]byte, string, error) {
	return func(blobID string) ([]byte, string, error) {
		return a.DownloadBlob(ctx, blobID)
	}
}

// --- Contact Sync, Backfill & Raw Proton Event Handling ---

func (a *AccountService) syncContactsMetadata(ctx context.Context) error {
	if a.contactsClient == nil {
		return nil
	}

	// Fetch Proton Contact Group labels (Type=2) so group tags appear as JSContact keywords.
	groupNames := make(map[string]string)
	if labels, err := a.client.GetLabels(ctx, proton.LabelTypeContactGroup); err == nil {
		for _, l := range labels {
			if l.ID != "" && l.Name != "" {
				groupNames[l.ID] = l.Name
			}
		}
		_ = a.store.SetContactGroups(ctx, groupNames)
	}

	contacts, err := a.contactsClient.GetAllContacts(ctx)
	if err != nil {
		return fmt.Errorf("fetch proton contacts: %w", err)
	}

	liveIDs := make(map[string]struct{}, len(contacts))
	var lastState string

	for _, c := range contacts {
		liveIDs[c.ID] = struct{}{}
		if len(c.Cards) > 0 {
			// Fake servers or endpoints that inline Cards can be hydrated right away.
			var (
				rec    store.ContactRecord
				photos []store.ContactPhoto
			)
			if err := a.withUserKR(func(userKR *crypto.KeyRing) error {
				var decErr error
				rec, photos, decErr = DecodeProtonContact(c, groupNames, userKR, a.log)
				return decErr
			}); err == nil {
				if changed, st, err := a.store.UpsertContactFull(ctx, rec, photos); err == nil && changed {
					lastState = st
				}
				continue
			}
		}

		stub := ContactStubFromMetadata(c, groupNames)
		if changed, st, err := a.store.UpsertContactMetadata(ctx, stub); err == nil && changed {
			lastState = st
		}
	}

	if changed, st, err := a.store.ReconcileContactIDs(ctx, liveIDs); err == nil && changed {
		lastState = st
	}

	if lastState != "" {
		a.publishState(map[string]string{DataTypeContactCard: lastState})
	}

	a.log.WithField("total", len(contacts)).Info("JMAP contacts metadata sync complete")
	a.wakeContactBackfill()
	return nil
}

func (a *AccountService) wakeContactBackfill() {
	select {
	case a.contactWake <- struct{}{}:
	default:
	}
}

func (a *AccountService) hydrateContact(ctx context.Context, contactID string) (store.ContactRecord, error) {
	if a.contactsClient == nil {
		rec, ok, err := a.store.GetContact(ctx, contactID)
		if err != nil {
			return store.ContactRecord{}, err
		}
		if !ok {
			return store.ContactRecord{}, errors.New("contact not found")
		}
		return rec, nil
	}

	v, err, _ := a.contactGroup.Do(contactID, func() (any, error) {
		contact, err := a.contactsClient.GetContact(ctx, contactID)
		if err != nil {
			if apiErr, ok := errors.AsType[*proton.APIError](err); ok && (apiErr.Status == http.StatusNotFound || apiErr.Status == http.StatusUnprocessableEntity) {
				if changed, st, _ := a.store.SoftDeleteContact(ctx, contactID); changed {
					a.publishState(map[string]string{DataTypeContactCard: st})
				}
			}
			return store.ContactRecord{}, err
		}

		groupNames, _ := a.store.GetContactGroups(ctx)
		var (
			rec    store.ContactRecord
			photos []store.ContactPhoto
		)
		if err := a.withUserKR(func(userKR *crypto.KeyRing) error {
			var decErr error
			rec, photos, decErr = DecodeProtonContact(contact, groupNames, userKR, a.log)
			return decErr
		}); err != nil {
			return store.ContactRecord{}, err
		}

		if changed, st, err := a.store.UpsertContactFull(ctx, rec, photos); err == nil && changed {
			a.publishState(map[string]string{DataTypeContactCard: st})
		}
		return rec, nil
	})
	if err != nil {
		return store.ContactRecord{}, err
	}
	return v.(store.ContactRecord), nil
}

func (a *AccountService) runContactsBackfill(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-a.metaReady:
	}

	backoff := 2 * time.Second
	for {
		if a.contactsClient == nil {
			<-ctx.Done()
			return
		}

		ids, err := a.store.ListUnhydratedContacts(ctx, 25)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				backoff = min(backoff*2, 60*time.Second)
				continue
			}
		}

		if len(ids) == 0 {
			backoff = 2 * time.Second
			select {
			case <-ctx.Done():
				return
			case <-a.contactWake:
				continue
			}
		}

		var transientErr bool
		for _, id := range ids {
			if ctx.Err() != nil {
				return
			}
			if a.server != nil {
				select {
				case a.server.backfillSem <- struct{}{}:
				case <-ctx.Done():
					return
				}
			}
			_, hErr := a.hydrateContact(ctx, id)
			if a.server != nil {
				<-a.server.backfillSem
			}
			if hErr != nil {
				if isTransientAPIError(hErr) {
					transientErr = true
					break
				}
				a.log.WithError(hErr).WithField("contactID", id).Debug("Skipping contact hydration error")
			}
		}

		if transientErr {
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				backoff = min(backoff*2, 60*time.Second)
			}
		} else {
			backoff = 2 * time.Second
		}
	}
}

type rawProtonContactEvent struct {
	ID      string          `json:"ID"`
	Action  int             `json:"Action"`
	Contact *proton.Contact `json:"Contact"`
}

type rawProtonContactEmailEvent struct {
	ID           string `json:"ID"`
	Action       int    `json:"Action"`
	ContactEmail *struct {
		ContactID string `json:"ContactID"`
	} `json:"ContactEmail"`
}

func (a *AccountService) handleRawContactEvents(ctx context.Context, rawContacts, rawContactEmails json.RawMessage) {
	if a.contactsClient == nil || a.store == nil {
		return
	}

	groupNames, _ := a.store.GetContactGroups(ctx)
	var (
		lastState    string
		refetchIDs   = make(map[string]struct{})
		deletedIDs   = make(map[string]struct{})
	)

	if len(rawContacts) > 0 {
		var evts []rawProtonContactEvent
		if err := json.Unmarshal(rawContacts, &evts); err == nil {
			for _, ev := range evts {
				switch proton.EventAction(ev.Action) {
				case proton.EventDelete:
					deletedIDs[ev.ID] = struct{}{}
					if changed, st, err := a.store.SoftDeleteContact(ctx, ev.ID); err == nil && changed {
						lastState = st
					}
				case proton.EventCreate, proton.EventUpdate, proton.EventUpdateFlags:
					if ev.Contact != nil && len(ev.Contact.Cards) > 0 {
						var (
							rec    store.ContactRecord
							photos []store.ContactPhoto
						)
						if err := a.withUserKR(func(userKR *crypto.KeyRing) error {
							var decErr error
							rec, photos, decErr = DecodeProtonContact(*ev.Contact, groupNames, userKR, a.log)
							return decErr
						}); err == nil {
							if changed, st, err := a.store.UpsertContactFull(ctx, rec, photos); err == nil && changed {
								lastState = st
							}
							continue
						}
					}
					if ev.ID != "" {
						refetchIDs[ev.ID] = struct{}{}
					}
				}
			}
		}
	}

	if len(rawContactEmails) > 0 {
		var evts []rawProtonContactEmailEvent
		if err := json.Unmarshal(rawContactEmails, &evts); err == nil {
			for _, ev := range evts {
				if ev.ContactEmail != nil && ev.ContactEmail.ContactID != "" {
					if _, del := deletedIDs[ev.ContactEmail.ContactID]; !del {
						refetchIDs[ev.ContactEmail.ContactID] = struct{}{}
					}
				}
			}
		}
	}

	for id := range refetchIDs {
		if _, del := deletedIDs[id]; del {
			continue
		}
		if _, err := a.hydrateContact(ctx, id); err != nil {
			a.log.WithError(err).WithField("contactID", id).Debug("Failed to refresh contact from core event")
		}
	}

	if lastState != "" {
		a.publishState(map[string]string{DataTypeContactCard: lastState})
	}
}
