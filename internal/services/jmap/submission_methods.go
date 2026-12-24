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
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/jmap/store"
	"github.com/google/uuid"
)

// --- Identity/* ---

func (a *AccountService) handleIdentityGet(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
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

	state, err := a.store.State(ctx, DataTypeIdentity)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	a.identityMu.RLock()
	addrs := slices.Clone(a.identity.AddressesSorted)
	a.identityMu.RUnlock()

	byID := make(map[string]proton.Address, len(addrs))
	var active []proton.Address
	for _, addr := range addrs {
		if addr.Status != proton.AddressStatusEnabled || !bool(addr.Send) {
			continue
		}
		if addr.Type == proton.AddressTypeExternal && !addr.IsBYOEAddress() {
			continue
		}
		byID[addr.ID] = addr
		active = append(active, addr)
	}

	list := make([]map[string]any, 0, len(active))
	notFound := make([]string, 0)

	if args.IDs == nil {
		for _, addr := range active {
			list = append(list, projectIdentity(addr, args.Properties))
		}
	} else {
		for _, id := range args.IDs {
			if addr, ok := byID[id]; ok {
				list = append(list, projectIdentity(addr, args.Properties))
			} else {
				notFound = append(notFound, id)
			}
		}
	}

	return okInvocation("Identity/get", callID, map[string]any{
		"accountId": a.userID,
		"state":     state,
		"list":      list,
		"notFound":  notFound,
	})
}

func projectIdentity(addr proton.Address, props []string) map[string]any {
	full := map[string]any{
		"id":            addr.ID,
		"name":          addr.DisplayName,
		"email":         addr.Email,
		"replyTo":       nil,
		"bcc":           nil,
		"textSignature": "",
		"htmlSignature": "",
		"mayDelete":     false,
	}
	if props == nil {
		return full
	}
	out := make(map[string]any, len(props)+1)
	out["id"] = addr.ID
	for _, p := range props {
		if v, ok := full[p]; ok {
			out[p] = v
		}
	}
	return out
}

func (a *AccountService) handleIdentityChanges(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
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

	page, err := a.store.GetChanges(ctx, DataTypeIdentity, args.SinceState, args.MaxChanges)
	if errors.Is(err, store.ErrCannotCalculateChanges) {
		return nil, newMethodError("cannotCalculateChanges", "cannot calculate identity changes")
	}
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	return okInvocation("Identity/changes", callID, map[string]any{
		"accountId":      a.userID,
		"oldState":       page.OldState,
		"newState":       page.NewState,
		"hasMoreChanges": page.HasMoreChanges,
		"created":        page.Created,
		"updated":        page.Updated,
		"destroyed":      page.Destroyed,
	})
}

// --- EmailSubmission/* ---

func (a *AccountService) handleEmailSubmissionGet(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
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

	subs, notFound, state, err := a.store.GetSubmissions(ctx, args.IDs)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	list := make([]map[string]any, 0, len(subs))
	for _, s := range subs {
		list = append(list, projectSubmission(s, args.Properties))
	}

	return okInvocation("EmailSubmission/get", callID, map[string]any{
		"accountId": a.userID,
		"state":     state,
		"list":      list,
		"notFound":  notFound,
	})
}

func projectSubmission(s store.EmailSubmissionRecord, props []string) map[string]any {
	var env any
	if s.EnvelopeJSON != "" {
		_ = json.Unmarshal([]byte(s.EnvelopeJSON), &env)
	}
	var delivery any
	if s.DeliveryStatus != "" {
		_ = json.Unmarshal([]byte(s.DeliveryStatus), &delivery)
	}

	full := map[string]any{
		"id":             s.ID,
		"identityId":     s.IdentityID,
		"emailId":        s.EmailID,
		"threadId":       s.ThreadID,
		"envelope":       env,
		"sendAt":         time.Unix(s.SendAt, 0).UTC().Format(time.RFC3339),
		"undoStatus":     s.UndoStatus,
		"deliveryStatus": delivery,
		"dsnBlobIds":     []string{},
		"mdnBlobIds":     []string{},
	}
	if props == nil {
		return full
	}
	out := make(map[string]any, len(props)+1)
	out["id"] = s.ID
	for _, p := range props {
		if v, ok := full[p]; ok {
			out[p] = v
		}
	}
	return out
}

func (a *AccountService) handleEmailSubmissionChanges(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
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

	page, err := a.store.GetChanges(ctx, DataTypeEmailSubmission, args.SinceState, args.MaxChanges)
	if errors.Is(err, store.ErrCannotCalculateChanges) {
		return nil, newMethodError("cannotCalculateChanges", "cannot calculate submission changes")
	}
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	return okInvocation("EmailSubmission/changes", callID, map[string]any{
		"accountId":      a.userID,
		"oldState":       page.OldState,
		"newState":       page.NewState,
		"hasMoreChanges": page.HasMoreChanges,
		"created":        page.Created,
		"updated":        page.Updated,
		"destroyed":      page.Destroyed,
	})
}

func (a *AccountService) handleEmailSubmissionQuery(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID string `json:"accountId"`
		Filter    *struct {
			IdentityIDs []string `json:"identityIds"`
			EmailIDs    []string `json:"emailIds"`
			ThreadIDs   []string `json:"threadIds"`
			UndoStatus  string   `json:"undoStatus"`
		} `json:"filter"`
		Position       int  `json:"position"`
		Limit          *int `json:"limit"`
		CalculateTotal bool `json:"calculateTotal"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	var emailIDs, identityIDs, threadIDs []string
	var undoStatus string
	if args.Filter != nil {
		emailIDs = args.Filter.EmailIDs
		identityIDs = args.Filter.IdentityIDs
		threadIDs = args.Filter.ThreadIDs
		undoStatus = args.Filter.UndoStatus
	}

	allIDs, state, err := a.store.QuerySubmissions(ctx, emailIDs, identityIDs, threadIDs, undoStatus)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	total := len(allIDs)
	pos := args.Position
	if pos < 0 {
		pos = max(total+pos, 0)
	}
	end := total
	if args.Limit != nil {
		end = min(pos+max(*args.Limit, 0), total)
	}

	paged := []string{}
	if pos < total {
		paged = allIDs[pos:end]
	}

	resp := map[string]any{
		"accountId":           a.userID,
		"queryState":          state,
		"canCalculateChanges": false,
		"position":            pos,
		"ids":                 paged,
	}
	if args.CalculateTotal {
		resp["total"] = total
	}
	return okInvocation("EmailSubmission/query", callID, resp)
}

type submissionEnvelope struct {
	MailFrom *struct {
		Email      string         `json:"email"`
		Parameters map[string]any `json:"parameters,omitempty"`
	} `json:"mailFrom"`
	RcptTo []struct {
		Email      string         `json:"email"`
		Parameters map[string]any `json:"parameters,omitempty"`
	} `json:"rcptTo"`
}

func (a *AccountService) handleEmailSubmissionSet(ctx context.Context, rawArgs json.RawMessage, callID string, createdIDs map[string]string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID             string                      `json:"accountId"`
		IfInState             string                      `json:"ifInState"`
		Create                map[string]json.RawMessage  `json:"create"`
		Update                map[string]map[string]any   `json:"update"`
		Destroy               []string                    `json:"destroy"`
		OnSuccessUpdateEmail  map[string]map[string]any   `json:"onSuccessUpdateEmail"`
		OnSuccessDestroyEmail []string                    `json:"onSuccessDestroyEmail"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	// Serialize account submissions from ifInState check through SaveSubmission so concurrent
	// requests cannot both validate the same oldState and send duplicate messages.
	a.submissionMu.Lock()
	defer a.submissionMu.Unlock()

	oldState, err := a.store.State(ctx, DataTypeEmailSubmission)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}
	if args.IfInState != "" && args.IfInState != oldState {
		return nil, newMethodError("stateMismatch", "EmailSubmission state changed")
	}

	created := make(map[string]any)
	notCreated := make(map[string]SetError)
	updated := make(map[string]any)
	notUpdated := make(map[string]SetError)
	destroyed := make([]string, 0)
	notDestroyed := make(map[string]SetError)

	// Track submitted createID -> (emailID, extraSentProtonID if non-draft send created a separate Proton Sent message).
	type submittedInfo struct {
		submissionID string
		emailID      string
		extraSentID  string
	}
	succeeded := make(map[string]submittedInfo)
	changedTypes := make(map[string]string)

	for clientID, rawObj := range args.Create {
		var spec struct {
			IdentityID string              `json:"identityId"`
			EmailID    string              `json:"emailId"`
			Envelope   *submissionEnvelope `json:"envelope"`
		}
		if err := json.Unmarshal(rawObj, &spec); err != nil {
			notCreated[clientID] = SetError{Type: "invalidProperties", Description: err.Error()}
			continue
		}

		emailID := resolveCreationID(spec.EmailID, createdIDs)
		if emailID == "" {
			notCreated[clientID] = SetError{Type: "invalidProperties", Properties: []string{"emailId"}}
			continue
		}

		// Validate identity ownership and sending capability.
		a.identityMu.RLock()
		idState := a.identity.Clone()
		addrMode := a.addressMode
		a.identityMu.RUnlock()

		var fromAddr proton.Address
		var hasAddr bool
		if spec.IdentityID != "" {
			fromAddr, hasAddr = idState.GetAddrByID(spec.IdentityID)
		} else {
			var primaryErr error
			fromAddr, primaryErr = idState.GetPrimaryAddr()
			hasAddr = primaryErr == nil
		}
		if !hasAddr || fromAddr.Status != proton.AddressStatusEnabled || !bool(fromAddr.Send) {
			notCreated[clientID] = SetError{Type: "forbiddenFrom", Description: "identity is not allowed to send"}
			continue
		}

		fromEmail := fromAddr.Email
		var envTo []string
		explicitEnvelope := spec.Envelope != nil
		if explicitEnvelope {
			if spec.Envelope.MailFrom != nil && spec.Envelope.MailFrom.Email != "" {
				if addr, err := idState.GetAddr(spec.Envelope.MailFrom.Email); err != nil || !bool(addr.Send) || addr.Status != proton.AddressStatusEnabled {
					notCreated[clientID] = SetError{Type: "forbiddenMailFrom", Description: "envelope mailFrom not permitted"}
					continue
				}
				fromEmail = spec.Envelope.MailFrom.Email
			}
			for _, rcpt := range spec.Envelope.RcptTo {
				if rcpt.Email != "" {
					envTo = append(envTo, rcpt.Email)
				}
			}
			if len(envTo) == 0 {
				notCreated[clientID] = SetError{
					Type:        "noRecipients",
					Properties:  []string{"envelope"},
					Description: "explicit envelope has no rcptTo recipients",
				}
				continue
			}
		}

		recs, _, _, err := a.store.GetEmails(ctx, []string{emailID})
		if err != nil || len(recs) == 0 {
			notCreated[clientID] = SetError{Type: "notFound", Description: fmt.Sprintf("email %q not found", emailID)}
			continue
		}
		emailRec := recs[0]

		rawRFC822, hasRaw, _ := a.store.ReadDraftRaw(emailID)
		if !hasRaw && !emailRec.IsDraft {
			if downloaded, _, dlErr := a.DownloadBlob(ctx, emailRec.BlobID); dlErr == nil {
				rawRFC822 = downloaded
			}
		}

		var (
			sentMsg     proton.Message
			extraSentID string
		)
		if emailRec.IsDraft {
			sentMsg, err = a.sender.SendExistingDraft(ctx, idState, a.keyPassProvider.KeyPass(), emailID, fromEmail, envTo, explicitEnvelope, rawRFC822)
		} else {
			sentMsg, err = a.sender.SendRawMessage(ctx, idState, a.keyPassProvider.KeyPass(), addrMode, authAddrIDFromContext(ctx), fromEmail, envTo, explicitEnvelope, rawRFC822)
			if err == nil && sentMsg.ID != "" && sentMsg.ID != emailID {
				extraSentID = sentMsg.ID
			}
		}
		if err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}

		a.store.DeleteDraftRaw(emailID)

		// Update local SQLite copy immediately if Proton transitioned the draft into Sent in-place.
		if emailRec.IsDraft && sentMsg.ID == emailID {
			exposedMboxes, _ := a.store.GetMailboxIDSet(ctx)
			convID, _ := a.hook.LookupConversationID(sentMsg.ID)
			if convID == "" {
				convID = emailRec.ThreadID
			}
			sentRec := store.EmailFromProtonMetadata(sentMsg.MessageMetadata, convID, exposedMboxes)
			if len(sentRec.MailboxIDs) == 0 {
				sentRec.MailboxIDs = []string{proton.SentLabel}
			}
			sentRec.IsDraft = false
			sentRec.Unread = false
			if ct, upErr := a.store.UpsertEmailMetadata(ctx, sentRec, false); upErr == nil {
				maps.Copy(changedTypes, ct)
			}
		}

		subID := "sub-" + uuid.NewString()
		nowUnix := time.Now().Unix()
		envJSON := ""
		if spec.Envelope != nil {
			if b, err := json.Marshal(spec.Envelope); err == nil {
				envJSON = string(b)
			}
		}

		subRec := store.EmailSubmissionRecord{
			ID:         subID,
			IdentityID: fromAddr.ID,
			EmailID:    emailID,
			ThreadID:   emailRec.ThreadID,
			EnvelopeJSON: envJSON,
			SendAt:     nowUnix,
			UndoStatus: "final",
		}
		st, err := a.store.SaveSubmission(ctx, subRec)
		if err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		changedTypes[DataTypeEmailSubmission] = st

		createdIDs[clientID] = subID
		created[clientID] = map[string]any{
			"id":         subID,
			"threadId":   emailRec.ThreadID,
			"sendAt":     time.Unix(nowUnix, 0).UTC().Format(time.RFC3339),
			"undoStatus": "final",
		}
		succeeded[clientID] = submittedInfo{
			submissionID: subID,
			emailID:      emailID,
			extraSentID:  extraSentID,
		}
	}

	// Update submissions (undoStatus cannot be changed once final).
	for id := range args.Update {
		notUpdated[id] = SetError{Type: "cannotUnsend", Description: "submission is already final"}
	}

	// Destroy submission records.
	for _, id := range args.Destroy {
		id = resolveCreationID(id, createdIDs)
		ok, st, err := a.store.DeleteSubmission(ctx, id)
		if err != nil {
			notDestroyed[id] = SetError{Type: "serverFail", Description: err.Error()}
		} else if !ok {
			notDestroyed[id] = SetError{Type: "notFound"}
		} else {
			destroyed = append(destroyed, id)
			changedTypes[DataTypeEmailSubmission] = st
		}
	}

	newState, _ := a.store.State(ctx, DataTypeEmailSubmission)
	if len(changedTypes) > 0 {
		a.publishState(changedTypes)
	}

	subResp, mErr := okInvocation("EmailSubmission/set", callID, map[string]any{
		"accountId":    a.userID,
		"oldState":     oldState,
		"newState":     newState,
		"created":      nullableMap(created),
		"updated":      nullableMap(updated),
		"destroyed":    nullableSlice(destroyed),
		"notCreated":   nullableSetErrors(notCreated),
		"notUpdated":   nullableSetErrors(notUpdated),
		"notDestroyed": nullableSetErrors(notDestroyed),
	})
	if mErr != nil {
		return nil, mErr
	}

	// RFC 8621 §7.5: execute implicit Email/set for onSuccessUpdateEmail / onSuccessDestroyEmail.
	if len(succeeded) > 0 && (len(args.OnSuccessUpdateEmail) > 0 || len(args.OnSuccessDestroyEmail) > 0) {
		implicitUpdates := make(map[string]map[string]any)
		var implicitDestroys []string

		matchInfo := func(ref string) (submittedInfo, bool) {
			if cid, ok := strings.CutPrefix(ref, "#"); ok {
				info, found := succeeded[cid]
				return info, found
			}
			for _, info := range succeeded {
				if info.submissionID == ref {
					return info, true
				}
			}
			return submittedInfo{}, false
		}

		for ref, patch := range args.OnSuccessUpdateEmail {
			if info, ok := matchInfo(ref); ok {
				implicitUpdates[info.emailID] = patch
			}
		}

		for _, ref := range args.OnSuccessDestroyEmail {
			if info, ok := matchInfo(ref); ok {
				implicitDestroys = append(implicitDestroys, info.emailID)
				if info.extraSentID != "" {
					// Also remove the separate Proton Sent copy created when submitting a non-draft
					// (e.g. Flectar read receipt with onSuccessDestroyEmail).
					_ = a.client.DeleteMessage(ctx, info.extraSentID)
				}
			}
		}

		if len(implicitUpdates) > 0 || len(implicitDestroys) > 0 {
			if emailPayload, emailErr := a.executeEmailSet(ctx, "", nil, implicitUpdates, implicitDestroys, createdIDs); emailErr == nil {
				if invs, invErr := okInvocation("Email/set", callID, emailPayload); invErr == nil {
					subResp = append(subResp, invs...)
				}
			}
		}
	}

	return subResp, nil
}
