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
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/jmap/store"
	"github.com/bradenaw/juniper/stream"
	"github.com/google/uuid"
)

func (a *AccountService) checkAccountID(accountID string) *MethodError {
	if accountID == "" {
		return newMethodError("invalidArguments", "accountId is required")
	}
	if accountID != a.userID {
		return newMethodError("accountNotFound", fmt.Sprintf("unknown accountId %q", accountID))
	}
	return nil
}

// --- Mailbox/* ---

func (a *AccountService) handleMailboxGet(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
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
	if len(args.IDs) > MaxObjectsInGet {
		return nil, newMethodError("requestTooLarge", "ids exceeds maxObjectsInGet")
	}

	needCounts := args.Properties == nil || slices.ContainsFunc(args.Properties, func(p string) bool {
		return p == "totalEmails" || p == "unreadEmails" || p == "totalThreads" || p == "unreadThreads"
	})

	mboxes, notFound, state, err := a.store.GetMailboxes(ctx, args.IDs, needCounts)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	list := make([]map[string]any, 0, len(mboxes))
	for _, m := range mboxes {
		list = append(list, projectMailbox(m, args.Properties))
	}

	return okInvocation("Mailbox/get", callID, map[string]any{
		"accountId": a.userID,
		"state":     state,
		"list":      list,
		"notFound":  notFound,
	})
}

func projectMailbox(m store.MailboxRecord, props []string) map[string]any {
	isSystem := m.LabelType == proton.LabelTypeSystem
	isScheduled := m.ID == proton.AllScheduledLabel
	isFolder := m.LabelType == proton.LabelTypeFolder

	rights := map[string]bool{
		"mayReadItems":   true,
		"mayAddItems":    !isScheduled,
		"mayRemoveItems": !isScheduled,
		"maySetSeen":     true,
		"maySetKeywords": true,
		"mayCreateChild": isFolder,
		"mayRename":      !isSystem,
		"mayDelete":      !isSystem,
		"maySubmit":      !isScheduled,
	}

	var parentID any
	if m.ParentID != "" {
		parentID = m.ParentID
	}
	var role any
	if m.Role != "" {
		role = m.Role
	}

	full := map[string]any{
		"id":            m.ID,
		"name":          m.Name,
		"parentId":      parentID,
		"role":          role,
		"sortOrder":     m.SortOrder,
		"totalEmails":   m.TotalEmails,
		"unreadEmails":  m.UnreadEmails,
		"totalThreads":  m.TotalThreads,
		"unreadThreads": m.UnreadThreads,
		"myRights":      rights,
		"isSubscribed":  true,
	}

	if props == nil {
		return full
	}
	out := make(map[string]any, len(props)+1)
	out["id"] = m.ID
	for _, p := range props {
		if v, ok := full[p]; ok {
			out[p] = v
		}
	}
	return out
}

func (a *AccountService) handleMailboxChanges(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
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

	page, err := a.store.GetChanges(ctx, DataTypeMailbox, args.SinceState, args.MaxChanges)
	if errors.Is(err, store.ErrCannotCalculateChanges) {
		return nil, newMethodError("cannotCalculateChanges", "cannot calculate mailbox changes from sinceState")
	}
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	return okInvocation("Mailbox/changes", callID, map[string]any{
		"accountId":         a.userID,
		"oldState":          page.OldState,
		"newState":          page.NewState,
		"hasMoreChanges":    page.HasMoreChanges,
		"created":           page.Created,
		"updated":           page.Updated,
		"destroyed":         page.Destroyed,
		"updatedProperties": nil,
	})
}

func (a *AccountService) handleMailboxQuery(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID      string `json:"accountId"`
		Filter         *struct {
			ParentID   *string `json:"parentId"`
			Name       *string `json:"name"`
			Role       *string `json:"role"`
			HasAnyRole *bool   `json:"hasAnyRole"`
		} `json:"filter"`
		Sort           []store.Comparator `json:"sort"`
		Position       int                `json:"position"`
		Limit          *int               `json:"limit"`
		CalculateTotal bool               `json:"calculateTotal"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	all, _, state, err := a.store.GetMailboxes(ctx, nil, false)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	matched := make([]store.MailboxRecord, 0, len(all))
	for _, m := range all {
		if args.Filter != nil {
			if args.Filter.ParentID != nil && m.ParentID != *args.Filter.ParentID {
				continue
			}
			if args.Filter.Name != nil && !strings.Contains(strings.ToLower(m.Name), strings.ToLower(*args.Filter.Name)) {
				continue
			}
			if args.Filter.Role != nil && m.Role != *args.Filter.Role {
				continue
			}
			if args.Filter.HasAnyRole != nil && (m.Role != "") != *args.Filter.HasAnyRole {
				continue
			}
		}
		matched = append(matched, m)
	}

	if len(args.Sort) > 0 {
		slices.SortFunc(matched, func(x, y store.MailboxRecord) int {
			for _, c := range args.Sort {
				var d int
				switch c.Property {
				case "sortOrder":
					d = cmp.Compare(x.SortOrder, y.SortOrder)
				case "name":
					d = cmp.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name))
				}
				if d != 0 {
					if !c.IsAscending {
						return -d
					}
					return d
				}
			}
			return cmp.Compare(x.ID, y.ID)
		})
	}

	total := len(matched)
	pos := args.Position
	if pos < 0 {
		pos = max(total+pos, 0)
	}
	end := total
	if args.Limit != nil {
		end = min(pos+max(*args.Limit, 0), total)
	}

	ids := make([]string, 0)
	if pos < total {
		for _, m := range matched[pos:end] {
			ids = append(ids, m.ID)
		}
	}

	resp := map[string]any{
		"accountId":           a.userID,
		"queryState":          state,
		"canCalculateChanges": false,
		"position":            pos,
		"ids":                 ids,
	}
	if args.CalculateTotal {
		resp["total"] = total
	}
	return okInvocation("Mailbox/query", callID, resp)
}

func (a *AccountService) handleMailboxSet(ctx context.Context, rawArgs json.RawMessage, callID string, createdIDs map[string]string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID             string                       `json:"accountId"`
		IfInState             string                       `json:"ifInState"`
		Create                map[string]json.RawMessage   `json:"create"`
		Update                map[string]map[string]any    `json:"update"`
		Destroy               []string                     `json:"destroy"`
		OnDestroyRemoveEmails bool                         `json:"onDestroyRemoveEmails"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	oldState, err := a.store.State(ctx, DataTypeMailbox)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}
	if args.IfInState != "" && args.IfInState != oldState {
		return nil, newMethodError("stateMismatch", "Mailbox state changed")
	}

	created := make(map[string]any)
	notCreated := make(map[string]SetError)
	updated := make(map[string]any)
	notUpdated := make(map[string]SetError)
	destroyed := make([]string, 0)
	notDestroyed := make(map[string]SetError)

	// Create folders.
	for clientID, rawObj := range args.Create {
		var obj struct {
			Name     string  `json:"name"`
			ParentID *string `json:"parentId"`
			Role     *string `json:"role"`
		}
		if err := json.Unmarshal(rawObj, &obj); err != nil || strings.TrimSpace(obj.Name) == "" {
			notCreated[clientID] = SetError{Type: "invalidProperties", Properties: []string{"name"}, Description: "mailbox name is required"}
			continue
		}
		// If client requests creating a system role mailbox (e.g. Drafts/Sent) that already exists, return error.
		if obj.Role != nil && *obj.Role != "" {
			notCreated[clientID] = SetError{Type: "forbidden", Description: "cannot create system role mailbox"}
			continue
		}

		parentID := ""
		if obj.ParentID != nil {
			parentID = resolveCreationID(*obj.ParentID, createdIDs)
		}

		lbl, err := a.client.CreateLabel(ctx, proton.CreateLabelReq{
			Name:     obj.Name,
			ParentID: parentID,
			Color:    "#8080FF",
			Type:     proton.LabelTypeFolder,
		})
		if err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}

		_, _, _ = a.store.UpsertMailbox(ctx, lbl)
		createdIDs[clientID] = lbl.ID
		rec, _ := store.MailboxFromLabel(lbl)
		created[clientID] = projectMailbox(rec, nil)
	}

	// Update folders/labels.
	for id, patch := range args.Update {
		id = resolveCreationID(id, createdIDs)
		existing, _, _, err := a.store.GetMailboxes(ctx, []string{id}, false)
		if err != nil || len(existing) == 0 {
			notUpdated[id] = SetError{Type: "notFound"}
			continue
		}
		cur := existing[0]
		if cur.LabelType == proton.LabelTypeSystem {
			notUpdated[id] = SetError{Type: "forbidden", Description: "cannot modify system mailbox"}
			continue
		}

		name := cur.Name
		parentID := cur.ParentID
		if v, ok := patch["name"]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				name = s
			} else {
				notUpdated[id] = SetError{Type: "invalidProperties", Properties: []string{"name"}}
				continue
			}
		}
		if v, ok := patch["parentId"]; ok {
			if v == nil {
				parentID = ""
			} else if s, ok := v.(string); ok {
				parentID = resolveCreationID(s, createdIDs)
			}
		}

		lbl, err := a.client.UpdateLabel(ctx, id, proton.UpdateLabelReq{
			Name:     name,
			Color:    cmp.Or(cur.Color, "#8080FF"),
			ParentID: parentID,
		})
		if err != nil {
			notUpdated[id] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		_, _, _ = a.store.UpsertMailbox(ctx, lbl)
		updated[id] = nil
	}

	// Destroy folders/labels.
	changedTypes := make(map[string]string)
	for _, id := range args.Destroy {
		id = resolveCreationID(id, createdIDs)
		existing, _, _, err := a.store.GetMailboxes(ctx, []string{id}, true)
		if err != nil || len(existing) == 0 {
			notDestroyed[id] = SetError{Type: "notFound"}
			continue
		}
		if existing[0].LabelType == proton.LabelTypeSystem {
			notDestroyed[id] = SetError{Type: "forbidden", Description: "cannot destroy system mailbox"}
			continue
		}
		if !args.OnDestroyRemoveEmails && existing[0].TotalEmails > 0 {
			notDestroyed[id] = SetError{Type: "mailboxHasEmail", Description: "mailbox still contains emails"}
			continue
		}

		if err := a.client.DeleteLabel(ctx, id); err != nil {
			notDestroyed[id] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}
		if ct, err := a.store.DeleteMailbox(ctx, id); err == nil {
			maps.Copy(changedTypes, ct)
		}
		destroyed = append(destroyed, id)
	}

	newState, _ := a.store.State(ctx, DataTypeMailbox)
	if newState != oldState {
		changedTypes[DataTypeMailbox] = newState
	}
	if len(changedTypes) > 0 {
		a.publishState(changedTypes)
	}

	return okInvocation("Mailbox/set", callID, map[string]any{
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
}

// --- Thread/* ---

func (a *AccountService) handleThreadGet(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID string   `json:"accountId"`
		IDs       []string `json:"ids"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}
	if len(args.IDs) > MaxObjectsInGet {
		return nil, newMethodError("requestTooLarge", "ids exceeds maxObjectsInGet")
	}

	threads, notFound, state, err := a.store.GetThreads(ctx, args.IDs)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	list := make([]map[string]any, 0, len(threads))
	for _, t := range threads {
		list = append(list, map[string]any{
			"id":       t.ID,
			"emailIds": t.EmailIDs,
		})
	}

	return okInvocation("Thread/get", callID, map[string]any{
		"accountId": a.userID,
		"state":     state,
		"list":      list,
		"notFound":  notFound,
	})
}

func (a *AccountService) handleThreadChanges(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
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

	page, err := a.store.GetChanges(ctx, DataTypeThread, args.SinceState, args.MaxChanges)
	if errors.Is(err, store.ErrCannotCalculateChanges) {
		return nil, newMethodError("cannotCalculateChanges", "cannot calculate thread changes")
	}
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	return okInvocation("Thread/changes", callID, map[string]any{
		"accountId":      a.userID,
		"oldState":       page.OldState,
		"newState":       page.NewState,
		"hasMoreChanges": page.HasMoreChanges,
		"created":        page.Created,
		"updated":        page.Updated,
		"destroyed":      page.Destroyed,
	})
}

// --- Email/* ---

var defaultEmailProperties = []string{
	"id", "blobId", "threadId", "mailboxIds", "keywords", "size", "receivedAt",
	"messageId", "inReplyTo", "references", "sender", "from", "to", "cc", "bcc",
	"replyTo", "subject", "sentAt", "hasAttachment", "preview",
	"bodyValues", "textBody", "htmlBody", "attachments",
}

const maxSyncMetadataHydrateBatch = 25

// requiresBodyHydration returns true when the client explicitly asks for MIME structure,
// body text/HTML values, attachments, or the full raw headers list.
func requiresBodyHydration(props []string, fetchText, fetchHTML, fetchAll bool) bool {
	if props == nil || fetchText || fetchHTML || fetchAll {
		return true
	}
	for _, p := range props {
		switch p {
		case "headers", "bodyStructure", "textBody", "htmlBody", "attachments", "bodyValues":
			return true
		}
	}
	return false
}

// benefitsFromBodyHydration returns true when the client asks for metadata-adjacent fields
// (preview, inReplyTo, references, header:*) that are populated once a message is hydrated.
// For small batches (<= maxSyncMetadataHydrateBatch, e.g. viewing a thread or incremental sync)
// we hydrate synchronously; for bulk initial sync pages (e.g. 500 IDs) we return stored metadata
// immediately and let the background backfill hydrate them so HTTP requests never time out.
func benefitsFromBodyHydration(props []string) bool {
	for _, p := range props {
		if strings.HasPrefix(p, "header:") {
			return true
		}
		switch p {
		case "inReplyTo", "references", "preview":
			return true
		}
	}
	return false
}

func (a *AccountService) handleEmailGet(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID           string   `json:"accountId"`
		IDs                 []string `json:"ids"`
		Properties          []string `json:"properties"`
		BodyProperties      []string `json:"bodyProperties"`
		FetchTextBodyValues bool     `json:"fetchTextBodyValues"`
		FetchHTMLBodyValues bool     `json:"fetchHTMLBodyValues"`
		FetchAllBodyValues  bool     `json:"fetchAllBodyValues"`
		MaxBodyValueBytes   int      `json:"maxBodyValueBytes"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}
	if len(args.IDs) > MaxObjectsInGet {
		return nil, newMethodError("requestTooLarge", "ids exceeds maxObjectsInGet")
	}

	recs, notFound, state, err := a.store.GetEmails(ctx, args.IDs)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	mustHydrate := requiresBodyHydration(args.Properties, args.FetchTextBodyValues, args.FetchHTMLBodyValues, args.FetchAllBodyValues)
	wantHydrate := mustHydrate || benefitsFromBodyHydration(args.Properties)
	if wantHydrate {
		var toHydrate []string
		for _, r := range recs {
			if !r.BodyHydrated && r.HydrateError == "" {
				toHydrate = append(toHydrate, r.ID)
			}
		}
		if len(toHydrate) > 0 {
			if mustHydrate || len(toHydrate) <= maxSyncMetadataHydrateBatch {
				a.EnsureHydrated(ctx, toHydrate)
				// Reload hydrated rows cleanly.
				recs, notFound, state, err = a.store.GetEmails(ctx, args.IDs)
				if err != nil {
					return nil, newMethodError("serverFail", err.Error())
				}
			} else {
				a.wakeBackfill()
			}
		}
	}

	props := args.Properties
	if props == nil {
		props = defaultEmailProperties
	}

	list := make([]map[string]any, 0, len(recs))
	for _, r := range recs {
		list = append(list, projectEmail(r, props, args.BodyProperties, args.FetchTextBodyValues, args.FetchHTMLBodyValues, args.FetchAllBodyValues, args.MaxBodyValueBytes))
	}

	return okInvocation("Email/get", callID, map[string]any{
		"accountId": a.userID,
		"state":     state,
		"list":      list,
		"notFound":  notFound,
	})
}

func projectEmail(
	r store.EmailRecord,
	props []string,
	bodyProps []string,
	fetchText, fetchHTML, fetchAll bool,
	maxBodyBytes int,
) map[string]any {
	out := make(map[string]any, len(props)+1)
	out["id"] = r.ID

	var (
		parsedHdrs   []EmailHeader
		hdrsParsed   bool
		parsedStruct StoredBodyStructure
		structParsed bool
	)

	getHeaders := func() []EmailHeader {
		if !hdrsParsed {
			parsedHdrs = parseRawHeaders(r.RawHeaders)
			hdrsParsed = true
		}
		return parsedHdrs
	}

	getStruct := func() StoredBodyStructure {
		if !structParsed {
			if len(r.BodyStructure) > 0 {
				_ = json.Unmarshal(r.BodyStructure, &parsedStruct)
			}
			structParsed = true
		}
		return parsedStruct
	}

	for _, p := range props {
		switch p {
		case "id":
			out["id"] = r.ID
		case "blobId":
			out["blobId"] = r.BlobID
		case "threadId":
			out["threadId"] = r.ThreadID
		case "mailboxIds":
			m := make(map[string]bool, max(len(r.MailboxIDs), 1))
			for _, mid := range r.MailboxIDs {
				m[mid] = true
			}
			if len(m) == 0 {
				switch {
				case r.IsDraft:
					m[proton.DraftsLabel] = true
				case proton.MessageFlag(r.Flags)&proton.MessageFlagSent != 0:
					m[proton.SentLabel] = true
				default:
					m[proton.ArchiveLabel] = true
				}
			}
			out["mailboxIds"] = m
		case "keywords":
			kw := make(map[string]bool)
			if !r.Unread {
				kw["$seen"] = true
			}
			if r.Starred {
				kw["$flagged"] = true
			}
			if r.IsDraft {
				kw["$draft"] = true
			}
			if r.IsReplied {
				kw["$answered"] = true
			}
			if r.IsForwarded {
				kw["$forwarded"] = true
			}
			for _, custom := range r.CustomKeywords {
				kw[custom] = true
			}
			out["keywords"] = kw
		case "size":
			out["size"] = r.Size
		case "receivedAt":
			out["receivedAt"] = time.Unix(r.ReceivedAt, 0).UTC().Format(time.RFC3339)
		case "sentAt":
			ts := r.SentAt
			if ts == 0 {
				ts = r.ReceivedAt
			}
			out["sentAt"] = time.Unix(ts, 0).UTC().Format(time.RFC3339)
		case "messageId":
			if r.ExternalID != "" {
				out["messageId"] = []string{r.ExternalID}
			} else {
				out["messageId"] = nil
			}
		case "inReplyTo":
			if len(r.InReplyTo) > 0 {
				out["inReplyTo"] = r.InReplyTo
			} else {
				out["inReplyTo"] = nil
			}
		case "references":
			if len(r.References) > 0 {
				out["references"] = r.References
			} else {
				out["references"] = nil
			}
		case "sender":
			out["sender"] = nullableAddrs(r.Sender)
		case "from":
			out["from"] = nullableAddrs(r.From)
		case "to":
			out["to"] = nullableAddrs(r.To)
		case "cc":
			out["cc"] = nullableAddrs(r.CC)
		case "bcc":
			out["bcc"] = nullableAddrs(r.BCC)
		case "replyTo":
			out["replyTo"] = nullableAddrs(r.ReplyTo)
		case "subject":
			out["subject"] = r.Subject
		case "hasAttachment":
			out["hasAttachment"] = r.HasAttachment
		case "preview":
			out["preview"] = r.Preview
		case "headers":
			h := getHeaders()
			if h == nil {
				out["headers"] = []EmailHeader{}
			} else {
				out["headers"] = h
			}
		case "bodyStructure":
			st := getStruct()
			out["bodyStructure"] = projectBodyPart(st.BodyStructure, bodyProps)
		case "textBody":
			st := getStruct()
			out["textBody"] = projectBodyPartList(st.TextBody, bodyProps)
		case "htmlBody":
			st := getStruct()
			out["htmlBody"] = projectBodyPartList(st.HTMLBody, bodyProps)
		case "attachments":
			st := getStruct()
			out["attachments"] = projectBodyPartList(st.Attachments, bodyProps)
		case "bodyValues":
			st := getStruct()
			vals := make(map[string]BodyValue)
			addPartVal := func(bp BodyPart) {
				if bp.PartID == "" {
					return
				}
				text, ok := st.PartValues[bp.PartID]
				if !ok {
					switch bp.Type {
					case "text/plain":
						text = r.BodyPlain
					case "text/html":
						text = r.BodyHTML
					default:
						return
					}
				}
				truncated := false
				if maxBodyBytes > 0 && len(text) > maxBodyBytes {
					text = truncateUTF8Bytes(text, maxBodyBytes)
					truncated = true
				}
				vals[bp.PartID] = BodyValue{
					Value:       text,
					IsTruncated: truncated,
				}
			}
			if fetchText || fetchAll {
				for _, bp := range st.TextBody {
					addPartVal(bp)
				}
			}
			if fetchHTML || fetchAll {
				for _, bp := range st.HTMLBody {
					addPartVal(bp)
				}
			}
			if fetchAll {
				for _, bp := range st.Attachments {
					if strings.HasPrefix(bp.Type, "text/") {
						addPartVal(bp)
					}
				}
			}
			out["bodyValues"] = vals
		default:
			if strings.HasPrefix(p, "header:") {
				if val, ok := ProjectHeader(getHeaders(), p); ok {
					out[p] = val
				}
			}
		}
	}

	return out
}

func projectBodyPartList(parts []BodyPart, bodyProps []string) []map[string]any {
	out := make([]map[string]any, 0, len(parts))
	for _, bp := range parts {
		out = append(out, projectBodyPart(bp, bodyProps))
	}
	return out
}

func nullableAddrs(addrs []store.EmailAddress) any {
	if len(addrs) == 0 {
		return nil
	}
	return addrs
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && (s[maxBytes]&0xC0) == 0x80 {
		maxBytes--
	}
	return s[:maxBytes]
}

func (a *AccountService) handleEmailChanges(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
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

	page, err := a.store.GetChanges(ctx, DataTypeEmail, args.SinceState, args.MaxChanges)
	if errors.Is(err, store.ErrCannotCalculateChanges) {
		return nil, newMethodError("cannotCalculateChanges", "cannot calculate email changes")
	}
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}

	return okInvocation("Email/changes", callID, map[string]any{
		"accountId":      a.userID,
		"oldState":       page.OldState,
		"newState":       page.NewState,
		"hasMoreChanges": page.HasMoreChanges,
		"created":        page.Created,
		"updated":        page.Updated,
		"destroyed":      page.Destroyed,
	})
}

func (a *AccountService) handleEmailQuery(ctx context.Context, rawArgs json.RawMessage, callID string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID       string             `json:"accountId"`
		Filter          json.RawMessage    `json:"filter"`
		Sort            []store.Comparator `json:"sort"`
		Position        int                `json:"position"`
		Anchor          string             `json:"anchor"`
		AnchorOffset    int                `json:"anchorOffset"`
		Limit           *int               `json:"limit"`
		CalculateTotal  bool               `json:"calculateTotal"`
		CollapseThreads bool               `json:"collapseThreads"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	res, err := a.store.QueryEmails(ctx, store.EmailQueryParams{
		Filter:          args.Filter,
		Sort:            args.Sort,
		Position:        args.Position,
		Anchor:          args.Anchor,
		AnchorOffset:    args.AnchorOffset,
		Limit:           args.Limit,
		CalculateTotal:  args.CalculateTotal,
		CollapseThreads: args.CollapseThreads,
	})
	if err != nil {
		msg := err.Error()
		switch {
		case msg == "anchorNotFound":
			return nil, newMethodError("anchorNotFound", "anchor email not found")
		case strings.HasPrefix(msg, "unsupportedFilter:"):
			return nil, newMethodError("unsupportedFilter", strings.TrimPrefix(msg, "unsupportedFilter: "))
		case strings.HasPrefix(msg, "invalidArguments:"):
			return nil, newMethodError("invalidArguments", strings.TrimPrefix(msg, "invalidArguments: "))
		default:
			return nil, newMethodError("serverFail", msg)
		}
	}

	resp := map[string]any{
		"accountId":           a.userID,
		"queryState":          res.QueryState,
		"canCalculateChanges": res.CanCalculateChanges,
		"position":            res.Position,
		"ids":                 res.IDs,
	}
	if res.Total != nil {
		resp["total"] = *res.Total
	}
	return okInvocation("Email/query", callID, resp)
}

func (a *AccountService) handleEmailSet(ctx context.Context, rawArgs json.RawMessage, callID string, createdIDs map[string]string) ([]Invocation, *MethodError) {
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

	if len(args.Create)+len(args.Update)+len(args.Destroy) > MaxObjectsInSet {
		return nil, newMethodError("requestTooLarge", "operation count exceeds maxObjectsInSet")
	}

	payload, mErr := a.executeEmailSet(ctx, args.IfInState, args.Create, args.Update, args.Destroy, createdIDs)
	if mErr != nil {
		return nil, mErr
	}
	return okInvocation("Email/set", callID, payload)
}

func (a *AccountService) executeEmailSet(
	ctx context.Context,
	ifInState string,
	createMap map[string]json.RawMessage,
	updateMap map[string]map[string]any,
	destroyList []string,
	createdIDs map[string]string,
) (map[string]any, *MethodError) {
	oldState, err := a.store.State(ctx, DataTypeEmail)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}
	if ifInState != "" && ifInState != oldState {
		return nil, newMethodError("stateMismatch", "Email state changed")
	}

	created := make(map[string]any)
	notCreated := make(map[string]SetError)
	updated := make(map[string]any)
	notUpdated := make(map[string]SetError)
	destroyed := make([]string, 0)
	notDestroyed := make(map[string]SetError)

	changedTypes := make(map[string]string)

	// 1. Create drafts from structured JSON.
	for clientID, rawObj := range createMap {
		rawRFC822, err := a.buildRFC822FromJMAPCreate(ctx, rawObj)
		if err != nil {
			notCreated[clientID] = SetError{Type: "invalidProperties", Description: err.Error()}
			continue
		}

		a.identityMu.RLock()
		idState := a.identity.Clone()
		addrMode := a.addressMode
		a.identityMu.RUnlock()

		draft, err := a.sender.CreateDraftFromRFC822(ctx, idState, a.keyPassProvider.KeyPass(), addrMode, authAddrIDFromContext(ctx), rawRFC822)
		if err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}

		_ = a.store.SaveDraftRaw(draft.ID, rawRFC822)
		ct, rec := a.indexCreatedProtonMessage(ctx, draft)
		maps.Copy(changedTypes, ct)

		createdIDs[clientID] = draft.ID
		created[clientID] = map[string]any{
			"id":       rec.ID,
			"blobId":   rec.BlobID,
			"threadId": rec.ThreadID,
			"size":     rec.Size,
		}
	}

	// 2. Update mailboxIds & keywords.
	exposedMboxes, _ := a.store.GetMailboxIDSet(ctx)
	for rawID, patch := range updateMap {
		id := resolveCreationID(rawID, createdIDs)
		recs, _, _, err := a.store.GetEmails(ctx, []string{id})
		if err != nil || len(recs) == 0 {
			notUpdated[rawID] = SetError{Type: "notFound"}
			continue
		}
		cur := recs[0]

		ct, setErr := a.applyEmailPatch(ctx, cur, patch, exposedMboxes)
		if setErr != nil {
			notUpdated[rawID] = *setErr
			continue
		}
		maps.Copy(changedTypes, ct)
		updated[rawID] = nil
	}

	// 3. Destroy emails permanently.
	if len(destroyList) > 0 {
		resolvedIDs := make([]string, 0, len(destroyList))
		existingSet := make(map[string]struct{}, len(destroyList))

		for _, rawID := range destroyList {
			id := resolveCreationID(rawID, createdIDs)
			recs, _, _, _ := a.store.GetEmails(ctx, []string{id})
			if len(recs) == 0 {
				notDestroyed[rawID] = SetError{Type: "notFound"}
				continue
			}
			resolvedIDs = append(resolvedIDs, id)
			existingSet[id] = struct{}{}
		}

		if len(resolvedIDs) > 0 {
			if err := a.client.DeleteMessage(ctx, resolvedIDs...); err != nil {
				for _, id := range resolvedIDs {
					notDestroyed[id] = SetError{Type: "serverFail", Description: err.Error()}
				}
			} else {
				for _, id := range resolvedIDs {
					a.store.DeleteDraftRaw(id)
					ct, _ := a.store.SoftDeleteEmail(ctx, id)
					maps.Copy(changedTypes, ct)
					destroyed = append(destroyed, id)
				}
			}
		}
	}

	newState, _ := a.store.State(ctx, DataTypeEmail)
	if len(changedTypes) > 0 {
		a.publishState(changedTypes)
	}

	return map[string]any{
		"accountId":    a.userID,
		"oldState":     oldState,
		"newState":     newState,
		"created":      nullableMap(created),
		"updated":      nullableMap(updated),
		"destroyed":    nullableSlice(destroyed),
		"notCreated":   nullableSetErrors(notCreated),
		"notUpdated":   nullableSetErrors(notUpdated),
		"notDestroyed": nullableSetErrors(notDestroyed),
	}, nil
}

func (a *AccountService) applyEmailPatch(
	ctx context.Context,
	cur store.EmailRecord,
	patch map[string]any,
	exposedMboxes map[string]struct{},
) (map[string]string, *SetError) {
	desiredMboxes := make(map[string]bool, len(cur.MailboxIDs))
	for _, mid := range cur.MailboxIDs {
		desiredMboxes[mid] = true
	}

	desiredKeywords := map[string]bool{
		"$seen":      !cur.Unread,
		"$flagged":   cur.Starred,
		"$draft":     cur.IsDraft,
		"$answered":  cur.IsReplied,
		"$forwarded": cur.IsForwarded,
	}
	for _, kw := range cur.CustomKeywords {
		desiredKeywords[kw] = true
	}

	mboxesTouched := false
	keywordsTouched := false

	for k, v := range patch {
		switch {
		case k == "mailboxIds":
			mboxesTouched = true
			clear(desiredMboxes)
			m, ok := v.(map[string]any)
			if !ok {
				return nil, &SetError{Type: "invalidProperties", Properties: []string{"mailboxIds"}}
			}
			for mid, flag := range m {
				if b, ok := flag.(bool); ok && b {
					desiredMboxes[mid] = true
				}
			}
		case strings.HasPrefix(k, "mailboxIds/"):
			mboxesTouched = true
			mid := unescapeJSONPointer(strings.TrimPrefix(k, "mailboxIds/"))
			if v == nil {
				delete(desiredMboxes, mid)
			} else if b, ok := v.(bool); ok && b {
				desiredMboxes[mid] = true
			} else {
				delete(desiredMboxes, mid)
			}
		case k == "keywords":
			keywordsTouched = true
			clear(desiredKeywords)
			m, ok := v.(map[string]any)
			if !ok {
				return nil, &SetError{Type: "invalidProperties", Properties: []string{"keywords"}}
			}
			for kw, flag := range m {
				if b, ok := flag.(bool); ok && b {
					desiredKeywords[kw] = true
				}
			}
		case strings.HasPrefix(k, "keywords/"):
			keywordsTouched = true
			kw := unescapeJSONPointer(strings.TrimPrefix(k, "keywords/"))
			if v == nil {
				delete(desiredKeywords, kw)
			} else if b, ok := v.(bool); ok && b {
				desiredKeywords[kw] = true
			} else {
				delete(desiredKeywords, kw)
			}
		default:
			return nil, &SetError{Type: "invalidProperties", Properties: []string{k}, Description: "immutable or unknown Email property"}
		}
	}

	if mboxesTouched {
		if len(desiredMboxes) == 0 {
			return nil, &SetError{Type: "invalidProperties", Properties: []string{"mailboxIds"}, Description: "email must belong to at least one mailbox"}
		}
		for mid := range desiredMboxes {
			if _, ok := exposedMboxes[mid]; !ok {
				return nil, &SetError{Type: "invalidProperties", Properties: []string{"mailboxIds"}, Description: fmt.Sprintf("unknown mailbox %q", mid)}
			}
		}

		curSet := make(map[string]bool, len(cur.MailboxIDs))
		for _, mid := range cur.MailboxIDs {
			curSet[mid] = true
		}

		// Add newly desired mailboxes first (in Proton, labeling into another exclusive folder
		// automatically moves the message out of its previous exclusive folder).
		for mid := range desiredMboxes {
			if !curSet[mid] {
				if err := a.client.LabelMessages(ctx, []string{cur.ID}, mid); err != nil {
					return nil, &SetError{Type: "serverFail", Description: err.Error()}
				}
			}
		}
		for mid := range curSet {
			if !desiredMboxes[mid] {
				// Skip removing exclusive system folders if we already labeled into another exclusive folder;
				// calling UnlabelMessages on custom labels or remaining folders is always safe.
				if err := a.client.UnlabelMessages(ctx, []string{cur.ID}, mid); err != nil {
					// Proton returns error if unlabeling an exclusive folder already moved out; ignore if benign.
					a.log.WithError(err).WithFields(map[string]any{"emailID": cur.ID, "labelID": mid}).Debug("UnlabelMessages returned error")
				}
			}
		}

		cur.MailboxIDs = slices.Collect(maps.Keys(desiredMboxes))
	}

	var customAdd, customRem []string
	if keywordsTouched {
		wantSeen := desiredKeywords["$seen"]
		if wantSeen != !cur.Unread {
			var err error
			if wantSeen {
				err = a.client.MarkMessagesRead(ctx, cur.ID)
			} else {
				err = a.client.MarkMessagesUnread(ctx, cur.ID)
			}
			if err != nil {
				return nil, &SetError{Type: "serverFail", Description: err.Error()}
			}
			cur.Unread = !wantSeen
		}

		wantStarred := desiredKeywords["$flagged"]
		if wantStarred != cur.Starred {
			var err error
			if wantStarred {
				err = a.client.LabelMessages(ctx, []string{cur.ID}, proton.StarredLabel)
			} else {
				err = a.client.UnlabelMessages(ctx, []string{cur.ID}, proton.StarredLabel)
			}
			if err != nil {
				return nil, &SetError{Type: "serverFail", Description: err.Error()}
			}
			cur.Starred = wantStarred
		}

		wantFwd := desiredKeywords["$forwarded"]
		if wantFwd != cur.IsForwarded {
			var err error
			if wantFwd {
				err = a.client.MarkMessagesForwarded(ctx, cur.ID)
			} else {
				err = a.client.MarkMessagesUnForwarded(ctx, cur.ID)
			}
			if err != nil {
				return nil, &SetError{Type: "serverFail", Description: err.Error()}
			}
			cur.IsForwarded = wantFwd
		}

		// Track local-only custom keywords (e.g. $mdnsent).
		prevCustom := make(map[string]bool, len(cur.CustomKeywords))
		for _, kw := range cur.CustomKeywords {
			prevCustom[kw] = true
		}
		for kw, set := range desiredKeywords {
			if !set || isSystemKeyword(kw) {
				continue
			}
			if !prevCustom[kw] {
				customAdd = append(customAdd, kw)
			}
		}
		for kw := range prevCustom {
			if !desiredKeywords[kw] {
				customRem = append(customRem, kw)
			}
		}
	}

	changedTypes, err := a.store.UpsertEmailMetadata(ctx, cur, false)
	if err != nil {
		return nil, &SetError{Type: "serverFail", Description: err.Error()}
	}
	if changedTypes == nil {
		changedTypes = make(map[string]string)
	}
	if len(customAdd) > 0 || len(customRem) > 0 {
		st, err := a.store.SetEmailCustomKeywords(ctx, cur.ID, customAdd, customRem)
		if err != nil {
			return nil, &SetError{Type: "serverFail", Description: err.Error()}
		}
		changedTypes[DataTypeEmail] = st
	}

	return changedTypes, nil
}

func (a *AccountService) handleEmailImport(ctx context.Context, rawArgs json.RawMessage, callID string, createdIDs map[string]string) ([]Invocation, *MethodError) {
	var args struct {
		AccountID string `json:"accountId"`
		IfInState string `json:"ifInState"`
		Emails    map[string]struct {
			BlobID     string          `json:"blobId"`
			MailboxIDs map[string]bool `json:"mailboxIds"`
			Keywords   map[string]bool `json:"keywords"`
			ReceivedAt string          `json:"receivedAt"`
		} `json:"emails"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", err.Error())
	}
	if mErr := a.checkAccountID(args.AccountID); mErr != nil {
		return nil, mErr
	}

	oldState, err := a.store.State(ctx, DataTypeEmail)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}
	if args.IfInState != "" && args.IfInState != oldState {
		return nil, newMethodError("stateMismatch", "Email state changed")
	}

	created := make(map[string]any)
	notCreated := make(map[string]SetError)
	changedTypes := make(map[string]string)

	for clientID, spec := range args.Emails {
		rawRFC822, _, err := a.store.ReadUpload(spec.BlobID)
		if errors.Is(err, os.ErrNotExist) {
			notCreated[clientID] = SetError{Type: "blobNotFound", Description: fmt.Sprintf("upload %q not found", spec.BlobID)}
			continue
		}
		if err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}

		labelIDs := make([]string, 0, len(spec.MailboxIDs))
		isDraft := spec.Keywords["$draft"]
		for mid, ok := range spec.MailboxIDs {
			if !ok {
				continue
			}
			mid = resolveCreationID(mid, createdIDs)
			labelIDs = append(labelIDs, mid)
			if mid == proton.DraftsLabel {
				isDraft = true
			}
		}
		if len(labelIDs) == 0 {
			notCreated[clientID] = SetError{Type: "invalidProperties", Properties: []string{"mailboxIds"}}
			continue
		}

		a.identityMu.RLock()
		idState := a.identity.Clone()
		addrMode := a.addressMode
		a.identityMu.RUnlock()

		var customKWs []string
		for kw, set := range spec.Keywords {
			if set && !isSystemKeyword(kw) {
				customKWs = append(customKWs, kw)
			}
		}

		if isDraft {
			draft, err := a.sender.CreateDraftFromRFC822(ctx, idState, a.keyPassProvider.KeyPass(), addrMode, authAddrIDFromContext(ctx), rawRFC822)
			if err != nil {
				notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
				continue
			}

			_ = a.store.SaveDraftRaw(draft.ID, rawRFC822)
			ct, rec := a.indexCreatedProtonMessage(ctx, draft)
			maps.Copy(changedTypes, ct)

			if len(customKWs) > 0 {
				if st, err := a.store.SetEmailCustomKeywords(ctx, draft.ID, customKWs, nil); err == nil {
					changedTypes[DataTypeEmail] = st
				}
			}

			createdIDs[clientID] = draft.ID
			created[clientID] = map[string]any{
				"id":       rec.ID,
				"blobId":   rec.BlobID,
				"threadId": rec.ThreadID,
				"size":     rec.Size,
			}
			continue
		}

		// Non-draft import via Proton ImportMessages API.
		importFlags := proton.MessageFlagImported
		if slices.Contains(labelIDs, proton.SentLabel) {
			importFlags |= proton.MessageFlagSent
		} else {
			importFlags |= proton.MessageFlagReceived
		}
		if spec.Keywords["$flagged"] {
			labelIDs = append(labelIDs, proton.StarredLabel)
		}

		primaryAddr, err := idState.GetPrimaryAddr()
		if err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}

		var importedID string
		err = a.withAddrKR(primaryAddr.ID, func(_, addrKR *crypto.KeyRing) error {
			importStream, err := a.client.ImportMessages(ctx, addrKR, 1, 1, proton.ImportReq{
				Metadata: proton.ImportMetadata{
					AddressID: primaryAddr.ID,
					LabelIDs:  labelIDs,
					Unread:    proton.Bool(!spec.Keywords["$seen"]),
					Flags:     importFlags,
				},
				Message: rawRFC822,
			})
			if err != nil {
				return err
			}
			results, err := stream.Collect(ctx, importStream)
			if err != nil {
				return err
			}
			for _, res := range results {
				if res.Code != proton.SuccessCode && res.Code != 0 {
					return res.APIError
				}
				importedID = res.MessageID
			}
			return nil
		})
		if err != nil || importedID == "" {
			desc := "import failed"
			if err != nil {
				desc = err.Error()
			}
			notCreated[clientID] = SetError{Type: "serverFail", Description: desc}
			continue
		}

		// Save raw bytes so an immediately following EmailSubmission/set (e.g. Flectar read receipt)
		// has the exact MIME bytes ready without re-downloading.
		_ = a.store.SaveDraftRaw(importedID, rawRFC822)

		msg, err := a.client.GetMessage(ctx, importedID)
		if err != nil {
			notCreated[clientID] = SetError{Type: "serverFail", Description: err.Error()}
			continue
		}

		ct, rec := a.indexCreatedProtonMessage(ctx, msg)
		maps.Copy(changedTypes, ct)

		if len(customKWs) > 0 {
			if st, err := a.store.SetEmailCustomKeywords(ctx, msg.ID, customKWs, nil); err == nil {
				changedTypes[DataTypeEmail] = st
			}
		}

		createdIDs[clientID] = msg.ID
		created[clientID] = map[string]any{
			"id":       rec.ID,
			"blobId":   rec.BlobID,
			"threadId": rec.ThreadID,
			"size":     rec.Size,
		}
	}

	newState, _ := a.store.State(ctx, DataTypeEmail)
	if len(changedTypes) > 0 {
		a.publishState(changedTypes)
	}

	return okInvocation("Email/import", callID, map[string]any{
		"accountId":  a.userID,
		"oldState":   oldState,
		"newState":   newState,
		"created":    nullableMap(created),
		"notCreated": nullableSetErrors(notCreated),
	})
}

func (a *AccountService) indexCreatedProtonMessage(ctx context.Context, msg proton.Message) (map[string]string, store.EmailRecord) {
	exposedMboxes, _ := a.store.GetMailboxIDSet(ctx)
	convID, _ := a.hook.LookupConversationID(msg.ID)
	rec := store.EmailFromProtonMetadata(msg.MessageMetadata, convID, exposedMboxes)
	if a.store.ThreadingMode() == store.ThreadingReferences {
		extID, irt, refs := extractThreadingHeaders(msg)
		if len(irt) == 0 && len(refs) == 0 {
			if rawDraft, ok, _ := a.store.ReadDraftRaw(msg.ID); ok && len(rawDraft) > 0 {
				dExt, dIRT, dRefs := extractThreadingHeadersFromRaw(string(rawDraft))
				extID = cmp.Or(extID, dExt)
				irt = dIRT
				refs = dRefs
			}
		}
		rec.ExternalID = cmp.Or(extID, rec.ExternalID)
		rec.InReplyTo = irt
		rec.References = refs
	}
	ct, _ := a.store.UpsertEmailMetadata(ctx, rec, false)
	if msg.Body != "" {
		_ = a.decryptAndStoreBody(ctx, msg)
	}
	if recs, _, _, err := a.store.GetEmails(ctx, []string{msg.ID}); err == nil && len(recs) > 0 {
		rec = recs[0]
	}
	return ct, rec
}

func (a *AccountService) buildRFC822FromJMAPCreate(ctx context.Context, rawObj json.RawMessage) ([]byte, error) {
	var obj struct {
		From          []store.EmailAddress `json:"from"`
		To            []store.EmailAddress `json:"to"`
		CC            []store.EmailAddress `json:"cc"`
		BCC           []store.EmailAddress `json:"bcc"`
		Subject       string               `json:"subject"`
		InReplyTo     []string             `json:"inReplyTo"`
		References    []string             `json:"references"`
		TextBody      []BodyPart           `json:"textBody"`
		HTMLBody      []BodyPart           `json:"htmlBody"`
		Attachments   []BodyPart           `json:"attachments"`
		BodyStructure json.RawMessage      `json:"bodyStructure"`
		BodyValues    map[string]BodyValue `json:"bodyValues"`
	}
	if err := json.Unmarshal(rawObj, &obj); err != nil {
		return nil, err
	}

	if len(obj.BodyStructure) > 0 && string(bytes.TrimSpace(obj.BodyStructure)) != "null" {
		return nil, errors.New("custom bodyStructure creation is not supported; use textBody/htmlBody/attachments or Email/import")
	}

	var b strings.Builder
	writeAddrs := func(hdr string, addrs []store.EmailAddress) {
		if len(addrs) == 0 {
			return
		}
		b.WriteString(hdr + ": ")
		for i, addr := range addrs {
			if i > 0 {
				b.WriteString(", ")
			}
			if addr.Name != "" {
				fmt.Fprintf(&b, "%q <%s>", addr.Name, addr.Email)
			} else {
				b.WriteString(addr.Email)
			}
		}
		b.WriteString("\r\n")
	}

	writeAddrs("From", obj.From)
	writeAddrs("To", obj.To)
	writeAddrs("Cc", obj.CC)
	writeAddrs("Bcc", obj.BCC)
	fmt.Fprintf(&b, "Subject: %s\r\n", obj.Subject)
	fmt.Fprintf(&b, "Date: %s\r\n", time.Now().UTC().Format(time.RFC1123Z))
	if len(obj.InReplyTo) > 0 {
		fmt.Fprintf(&b, "In-Reply-To: <%s>\r\n", strings.Trim(obj.InReplyTo[0], "<>"))
	}
	if len(obj.References) > 0 {
		refs := make([]string, 0, len(obj.References))
		for _, r := range obj.References {
			refs = append(refs, "<"+strings.Trim(r, "<>")+">")
		}
		fmt.Fprintf(&b, "References: %s\r\n", strings.Join(refs, " "))
	}

	var htmlBody, plainBody string
	if len(obj.HTMLBody) > 0 {
		if v, ok := obj.BodyValues[obj.HTMLBody[0].PartID]; ok {
			htmlBody = v.Value
		}
	}
	if len(obj.TextBody) > 0 {
		if v, ok := obj.BodyValues[obj.TextBody[0].PartID]; ok {
			plainBody = v.Value
		}
	}

	b.WriteString("MIME-Version: 1.0\r\n")

	if len(obj.Attachments) == 0 {
		if htmlBody != "" {
			fmt.Fprintf(&b, "Content-Type: text/html; charset=utf-8\r\n\r\n%s", htmlBody)
		} else {
			fmt.Fprintf(&b, "Content-Type: text/plain; charset=utf-8\r\n\r\n%s", plainBody)
		}
		return []byte(b.String()), nil
	}

	// Build multipart/mixed containing the primary body part plus all resolved attachment blobs.
	boundary := "jmap-mixed-" + strings.ReplaceAll(uuid.NewString(), "-", "")
	fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=%q\r\n\r\n", boundary)

	// Body part.
	fmt.Fprintf(&b, "--%s\r\n", boundary)
	if htmlBody != "" {
		fmt.Fprintf(&b, "Content-Type: text/html; charset=utf-8\r\n\r\n%s\r\n", htmlBody)
	} else {
		fmt.Fprintf(&b, "Content-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n", plainBody)
	}

	// Attachment parts.
	for i, att := range obj.Attachments {
		if att.BlobID == "" {
			return nil, fmt.Errorf("attachment %d missing blobId", i)
		}
		var rawName, rawDisp, rawCID string
		if att.Name != nil {
			rawName = *att.Name
		}
		if att.Disposition != nil {
			rawDisp = *att.Disposition
		}
		if att.CID != nil {
			rawCID = *att.CID
		}
		data, ct, err := a.DownloadBlob(ctx, att.BlobID)
		if err != nil {
			return nil, fmt.Errorf("attachment %q blob %q: %w", rawName, att.BlobID, err)
		}
		mimeType := cmp.Or(att.Type, ct, "application/octet-stream")
		name := cmp.Or(rawName, fmt.Sprintf("attachment-%d", i+1))
		disp := cmp.Or(rawDisp, "attachment")

		fmt.Fprintf(&b, "--%s\r\n", boundary)
		fmt.Fprintf(&b, "Content-Type: %s; name=%q\r\n", mimeType, name)
		fmt.Fprintf(&b, "Content-Disposition: %s; filename=%q\r\n", disp, name)
		if rawCID != "" {
			fmt.Fprintf(&b, "Content-ID: <%s>\r\n", strings.Trim(rawCID, "<>"))
		}
		b.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		enc := base64.StdEncoding.EncodeToString(data)
		for off := 0; off < len(enc); off += 76 {
			end := min(off+76, len(enc))
			b.WriteString(enc[off:end])
			b.WriteString("\r\n")
		}
	}
	fmt.Fprintf(&b, "--%s--\r\n", boundary)

	return []byte(b.String()), nil
}

func isSystemKeyword(kw string) bool {
	switch kw {
	case "$seen", "$flagged", "$draft", "$answered", "$forwarded":
		return true
	}
	return false
}

func unescapeJSONPointer(tok string) string {
	tok = strings.ReplaceAll(tok, "~1", "/")
	return strings.ReplaceAll(tok, "~0", "~")
}

func nullableMap(m map[string]any) any {
	if len(m) == 0 {
		return nil
	}
	return m
}

func nullableSetErrors(m map[string]SetError) any {
	if len(m) == 0 {
		return nil
	}
	return m
}

func nullableSlice(s []string) any {
	if len(s) == 0 {
		return nil
	}
	return s
}
