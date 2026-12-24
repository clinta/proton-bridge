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
	"io"
	"maps"
	"net/http"
)

var supportedCapabilities = map[string]struct{}{
	CapCore:       {},
	CapMail:       {},
	CapSubmission: {},
	CapContacts:   {},
	CapCalendars:  {},
}

func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request, acct *AccountService) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxSizeRequest+1)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			writeProblem(w, http.StatusRequestEntityTooLarge, ProblemDetails{
				Type:   ProblemLimit,
				Status: http.StatusRequestEntityTooLarge,
				Detail: "request exceeds maxSizeRequest",
				Limit:  "maxSizeRequest",
			})
			return
		}
		writeProblem(w, http.StatusBadRequest, ProblemDetails{
			Type:   ProblemNotJSON,
			Status: http.StatusBadRequest,
			Detail: "failed to read request body",
		})
		return
	}
	if len(body) > MaxSizeRequest {
		writeProblem(w, http.StatusRequestEntityTooLarge, ProblemDetails{
			Type:   ProblemLimit,
			Status: http.StatusRequestEntityTooLarge,
			Detail: "request exceeds maxSizeRequest",
			Limit:  "maxSizeRequest",
		})
		return
	}

	var req Request
	if err := json.Unmarshal(body, &req); err != nil {
		writeProblem(w, http.StatusBadRequest, ProblemDetails{
			Type:   ProblemNotJSON,
			Status: http.StatusBadRequest,
			Detail: fmt.Sprintf("invalid JSON: %v", err),
		})
		return
	}

	if len(req.Using) == 0 || req.MethodCalls == nil {
		writeProblem(w, http.StatusBadRequest, ProblemDetails{
			Type:   ProblemNotRequest,
			Status: http.StatusBadRequest,
			Detail: "using and methodCalls are required",
		})
		return
	}

	if len(req.MethodCalls) > MaxCallsInRequest {
		writeProblem(w, http.StatusBadRequest, ProblemDetails{
			Type:   ProblemLimit,
			Status: http.StatusBadRequest,
			Detail: "request exceeds maxCallsInRequest",
			Limit:  "maxCallsInRequest",
		})
		return
	}

	usingSet := make(map[string]struct{}, len(req.Using))
	for _, capURI := range req.Using {
		if _, ok := supportedCapabilities[capURI]; !ok {
			writeProblem(w, http.StatusBadRequest, ProblemDetails{
				Type:   ProblemUnknownCapability,
				Status: http.StatusBadRequest,
				Detail: fmt.Sprintf("unsupported capability %q", capURI),
			})
			return
		}
		usingSet[capURI] = struct{}{}
	}

	createdIDs := make(map[string]string)
	maps.Copy(createdIDs, req.CreatedIDs)

	responses := make([]Invocation, 0, len(req.MethodCalls))
	ctx := r.Context()

	for _, call := range req.MethodCalls {
		resolvedArgs, refErr := resolveResultReferences(call.Args, responses)
		if refErr != nil {
			s.log.WithFields(map[string]any{
				"user":   acct.AccountID(),
				"method": call.Name,
				"callId": call.CallID,
				"type":   refErr.Type,
				"desc":   refErr.Description,
			}).Warn("JMAP result reference error")
			responses = append(responses, errorInvocation(call.CallID, refErr))
			continue
		}

		resInvs, mErr := s.dispatchMethod(ctx, acct, usingSet, call.Name, resolvedArgs, call.CallID, createdIDs)
		if mErr != nil {
			s.log.WithFields(map[string]any{
				"user":   acct.AccountID(),
				"method": call.Name,
				"callId": call.CallID,
				"type":   mErr.Type,
				"desc":   mErr.Description,
			}).Warn("JMAP method error")
			responses = append(responses, errorInvocation(call.CallID, mErr))
			continue
		}
		responses = append(responses, resInvs...)
	}

	resp := Response{
		MethodResponses: responses,
		SessionState:    s.SessionState(),
	}
	if len(createdIDs) > 0 {
		resp.CreatedIDs = createdIDs
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) dispatchMethod(
	ctx context.Context,
	acct *AccountService,
	using map[string]struct{},
	method string,
	rawArgs json.RawMessage,
	callID string,
	createdIDs map[string]string,
) ([]Invocation, *MethodError) {
	if method == "Core/echo" {
		return []Invocation{{Name: "Core/echo", Args: rawArgs, CallID: callID}}, nil
	}

	requireCap := func(capURI string) *MethodError {
		if _, ok := using[capURI]; !ok {
			return newMethodError("unknownMethod", fmt.Sprintf("capability %s not declared in using", capURI))
		}
		return nil
	}

	switch method {
	case "Mailbox/get":
		if err := requireCap(CapMail); err != nil {
			return nil, err
		}
		return acct.handleMailboxGet(ctx, rawArgs, callID)
	case "Mailbox/changes":
		if err := requireCap(CapMail); err != nil {
			return nil, err
		}
		return acct.handleMailboxChanges(ctx, rawArgs, callID)
	case "Mailbox/query":
		if err := requireCap(CapMail); err != nil {
			return nil, err
		}
		return acct.handleMailboxQuery(ctx, rawArgs, callID)
	case "Mailbox/set":
		if err := requireCap(CapMail); err != nil {
			return nil, err
		}
		return acct.handleMailboxSet(ctx, rawArgs, callID, createdIDs)

	case "Thread/get":
		if err := requireCap(CapMail); err != nil {
			return nil, err
		}
		return acct.handleThreadGet(ctx, rawArgs, callID)
	case "Thread/changes":
		if err := requireCap(CapMail); err != nil {
			return nil, err
		}
		return acct.handleThreadChanges(ctx, rawArgs, callID)

	case "Email/get":
		if err := requireCap(CapMail); err != nil {
			return nil, err
		}
		return acct.handleEmailGet(ctx, rawArgs, callID)
	case "Email/changes":
		if err := requireCap(CapMail); err != nil {
			return nil, err
		}
		return acct.handleEmailChanges(ctx, rawArgs, callID)
	case "Email/query":
		if err := requireCap(CapMail); err != nil {
			return nil, err
		}
		return acct.handleEmailQuery(ctx, rawArgs, callID)
	case "Email/set":
		if err := requireCap(CapMail); err != nil {
			return nil, err
		}
		return acct.handleEmailSet(ctx, rawArgs, callID, createdIDs)
	case "Email/import":
		if err := requireCap(CapMail); err != nil {
			return nil, err
		}
		return acct.handleEmailImport(ctx, rawArgs, callID, createdIDs)

	case "Identity/get":
		if err := requireCap(CapSubmission); err != nil {
			return nil, err
		}
		return acct.handleIdentityGet(ctx, rawArgs, callID)
	case "Identity/changes":
		if err := requireCap(CapSubmission); err != nil {
			return nil, err
		}
		return acct.handleIdentityChanges(ctx, rawArgs, callID)

	case "EmailSubmission/get":
		if err := requireCap(CapSubmission); err != nil {
			return nil, err
		}
		return acct.handleEmailSubmissionGet(ctx, rawArgs, callID)
	case "EmailSubmission/changes":
		if err := requireCap(CapSubmission); err != nil {
			return nil, err
		}
		return acct.handleEmailSubmissionChanges(ctx, rawArgs, callID)
	case "EmailSubmission/query":
		if err := requireCap(CapSubmission); err != nil {
			return nil, err
		}
		return acct.handleEmailSubmissionQuery(ctx, rawArgs, callID)
	case "EmailSubmission/set":
		if err := requireCap(CapSubmission); err != nil {
			return nil, err
		}
		return acct.handleEmailSubmissionSet(ctx, rawArgs, callID, createdIDs)

	case "AddressBook/get":
		if err := requireCap(CapContacts); err != nil {
			return nil, err
		}
		return acct.handleAddressBookGet(ctx, rawArgs, callID)
	case "AddressBook/changes":
		if err := requireCap(CapContacts); err != nil {
			return nil, err
		}
		return acct.handleAddressBookChanges(ctx, rawArgs, callID)
	case "AddressBook/set":
		if err := requireCap(CapContacts); err != nil {
			return nil, err
		}
		return acct.handleAddressBookSet(ctx, rawArgs, callID)

	case "ContactCard/get":
		if err := requireCap(CapContacts); err != nil {
			return nil, err
		}
		return acct.handleContactCardGet(ctx, rawArgs, callID)
	case "ContactCard/changes":
		if err := requireCap(CapContacts); err != nil {
			return nil, err
		}
		return acct.handleContactCardChanges(ctx, rawArgs, callID)
	case "ContactCard/query":
		if err := requireCap(CapContacts); err != nil {
			return nil, err
		}
		return acct.handleContactCardQuery(ctx, rawArgs, callID)
	case "ContactCard/set":
		if err := requireCap(CapContacts); err != nil {
			return nil, err
		}
		return acct.handleContactCardSet(ctx, rawArgs, callID, createdIDs)

	case "ParticipantIdentity/get":
		if err := requireCap(CapCalendars); err != nil {
			return nil, err
		}
		return acct.handleParticipantIdentityGet(ctx, rawArgs, callID)
	case "ParticipantIdentity/changes":
		if err := requireCap(CapCalendars); err != nil {
			return nil, err
		}
		return acct.handleParticipantIdentityChanges(ctx, rawArgs, callID)

	case "Calendar/get":
		if err := requireCap(CapCalendars); err != nil {
			return nil, err
		}
		return acct.handleCalendarGet(ctx, rawArgs, callID)
	case "Calendar/changes":
		if err := requireCap(CapCalendars); err != nil {
			return nil, err
		}
		return acct.handleCalendarChanges(ctx, rawArgs, callID)
	case "Calendar/set":
		if err := requireCap(CapCalendars); err != nil {
			return nil, err
		}
		return acct.handleCalendarSet(ctx, rawArgs, callID, createdIDs)

	case "CalendarEvent/get":
		if err := requireCap(CapCalendars); err != nil {
			return nil, err
		}
		return acct.handleCalendarEventGet(ctx, rawArgs, callID)
	case "CalendarEvent/changes":
		if err := requireCap(CapCalendars); err != nil {
			return nil, err
		}
		return acct.handleCalendarEventChanges(ctx, rawArgs, callID)
	case "CalendarEvent/query":
		if err := requireCap(CapCalendars); err != nil {
			return nil, err
		}
		return acct.handleCalendarEventQuery(ctx, rawArgs, callID)
	case "CalendarEvent/set":
		if err := requireCap(CapCalendars); err != nil {
			return nil, err
		}
		return acct.handleCalendarEventSet(ctx, rawArgs, callID, createdIDs)

	default:
		return nil, newMethodError("unknownMethod", fmt.Sprintf("unknown method %q", method))
	}
}

func okInvocation(method, callID string, payload any) ([]Invocation, *MethodError) {
	b, err := json.Marshal(payload)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}
	return []Invocation{{Name: method, Args: b, CallID: callID}}, nil
}

func errorInvocation(callID string, mErr *MethodError) Invocation {
	b, _ := json.Marshal(mErr)
	return Invocation{Name: "error", Args: b, CallID: callID}
}
