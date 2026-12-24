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

// Package protonraw passively observes Proton API responses passing through
// go-proton-api without modifying go-proton-api, extracting fields that
// go-proton-api does not unmarshal (e.g. ConversationID, Contacts/Calendar
// core event payloads, and passive copies of fetched messages).
package protonraw

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"

	"github.com/ProtonMail/go-proton-api"
	"github.com/go-resty/resty/v2"
)

// CoreEventExtras holds raw JSON arrays for domains go-proton-api drops from /core/v4/events/*.
type CoreEventExtras struct {
	EventID         string
	Contacts        json.RawMessage
	ContactEmails   json.RawMessage
	Calendars       json.RawMessage
	CalendarMembers json.RawMessage
}

// Hook observes requests and responses on a user's *proton.Client.
type Hook struct {
	mu              sync.RWMutex
	conversationIDs map[string]string // messageID -> ConversationID

	onMessage    func(proton.Message, string)
	onCoreExtras func(CoreEventExtras)

	authMu      sync.RWMutex
	uid         string
	accessToken string
	baseURL     string
	httpClient  *http.Client
	appVersion  string
	userAgent   string
}

// NewHook creates a new passive hook.
func NewHook() *Hook {
	return &Hook{
		conversationIDs: make(map[string]string),
	}
}

// SetMessageObserver registers a callback invoked asynchronously when any
// GET /mail/v4/messages/{id} response passes through the client (e.g. from IMAP sync).
func (h *Hook) SetMessageObserver(fn func(msg proton.Message, conversationID string)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onMessage = fn
}

// SetCoreExtrasObserver registers a callback for non-mail /core/v4/events/* payloads
// (Contacts, ContactEmails, Calendars, CalendarMembers).
func (h *Hook) SetCoreExtrasObserver(fn func(CoreEventExtras)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.onCoreExtras = fn
}

// Attach registers pre/post hooks and auth handler on client.
func (h *Hook) Attach(client *proton.Client) {
	if client == nil {
		return
	}

	client.AddAuthHandler(func(auth proton.Auth) {
		h.authMu.Lock()
		h.uid = auth.UID
		h.accessToken = auth.AccessToken
		h.authMu.Unlock()
	})

	client.AddPreRequestHook(func(rc *resty.Client, r *resty.Request) error {
		h.observePreRequest(rc, r)
		return nil
	})

	client.AddPostRequestHook(func(_ *resty.Client, r *resty.Response) error {
		if r == nil || r.Request == nil || r.StatusCode() != http.StatusOK {
			return nil
		}
		h.observeResponse(r.Request.Method, r.Request.URL, r.Body())
		return nil
	})
}

func (h *Hook) observePreRequest(rc *resty.Client, r *resty.Request) {
	uid := r.Header.Get("x-pm-uid")
	token := r.Token
	if token == "" {
		if after, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
			token = after
		}
	}
	h.authMu.Lock()
	if uid != "" {
		h.uid = uid
	}
	if token != "" {
		h.accessToken = token
	}
	if av := r.Header.Get("x-pm-appversion"); av != "" {
		h.appVersion = av
	} else if rc != nil {
		if av := rc.Header.Get("x-pm-appversion"); av != "" {
			h.appVersion = av
		}
	}
	if ua := r.Header.Get("User-Agent"); ua != "" {
		h.userAgent = ua
	} else if rc != nil {
		if ua := rc.Header.Get("User-Agent"); ua != "" {
			h.userAgent = ua
		}
	}
	if rc != nil {
		if rc.BaseURL != "" {
			h.baseURL = rc.BaseURL
		}
		if hc := rc.GetClient(); hc != nil {
			h.httpClient = hc
		}
	}
	h.authMu.Unlock()
}

// AuthTokens returns the most recently observed Proton session UID and access token.
func (h *Hook) AuthTokens() (uid, accessToken string) {
	h.authMu.RLock()
	defer h.authMu.RUnlock()
	return h.uid, h.accessToken
}

// TransportInfo returns the captured Proton API base URL, HTTP client, app version, and User-Agent.
func (h *Hook) TransportInfo() (baseURL string, httpClient *http.Client, appVersion, userAgent string) {
	h.authMu.RLock()
	defer h.authMu.RUnlock()
	return h.baseURL, h.httpClient, h.appVersion, h.userAgent
}

// LookupConversationID returns the observed Proton ConversationID for messageID, if known.
func (h *Hook) LookupConversationID(messageID string) (string, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	cid, ok := h.conversationIDs[messageID]
	return cid, ok
}

// RememberConversationID records a messageID -> conversationID mapping.
func (h *Hook) RememberConversationID(messageID, conversationID string) {
	if messageID == "" || conversationID == "" {
		return
	}
	h.mu.Lock()
	h.conversationIDs[messageID] = conversationID
	h.mu.Unlock()
}

func (h *Hook) observeResponse(method, rawURL string, body []byte) {
	if len(body) == 0 {
		return
	}

	// Strip scheme/host and query string to inspect the API path cleanly.
	path := rawURL
	if idx := strings.Index(path, "://"); idx >= 0 {
		path = path[idx+3:]
		if slash := strings.IndexByte(path, '/'); slash >= 0 {
			path = path[slash:]
		}
	}
	if q := strings.IndexByte(path, '?'); q >= 0 {
		path = path[:q]
	}

	switch {
	case path == "/mail/v4/messages":
		h.observeMessagesList(body)

	case strings.HasPrefix(path, "/mail/v4/messages/") && method == http.MethodGet:
		id := strings.TrimPrefix(path, "/mail/v4/messages/")
		if id != "" && !strings.Contains(id, "/") && id != "ids" && id != "count" {
			h.observeSingleMessage(body)
		}

	case strings.HasPrefix(path, "/core/v4/events/") && method == http.MethodGet:
		if !strings.HasSuffix(path, "/latest") {
			h.observeCoreEvent(body)
		}
	}
}

func (h *Hook) observeMessagesList(body []byte) {
	var resp struct {
		Messages []struct {
			ID             string `json:"ID"`
			ConversationID string `json:"ConversationID"`
		} `json:"Messages"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || len(resp.Messages) == 0 {
		return
	}

	h.mu.Lock()
	for _, m := range resp.Messages {
		if m.ID != "" && m.ConversationID != "" {
			h.conversationIDs[m.ID] = m.ConversationID
		}
	}
	h.mu.Unlock()
}

func (h *Hook) observeSingleMessage(body []byte) {
	var resp struct {
		Message struct {
			proton.Message
			ConversationID string `json:"ConversationID"`
		} `json:"Message"`
	}
	if err := json.Unmarshal(body, &resp); err != nil || resp.Message.ID == "" {
		return
	}

	h.mu.Lock()
	if resp.Message.ConversationID != "" {
		h.conversationIDs[resp.Message.ID] = resp.Message.ConversationID
	}
	cb := h.onMessage
	h.mu.Unlock()

	if cb != nil && resp.Message.Body != "" {
		cb(resp.Message.Message, resp.Message.ConversationID)
	}
}

func (h *Hook) observeCoreEvent(body []byte) {
	var resp struct {
		EventID  string `json:"EventID"`
		Messages []struct {
			ID      string `json:"ID"`
			Message struct {
				ID             string `json:"ID"`
				ConversationID string `json:"ConversationID"`
			} `json:"Message"`
		} `json:"Messages"`
		Contacts        json.RawMessage `json:"Contacts"`
		ContactEmails   json.RawMessage `json:"ContactEmails"`
		Calendars       json.RawMessage `json:"Calendars"`
		CalendarMembers json.RawMessage `json:"CalendarMembers"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return
	}

	h.mu.Lock()
	for _, m := range resp.Messages {
		id := m.Message.ID
		if id == "" {
			id = m.ID
		}
		if id != "" && m.Message.ConversationID != "" {
			h.conversationIDs[id] = m.Message.ConversationID
		}
	}
	cb := h.onCoreExtras
	h.mu.Unlock()

	if cb != nil && (hasJSONArrayItems(resp.Contacts) || hasJSONArrayItems(resp.ContactEmails) ||
		hasJSONArrayItems(resp.Calendars) || hasJSONArrayItems(resp.CalendarMembers)) {
		cb(CoreEventExtras{
			EventID:         resp.EventID,
			Contacts:        resp.Contacts,
			ContactEmails:   resp.ContactEmails,
			Calendars:       resp.Calendars,
			CalendarMembers: resp.CalendarMembers,
		})
	}
}

func hasJSONArrayItems(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	return len(trimmed) > 2 && trimmed[0] == '['
}
