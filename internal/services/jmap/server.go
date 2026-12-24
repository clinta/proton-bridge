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
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ProtonMail/gluon/async"
	"github.com/sirupsen/logrus"
)

// Server is the shared multi-account JMAP HTTP server hosted by Proton Mail Bridge.
type Server struct {
	cfg          Config
	panicHandler async.PanicHandler
	log          *logrus.Entry

	mu       sync.RWMutex
	accounts map[string]*AccountService // userID -> AccountService

	pushHub     *PushHub
	backfillSem chan struct{}

	sessionSeq atomic.Int64
	shutdownCh chan struct{}
	closeOnce  sync.Once

	httpServer *http.Server
	listener   net.Listener
	handler    http.Handler
}

// NewServer creates a new JMAP HTTP server. If cfg.Enabled() is false, Start/Close are no-ops.
func NewServer(cfg Config, panicHandler async.PanicHandler) *Server {
	concurrency := cfg.BackfillConcurrency
	if concurrency <= 0 {
		concurrency = defaultBackfillMax
	}

	s := &Server{
		cfg:          cfg,
		panicHandler: panicHandler,
		log:          logrus.WithField("service", "jmap"),
		accounts:     make(map[string]*AccountService),
		pushHub:      NewPushHub(),
		backfillSem:  make(chan struct{}, concurrency),
		shutdownCh:   make(chan struct{}),
	}
	s.sessionSeq.Store(1)
	s.handler = s.buildRouter()
	return s
}

// Enabled reports whether JMAP HTTP serving is enabled.
func (s *Server) Enabled() bool {
	return s != nil && s.cfg.Enabled()
}

// Config returns the server's active configuration.
func (s *Server) Config() Config {
	return s.cfg
}

// Handler returns the HTTP handler (useful for httptest.NewServer tests).
func (s *Server) Handler() http.Handler {
	return s.handler
}

// PushHub returns the SSE push hub.
func (s *Server) PushHub() *PushHub {
	return s.pushHub
}

// Addr returns the bound TCP address (host:port) when listening, or empty if disabled/stopped.
func (s *Server) Addr() string {
	if s == nil || s.listener == nil {
		return ""
	}
	return s.listener.Addr().String()
}

// RegisterAccount attaches an authenticated Bridge user account to the JMAP server.
func (s *Server) RegisterAccount(acct *AccountService) {
	if s == nil || acct == nil {
		return
	}
	s.mu.Lock()
	s.accounts[acct.AccountID()] = acct
	s.mu.Unlock()
	s.BumpSessionState()
	s.log.WithField("userID", acct.AccountID()).Info("Registered JMAP account")
}

// UnregisterAccount removes a Bridge user account from the JMAP server.
func (s *Server) UnregisterAccount(userID string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.accounts, userID)
	s.mu.Unlock()
	s.BumpSessionState()
	s.log.WithField("userID", userID).Info("Unregistered JMAP account")
}

// DeleteUserData removes any persisted JMAP cache directory for userID, even if the user
// is currently logged out or JMAP is disabled.
func (s *Server) DeleteUserData(userID string) error {
	if s == nil || s.cfg.DataDir == "" || userID == "" {
		return nil
	}
	return os.RemoveAll(filepath.Join(s.cfg.DataDir, userID))
}

// BumpSessionState increments the global session state token returned in Session & API responses.
func (s *Server) BumpSessionState() {
	if s == nil {
		return
	}
	s.sessionSeq.Add(1)
}

// SessionState returns the current RFC 8620 sessionState string.
func (s *Server) SessionState() string {
	return "s-" + strconv.FormatInt(s.sessionSeq.Load(), 10)
}

// Start binds the configured TCP listener and serves HTTP in the provided async.Group.
func (s *Server) Start(ctx context.Context, group *async.Group) error {
	if !s.Enabled() {
		return nil
	}

	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("jmap listen %s: %w", s.cfg.ListenAddr, err)
	}

	s.listener = ln
	s.httpServer = &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	s.log.WithField("addr", ln.Addr().String()).Info("Starting JMAP HTTP server")

	group.Once(func(context.Context) {
		if err := s.httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.log.WithError(err).Error("JMAP HTTP server stopped unexpectedly")
		}
	})

	return nil
}

// Close gracefully shuts down active SSE streams and the HTTP listener.
func (s *Server) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		close(s.shutdownCh)
	})
	if s.httpServer == nil {
		return nil
	}

	shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return s.httpServer.Shutdown(shutdownCtx)
}

func (s *Server) buildRouter() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})

	// RFC 8620 §2.2 discovery redirect (unauthenticated so clients verify host before sending credentials).
	mux.HandleFunc("GET /.well-known/jmap", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/jmap/session", http.StatusTemporaryRedirect)
	})

	mux.HandleFunc("GET /jmap/session", s.withAuth(s.handleSession))
	mux.HandleFunc("POST /jmap/api", s.withAuth(s.handleAPI))
	mux.HandleFunc("POST /jmap/upload/{accountId}", s.withAuth(s.handleUpload))
	mux.HandleFunc("GET /jmap/download/{accountId}/{blobId}/{name}", s.withAuth(s.handleDownload))
	mux.HandleFunc("GET /jmap/download/{accountId}/{blobId}", s.withAuth(s.handleDownload))
	mux.HandleFunc("GET /jmap/events", s.withAuth(s.handleEventSource))

	return mux
}

type authedHandler func(w http.ResponseWriter, r *http.Request, acct *AccountService)

func (s *Server) withAuth(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || username == "" || password == "" {
			w.Header().Set("WWW-Authenticate", `Basic realm="Proton Bridge JMAP"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		acct, authAddrID, err := s.authenticate(username, []byte(password))
		if err != nil || acct == nil {
			w.Header().Set("WWW-Authenticate", `Basic realm="Proton Bridge JMAP"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}

		ctx := context.WithValue(r.Context(), ctxKeyAuthAddrID{}, authAddrID)
		ctx = context.WithValue(ctx, ctxKeyAuthUsername{}, username)
		next(w, r.WithContext(ctx), acct)
	}
}

type (
	ctxKeyAuthAddrID   struct{}
	ctxKeyAuthUsername struct{}
)

func authAddrIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyAuthAddrID{}).(string)
	return v
}

func authUsernameFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyAuthUsername{}).(string)
	return v
}

func (s *Server) authenticate(username string, password []byte) (*AccountService, string, error) {
	s.mu.RLock()
	candidates := make([]*AccountService, 0, len(s.accounts))
	for _, acct := range s.accounts {
		candidates = append(candidates, acct)
	}
	s.mu.RUnlock()

	for _, acct := range candidates {
		if addrID, err := acct.CheckAuth(username, password); err == nil {
			return acct, addrID, nil
		}
	}
	return nil, "", errors.New("invalid credentials")
}

func (s *Server) externalOrigin(r *http.Request) string {
	if s.cfg.BaseURL != "" {
		return s.cfg.BaseURL
	}

	proto := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])
	host := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Host"), ",")[0])

	if fwd := r.Header.Get("Forwarded"); fwd != "" && (proto == "" || host == "") {
		for part := range strings.SplitSeq(fwd, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok {
				continue
			}
			v = strings.Trim(strings.TrimSpace(v), `"`)
			if strings.EqualFold(k, "proto") && proto == "" {
				proto = v
			} else if strings.EqualFold(k, "host") && host == "" {
				host = v
			}
		}
	}

	if proto == "" {
		if r.TLS != nil {
			proto = "https"
		} else {
			proto = "http"
		}
	}
	host = cmp.Or(host, r.Host, "127.0.0.1")
	return proto + "://" + host
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, acct *AccountService) {
	origin := s.externalOrigin(r)
	accountID := acct.AccountID()
	primaryEmail := acct.PrimaryEmail()
	username := cmp.Or(authUsernameFromContext(r.Context()), primaryEmail)

	coreCap := CoreCapabilities{
		MaxSizeUpload:         MaxSizeUpload,
		MaxConcurrentUpload:   MaxConcurrentUpload,
		MaxSizeRequest:        MaxSizeRequest,
		MaxConcurrentRequests: MaxConcurrentRequests,
		MaxCallsInRequest:     MaxCallsInRequest,
		MaxObjectsInGet:       MaxObjectsInGet,
		MaxObjectsInSet:       MaxObjectsInSet,
		CollationAlgorithms:   []string{"i;ascii-casemap", "i;unicode-casemap"},
	}

	mailCap := MailCapabilities{
		MaxMailboxesPerEmail:       nil,
		MaxMailboxDepth:            new(MaxMailboxDepth),
		MaxSizeMailboxName:         MaxSizeMailboxName,
		MaxSizeAttachmentsPerEmail: MaxSizeAttachmentsPerEmail,
		EmailQuerySortOptions:      []string{"receivedAt", "sentAt", "size", "from", "to", "subject"},
		MayCreateTopLevelMailbox:   true,
	}

	subCap := SubmissionCapabilities{
		MaxDelayedSend:       0,
		SubmissionExtensions: map[string][]string{},
	}

	contactsCap := ContactsCapabilities{
		MaxAddressBooksPerCard: nil,
		MayCreateAddressBook:   false,
	}

	calendarsCap := CalendarsCapabilities{
		MinDateTime:              "1970-01-01T00:00:00",
		MaxDateTime:              "2037-12-31T23:59:59",
		MaxExpandedQueryDuration: "P366D",
		MaxParticipantsPerEvent:  100,
		MayCreateCalendar:        true,
	}

	session := Session{
		Capabilities: map[string]any{
			CapCore:       coreCap,
			CapMail:       mailCap,
			CapSubmission: subCap,
			CapContacts:   map[string]any{},
			CapCalendars:  map[string]any{},
		},
		Accounts: map[string]Account{
			accountID: {
				Name:       cmp.Or(primaryEmail, accountID),
				IsPersonal: true,
				IsReadOnly: false,
				AccountCapabilities: map[string]any{
					CapMail:       mailCap,
					CapSubmission: subCap,
					CapContacts:   contactsCap,
					CapCalendars:  calendarsCap,
				},
			},
		},
		PrimaryAccounts: map[string]string{
			CapMail:       accountID,
			CapSubmission: accountID,
			CapContacts:   accountID,
			CapCalendars:  accountID,
		},
		Username:       username,
		APIURL:         origin + "/jmap/api",
		DownloadURL:    origin + "/jmap/download/{accountId}/{blobId}/{name}?type={type}",
		UploadURL:      origin + "/jmap/upload/{accountId}",
		EventSourceURL: origin + "/jmap/events?types={types}&closeafter={closeafter}&ping={ping}",
		State:          s.SessionState(),
	}

	writeJSON(w, http.StatusOK, session)
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request, acct *AccountService) {
	accountID := r.PathValue("accountId")
	if accountID != acct.AccountID() {
		writeProblem(w, http.StatusForbidden, ProblemDetails{
			Type:   ProblemNotRequest,
			Status: http.StatusForbidden,
			Detail: "accountId does not match authenticated user",
		})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, MaxSizeUpload+1)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			writeProblem(w, http.StatusRequestEntityTooLarge, ProblemDetails{
				Type:   ProblemLimit,
				Status: http.StatusRequestEntityTooLarge,
				Detail: "upload exceeds maxSizeUpload",
				Limit:  "maxSizeUpload",
			})
			return
		}
		http.Error(w, "failed to read upload", http.StatusBadRequest)
		return
	}
	if len(data) > MaxSizeUpload {
		writeProblem(w, http.StatusRequestEntityTooLarge, ProblemDetails{
			Type:   ProblemLimit,
			Status: http.StatusRequestEntityTooLarge,
			Detail: "upload exceeds maxSizeUpload",
			Limit:  "maxSizeUpload",
		})
		return
	}

	contentType := r.Header.Get("Content-Type")
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	blobID, size, err := acct.SaveUpload(data, contentType)
	if err != nil {
		s.log.WithError(err).Error("Failed to save uploaded JMAP blob")
		http.Error(w, "failed to store blob", http.StatusInternalServerError)
		return
	}

	writeJSON(w, http.StatusCreated, UploadResponse{
		AccountID: accountID,
		BlobID:    blobID,
		Type:      contentType,
		Size:      size,
	})
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request, acct *AccountService) {
	accountID := r.PathValue("accountId")
	if accountID != acct.AccountID() {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	blobID := r.PathValue("blobId")
	name := r.PathValue("name")
	reqType := cmp.Or(r.URL.Query().Get("type"), r.URL.Query().Get("accept"))

	data, detectedType, err := acct.DownloadBlob(r.Context(), blobID)
	if err != nil {
		if errors.Is(err, errBlobNotFound) {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		s.log.WithError(err).WithField("blobId", blobID).Error("Failed to download JMAP blob")
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	contentType := cmp.Or(reqType, detectedType, "application/octet-stream")
	w.Header().Set("Content-Type", contentType)
	if name != "" {
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name}))
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "json encode failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func writeProblem(w http.ResponseWriter, status int, p ProblemDetails) {
	b, _ := json.Marshal(p)
	w.Header().Set("Content-Type", "application/problem+json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}
