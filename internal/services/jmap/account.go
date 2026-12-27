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
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ProtonMail/gluon/async"
	"github.com/ProtonMail/gluon/rfc822"
	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/jmap/protonraw"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/jmap/store"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/orderedtasks"
	bridgesmtp "github.com/ProtonMail/proton-bridge/v3/internal/services/smtp"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/userevents"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/useridentity"
	"github.com/ProtonMail/proton-bridge/v3/internal/usertypes"
	bmessage "github.com/ProtonMail/proton-bridge/v3/pkg/message"
	"github.com/sirupsen/logrus"
	"golang.org/x/sync/singleflight"
)

var errBlobNotFound = errors.New("blob not found")

// MailAPIClient is the subset of *proton.Client required by JMAP Mail and Submission.
type MailAPIClient interface {
	GetLabels(ctx context.Context, labelTypes ...proton.LabelType) ([]proton.Label, error)
	CreateLabel(ctx context.Context, req proton.CreateLabelReq) (proton.Label, error)
	UpdateLabel(ctx context.Context, labelID string, req proton.UpdateLabelReq) (proton.Label, error)
	DeleteLabel(ctx context.Context, labelID string) error

	GetMessageMetadataPage(ctx context.Context, page, pageSize int, filter proton.MessageFilter) ([]proton.MessageMetadata, error)
	GetMessage(ctx context.Context, messageID string) (proton.Message, error)
	GetFullMessage(ctx context.Context, messageID string, scheduler proton.Scheduler, storageProvider proton.AttachmentAllocator) (proton.FullMessage, error)
	GetAttachment(ctx context.Context, attachmentID string) ([]byte, error)

	MarkMessagesRead(ctx context.Context, messageIDs ...string) error
	MarkMessagesUnread(ctx context.Context, messageIDs ...string) error
	MarkMessagesForwarded(ctx context.Context, messageIDs ...string) error
	MarkMessagesUnForwarded(ctx context.Context, messageIDs ...string) error
	LabelMessages(ctx context.Context, messageIDs []string, labelID string) error
	UnlabelMessages(ctx context.Context, messageIDs []string, labelID string) error
	DeleteMessage(ctx context.Context, messageIDs ...string) error

	ImportMessages(ctx context.Context, addrKR *crypto.KeyRing, workers, buffer int, req ...proton.ImportReq) (proton.ImportResStream, error)
}

// DraftSender abstracts draft creation and sending so production uses Bridge's SMTP PGP
// packaging helpers while unit tests can inject a lightweight fake.
type DraftSender interface {
	CreateDraftFromRFC822(ctx context.Context, identity *useridentity.State, keyPass []byte, addrMode usertypes.AddressMode, authAddrID string, rawRFC822 []byte) (proton.Message, error)
	SendExistingDraft(ctx context.Context, identity *useridentity.State, keyPass []byte, draftID, fromEmail string, envelopeTo []string, explicitEnvelope bool, rawRFC822 []byte) (proton.Message, error)
	SendRawMessage(ctx context.Context, identity *useridentity.State, keyPass []byte, addrMode usertypes.AddressMode, authAddrID, fromEmail string, envelopeTo []string, explicitEnvelope bool, rawRFC822 []byte) (proton.Message, error)
}

type protonDraftSender struct {
	client       *proton.Client
	panicHandler async.PanicHandler
}

func (p *protonDraftSender) CreateDraftFromRFC822(ctx context.Context, identity *useridentity.State, keyPass []byte, addrMode usertypes.AddressMode, authAddrID string, rawRFC822 []byte) (proton.Message, error) {
	return bridgesmtp.CreateDraftFromRFC822(ctx, p.client, p.panicHandler, identity, keyPass, addrMode, authAddrID, rawRFC822)
}

func (p *protonDraftSender) SendExistingDraft(ctx context.Context, identity *useridentity.State, keyPass []byte, draftID, fromEmail string, envelopeTo []string, explicitEnvelope bool, rawRFC822 []byte) (proton.Message, error) {
	return bridgesmtp.SendExistingDraft(ctx, p.client, p.panicHandler, identity, keyPass, draftID, fromEmail, envelopeTo, explicitEnvelope, rawRFC822)
}

func (p *protonDraftSender) SendRawMessage(ctx context.Context, identity *useridentity.State, keyPass []byte, addrMode usertypes.AddressMode, authAddrID, fromEmail string, envelopeTo []string, explicitEnvelope bool, rawRFC822 []byte) (proton.Message, error) {
	return bridgesmtp.SendRawMessage(ctx, p.client, p.panicHandler, identity, keyPass, addrMode, authAddrID, fromEmail, envelopeTo, explicitEnvelope, rawRFC822)
}

type passiveMessage struct {
	msg            proton.Message
	conversationID string
}

// AccountService manages JMAP state, SQLite+FTS5 indexing, full-history body backfill,
// and Proton event synchronization for a single logged-in Bridge user.
type AccountService struct {
	userID         string
	log            *logrus.Entry
	client         MailAPIClient
	contactsClient ContactsAPIClient
	calClient      CalendarAPIClient
	rawClient      *proton.Client
	sender         DraftSender
	panicHandler   async.PanicHandler
	server         *Server

	bridgePassProvider useridentity.BridgePassProvider
	keyPassProvider    useridentity.KeyPassProvider

	identityMu  sync.RWMutex
	identity    *useridentity.State
	addressMode usertypes.AddressMode

	eventService userevents.Subscribable
	subscription *userevents.EventChanneledSubscriber
	hook         *protonraw.Hook

	store   *store.Store
	dataDir string

	hydrateGroup singleflight.Group
	blobGroup    singleflight.Group
	contactGroup singleflight.Group

	submissionMu sync.Mutex

	calKeysMu sync.RWMutex
	calKeys   map[string]*UnlockedCalendarKeys

	passiveCh    chan passiveMessage
	coreExtrasCh chan protonraw.CoreEventExtras
	backfillWake chan struct{}
	contactWake  chan struct{}
	calSyncWake  chan struct{}
	metaReady    chan struct{}
	metaOnce     sync.Once
	closed       atomic.Bool
}

// NewAccountService creates a JMAP account service for a Bridge user.
func NewAccountService(
	userID string,
	client *proton.Client,
	identityState *useridentity.State,
	bridgePassProvider useridentity.BridgePassProvider,
	keyPassProvider useridentity.KeyPassProvider,
	eventService userevents.Subscribable,
	addressMode usertypes.AddressMode,
	panicHandler async.PanicHandler,
	server *Server,
) *AccountService {
	dataDir := ""
	if server != nil {
		dataDir = filepath.Join(server.cfg.DataDir, userID)
	}

	hook := protonraw.NewHook()
	var (
		mailClient     MailAPIClient
		contactsClient ContactsAPIClient
		calClient      CalendarAPIClient
	)
	if client != nil {
		mailClient = client
		contactsClient = client
		calClient = newProtonCalendarClient(client, hook)
	}

	return &AccountService{
		userID:             userID,
		log:                logrus.WithFields(logrus.Fields{"service": "jmap-account", "user": userID}),
		client:             mailClient,
		contactsClient:     contactsClient,
		calClient:          calClient,
		rawClient:          client,
		sender:             &protonDraftSender{client: client, panicHandler: panicHandler},
		panicHandler:       panicHandler,
		server:             server,
		bridgePassProvider: bridgePassProvider,
		keyPassProvider:    keyPassProvider,
		identity:           identityState,
		addressMode:        addressMode,
		eventService:       eventService,
		subscription:       userevents.NewEventSubscriber("jmap-" + userID),
		hook:               hook,
		dataDir:            dataDir,
		calKeys:            make(map[string]*UnlockedCalendarKeys),
		passiveCh:          make(chan passiveMessage, 64),
		coreExtrasCh:       make(chan protonraw.CoreEventExtras, 32),
		backfillWake:       make(chan struct{}, 1),
		contactWake:        make(chan struct{}, 1),
		calSyncWake:        make(chan struct{}, 1),
		metaReady:          make(chan struct{}),
	}
}

// AccountID returns the JMAP accountId (Proton user ID).
func (a *AccountService) AccountID() string {
	return a.userID
}

// PrimaryEmail returns the user's primary email address.
func (a *AccountService) PrimaryEmail() string {
	a.identityMu.RLock()
	defer a.identityMu.RUnlock()

	if addr, err := a.identity.GetPrimaryAddr(); err == nil {
		return addr.Email
	}
	return a.identity.User.Email
}

// CheckAuth verifies email/username + Bridge password using constant-time comparison.
func (a *AccountService) CheckAuth(email string, password []byte) (string, error) {
	a.identityMu.RLock()
	defer a.identityMu.RUnlock()

	if addrID, err := a.identity.CheckAuth(email, password, a.bridgePassProvider); err == nil {
		return addrID, nil
	}
	// Also allow logging in with Proton username (matching Bridge's QueryUserInfo behavior).
	if strings.EqualFold(email, a.identity.User.Name) {
		if primary, err := a.identity.GetPrimaryAddr(); err == nil {
			return a.identity.CheckAuth(primary.Email, password, a.bridgePassProvider)
		}
	}
	return "", errors.New("invalid credentials")
}

// Start opens the user's JMAP SQLite store, attaches passive hooks, registers with Server,
// and launches event consumption + full-history body backfill goroutines.
func (a *AccountService) Start(ctx context.Context, group *orderedtasks.OrderedCancelGroup) error {
	if a.server == nil || !a.server.Enabled() {
		return nil
	}

	st, err := store.Open(a.dataDir, a.server.cfg.BlobCacheMaxBytes)
	if err != nil {
		return fmt.Errorf("open jmap store for user %s: %w", a.userID, err)
	}
	rebuilt, err := st.ConfigureThreading(ctx, a.server.cfg.ThreadingMode)
	if err != nil {
		_ = st.Close()
		return fmt.Errorf("configure jmap threading for user %s: %w", a.userID, err)
	}
	if rebuilt {
		a.log.WithFields(logrus.Fields{
			"mode":  st.ThreadingMode(),
			"epoch": st.Epoch(),
		}).Info("Applied JMAP threading mode")
		a.server.BumpSessionState()
	}
	a.store = st

	a.hook.SetMessageObserver(func(msg proton.Message, convID string) {
		if a.closed.Load() {
			return
		}
		select {
		case a.passiveCh <- passiveMessage{msg: msg, conversationID: convID}:
		default:
		}
	})
	a.hook.SetCoreExtrasObserver(func(extras protonraw.CoreEventExtras) {
		if a.closed.Load() {
			return
		}
		select {
		case a.coreExtrasCh <- extras:
		default:
		}
	})
	a.hook.Attach(a.rawClient)

	// Subscribe to Bridge's shared event service BEFORE user.eventService.Resume() runs so
	// no Proton events arriving during startup or initialSync can ever be missed.
	if a.eventService != nil {
		a.eventService.Subscribe(a.subscription)
	}

	a.server.RegisterAccount(a)

	group.Go(ctx, a.userID, "jmap-account", func(ctx context.Context) {
		a.run(ctx)
	})
	group.Go(ctx, a.userID, "jmap-backfill", func(ctx context.Context) {
		a.runBackfill(ctx)
	})
	group.Go(ctx, a.userID, "jmap-passive", func(ctx context.Context) {
		a.runPassiveHydrator(ctx)
	})
	group.Go(ctx, a.userID, "jmap-contacts-backfill", func(ctx context.Context) {
		a.runContactsBackfill(ctx)
	})
	group.Go(ctx, a.userID, "jmap-calendar-events", func(ctx context.Context) {
		a.runCalendarEventLoop(ctx)
	})

	return nil
}

// SetAddressMode updates the cached address mode.
func (a *AccountService) SetAddressMode(mode usertypes.AddressMode) {
	a.identityMu.Lock()
	a.addressMode = mode
	a.identityMu.Unlock()
}

// Resync triggers a full metadata + label reconcile and wakes the body backfill worker.
func (a *AccountService) Resync(ctx context.Context) error {
	if a.store == nil {
		return nil
	}
	a.identityMu.Lock()
	err := a.identity.OnRefreshEvent(ctx)
	a.identityMu.Unlock()
	if err != nil {
		return err
	}
	if err := a.fullSyncMetadata(ctx); err != nil {
		return err
	}
	if cErr := a.syncContactsMetadata(ctx); cErr != nil && ctx.Err() == nil {
		a.log.WithError(cErr).Warn("Failed to resync JMAP contacts")
	}
	if calErr := a.syncCalendars(ctx); calErr != nil && ctx.Err() == nil {
		a.log.WithError(calErr).Warn("Failed to resync JMAP calendars")
	}
	return nil
}

// OnLogout unregisters the account from the JMAP server without deleting cached data.
func (a *AccountService) OnLogout() {
	if a.server != nil {
		a.server.UnregisterAccount(a.userID)
	}
}

// OnDelete unregisters the account and removes its rebuildable local cache directory.
func (a *AccountService) OnDelete() {
	a.OnLogout()
	a.Close()
	if a.dataDir != "" {
		if err := os.RemoveAll(a.dataDir); err != nil {
			a.log.WithError(err).Warn("Failed to remove JMAP user data dir")
		}
	}
}

// Close closes the user's JMAP SQLite store.
func (a *AccountService) Close() {
	if a.closed.Swap(true) {
		return
	}
	if a.server != nil {
		a.server.UnregisterAccount(a.userID)
	}
	a.clearAllCalendarKeys()
	if a.store != nil {
		if err := a.store.Close(); err != nil {
			a.log.WithError(err).Warn("Failed to close JMAP store")
		}
	}
}

func (a *AccountService) run(ctx context.Context) {
	a.log.Info("Starting JMAP account service")
	defer a.log.Info("Exiting JMAP account service")

	if a.eventService != nil {
		defer a.eventService.Unsubscribe(a.subscription)
	}

	// While initialSync runs, continuously drain incoming userevents into a buffer so
	// userevents never blocks and zero Proton events are missed across the initial snapshot.
	var (
		bufferedMu sync.Mutex
		buffered   []proton.Event
		stopBuf    = make(chan struct{})
		bufDone    = make(chan struct{})
	)
	if a.eventService != nil {
		go func() {
			defer close(bufDone)
			for {
				select {
				case <-stopBuf:
					return
				case <-ctx.Done():
					return
				case evt, ok := <-a.subscription.OnEventCh():
					if !ok {
						return
					}
					evt.Consume(func(event proton.Event) error {
						bufferedMu.Lock()
						buffered = append(buffered, event)
						bufferedMu.Unlock()
						return nil
					})
				}
			}
		}()
	} else {
		close(bufDone)
	}

	if err := a.initialSync(ctx); err != nil && ctx.Err() == nil {
		a.log.WithError(err).Error("Initial JMAP metadata sync failed; will retry on events")
	}
	close(stopBuf)
	<-bufDone

	a.metaOnce.Do(func() { close(a.metaReady) })
	a.wakeBackfill()

	if a.eventService == nil {
		<-ctx.Done()
		return
	}

	eventHandler := userevents.EventHandler{
		RefreshHandler: a,
		UserHandler:    a,
		AddressHandler: a,
		LabelHandler:   a,
		MessageHandler: a,
	}

	// Replay any events captured during initialSync in exact arrival order.
	for _, ev := range buffered {
		if ctx.Err() != nil {
			return
		}
		if err := eventHandler.OnEvent(ctx, ev); err != nil {
			a.log.WithError(err).Warn("Failed to replay buffered Proton event after initial sync")
		}
	}
	buffered = nil

	pruneTicker := time.NewTicker(1 * time.Hour)
	defer pruneTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-pruneTicker.C:
			a.store.PruneUploads(24 * time.Hour)
		case extras := <-a.coreExtrasCh:
			a.handleCoreExtras(ctx, extras)
		case evt, ok := <-a.subscription.OnEventCh():
			if !ok {
				return
			}
			evt.Consume(func(event proton.Event) error {
				return eventHandler.OnEvent(ctx, event)
			})
		}
	}
}

func (a *AccountService) handleCoreExtras(ctx context.Context, extras protonraw.CoreEventExtras) {
	if len(extras.Contacts) > 0 || len(extras.ContactEmails) > 0 {
		a.handleRawContactEvents(ctx, extras.Contacts, extras.ContactEmails)
	}
	if len(extras.Calendars) > 0 || len(extras.CalendarMembers) > 0 {
		a.wakeCalendarSync()
	}
}

func (a *AccountService) initialSync(ctx context.Context) error {
	if err := a.syncLabels(ctx); err != nil {
		return err
	}
	// Sync Contacts and Calendars before full mail metadata pagination so they are available
	// within seconds of startup even on large mailboxes. Non-fatal so Mail still syncs if
	// another domain transiently fails.
	if err := a.syncContactsMetadata(ctx); err != nil && ctx.Err() == nil {
		a.log.WithError(err).Warn("Initial JMAP contacts sync failed; will retry on events")
	}
	if err := a.syncCalendars(ctx); err != nil && ctx.Err() == nil {
		a.log.WithError(err).Warn("Initial JMAP calendars sync failed; will retry on events")
	}
	if err := a.fullSyncMetadata(ctx); err != nil {
		return err
	}
	return nil
}

func (a *AccountService) syncLabels(ctx context.Context) error {
	labels, err := a.client.GetLabels(ctx, proton.LabelTypeSystem, proton.LabelTypeFolder, proton.LabelTypeLabel)
	if err != nil {
		return fmt.Errorf("fetch proton labels: %w", err)
	}
	changedTypes, err := a.store.SyncMailboxes(ctx, labels)
	if err != nil {
		return err
	}
	if len(changedTypes) > 0 {
		a.publishState(changedTypes)
	}
	return nil
}

func (a *AccountService) fullSyncMetadata(ctx context.Context) error {
	const pageSize = 150

	exposedMboxes, err := a.store.GetMailboxIDSet(ctx)
	if err != nil {
		return err
	}

	liveIDs := make(map[string]struct{})
	changedTypes := make(map[string]string)

	// Use Proton's EndID cursor pagination with Desc=true (matching syncservice/stage_metadata.go)
	// for O(1) constant per-page latency and newest-first delivery so Inbox mail is indexed first.
	var lastID string
	for pageNum := 0; ; pageNum++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		rawPage, err := a.client.GetMessageMetadataPage(ctx, 0, pageSize, proton.MessageFilter{
			Desc:  true,
			EndID: lastID,
		})
		if err != nil {
			return fmt.Errorf("fetch message metadata page %d (endID=%s): %w", pageNum, lastID, err)
		}
		if len(rawPage) == 0 {
			break
		}

		// Proton includes EndID again as rawPage[0] if that message still exists.
		metaPage := rawPage
		if lastID != "" && metaPage[0].ID == lastID {
			metaPage = metaPage[1:]
		}
		if len(metaPage) == 0 {
			break
		}
		lastID = metaPage[len(metaPage)-1].ID

		recs := make([]store.EmailRecord, 0, len(metaPage))
		for _, m := range metaPage {
			liveIDs[m.ID] = struct{}{}
			convID, _ := a.hook.LookupConversationID(m.ID)
			recs = append(recs, store.EmailFromProtonMetadata(m, convID, exposedMboxes))
		}

		ct, err := a.store.UpsertEmailMetadataBatch(ctx, recs)
		if err != nil {
			return fmt.Errorf("upsert metadata page %d: %w", pageNum, err)
		}
		maps.Copy(changedTypes, ct)

		// Publish immediately after the newest page so live clients see fresh mail right away.
		if pageNum == 0 && len(changedTypes) > 0 {
			a.publishState(changedTypes)
			clear(changedTypes)
		}

		if len(rawPage) < pageSize {
			break
		}
	}

	reconcileCT, err := a.store.ReconcileEmailIDs(ctx, liveIDs)
	if err != nil {
		return fmt.Errorf("reconcile email ids: %w", err)
	}
	maps.Copy(changedTypes, reconcileCT)

	if err := a.store.SetMeta(ctx, "mail_initial_sync_done", "1"); err != nil {
		return err
	}

	if len(changedTypes) > 0 {
		a.publishState(changedTypes)
	}

	hydrated, total, _ := a.store.HydrationStats(ctx)
	a.log.WithFields(logrus.Fields{
		"total":    total,
		"hydrated": hydrated,
	}).Info("JMAP metadata sync complete")

	a.wakeBackfill()
	return nil
}

func (a *AccountService) wakeBackfill() {
	select {
	case a.backfillWake <- struct{}{}:
	default:
	}
}

// runBackfill continuously hydrates 100% of unhydrated messages newest-first until
// the entire mailbox history is indexed in FTS5.
func (a *AccountService) runBackfill(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-a.metaReady:
	}

	backoff := 2 * time.Second
	hydratedSinceLog := 0

	for {
		ids, err := a.store.ListUnhydratedEmailIDs(ctx, 50)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			a.log.WithError(err).Warn("Failed to query unhydrated emails for backfill")
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				backoff = min(backoff*2, 60*time.Second)
				continue
			}
		}

		if len(ids) == 0 {
			if hydratedSinceLog > 0 {
				h, tot, _ := a.store.HydrationStats(ctx)
				a.log.WithFields(logrus.Fields{"hydrated": h, "total": tot}).Info("JMAP full-history body backfill complete (100%)")
				hydratedSinceLog = 0
			}
			backoff = 2 * time.Second
			select {
			case <-ctx.Done():
				return
			case <-a.backfillWake:
				continue
			}
		}

		var wg sync.WaitGroup
		var hitRateLimit atomic.Bool

		for _, id := range ids {
			if ctx.Err() != nil || hitRateLimit.Load() {
				break
			}

			// Acquire global concurrency slot shared across all logged-in Bridge accounts.
			select {
			case <-ctx.Done():
				return
			case a.server.backfillSem <- struct{}{}:
			}

			wg.Go(func() {
				defer func() { <-a.server.backfillSem }()
				if err := a.hydrateOne(ctx, id); err != nil {
					if isTransientAPIError(err) {
						hitRateLimit.Store(true)
					} else {
						a.log.WithError(err).WithField("emailID", id).Debug("Backfill message hydration error")
					}
				}
			})
		}
		wg.Wait()

		if hitRateLimit.Load() {
			a.log.WithField("backoff", backoff).Warn("JMAP body backfill hit transient/rate-limit error; backing off")
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
				backoff = min(backoff*2, 60*time.Second)
			}
			continue
		}

		backoff = 2 * time.Second
		hydratedSinceLog += len(ids)
		if hydratedSinceLog >= 250 {
			h, tot, _ := a.store.HydrationStats(ctx)
			a.log.WithFields(logrus.Fields{"hydrated": h, "total": tot}).Info("JMAP body backfill progress")
			hydratedSinceLog = 0
		}
	}
}

// runPassiveHydrator consumes proton.Message objects already fetched by imapservice
// and indexes them into JMAP's FTS5 store with zero extra Proton API calls.
func (a *AccountService) runPassiveHydrator(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case pm := <-a.passiveCh:
			if a.store == nil || pm.msg.ID == "" {
				continue
			}
			recs, _, _, err := a.store.GetEmails(ctx, []string{pm.msg.ID})
			if err != nil || len(recs) == 0 || recs[0].BodyHydrated {
				continue
			}
			_ = a.decryptAndStoreBody(ctx, pm.msg)
		}
	}
}

// EnsureHydrated brings all requested email IDs that aren't hydrated yet to body_hydrated=1
// using singleflight deduplication and foreground priority.
func (a *AccountService) EnsureHydrated(ctx context.Context, ids []string) {
	if len(ids) == 0 {
		return
	}

	const maxForegroundConc = 6
	sem := make(chan struct{}, maxForegroundConc)
	var wg sync.WaitGroup

	for _, id := range ids {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Go(func() {
			defer func() { <-sem }()
			_ = a.hydrateOne(ctx, id)
		})
	}
	wg.Wait()
}

func (a *AccountService) hydrateOne(ctx context.Context, emailID string) error {
	_, err, _ := a.hydrateGroup.Do(emailID, func() (any, error) {
		msg, err := a.client.GetMessage(ctx, emailID)
		if err != nil {
			if apiErr, ok := errors.AsType[*proton.APIError](err); ok && (apiErr.Status == http.StatusNotFound || apiErr.Status == http.StatusUnprocessableEntity) {
				// Message was deleted on Proton before we hydrated it.
				if ct, delErr := a.store.SoftDeleteEmail(ctx, emailID); delErr == nil && len(ct) > 0 {
					a.publishState(ct)
				}
				return nil, nil
			}
			return nil, err
		}
		return nil, a.decryptAndStoreBody(ctx, msg)
	})
	return err
}

func (a *AccountService) decryptAndStoreBody(ctx context.Context, msg proton.Message) error {
	var hydrated store.HydratedBody
	err := a.withAddrKR(msg.AddressID, func(_, addrKR *crypto.KeyRing) error {
		var hErr error
		hydrated, hErr = HydrateProtonMessage(msg, addrKR)
		return hErr
	})
	if err != nil {
		_ = a.store.MarkHydrateError(ctx, msg.ID, err.Error())
		return err
	}
	ct, err := a.store.UpdateEmailBody(ctx, msg.ID, hydrated)
	if err != nil {
		return err
	}
	if len(ct) > 0 {
		a.publishState(ct)
	}
	return nil
}

func (a *AccountService) withUserKR(fn func(userKR *crypto.KeyRing) error) error {
	a.identityMu.RLock()
	idState := a.identity.Clone()
	a.identityMu.RUnlock()

	userKR, err := idState.User.Keys.Unlock(a.keyPassProvider.KeyPass(), nil)
	if err != nil {
		return fmt.Errorf("unlock user keyring: %w", err)
	}
	defer userKR.ClearPrivateParams()
	return fn(userKR)
}

func (a *AccountService) withAddrKR(addrID string, fn func(userKR, addrKR *crypto.KeyRing) error) error {
	a.identityMu.RLock()
	idState := a.identity.Clone()
	a.identityMu.RUnlock()

	if _, ok := idState.GetAddrByID(addrID); !ok {
		if primary, err := idState.GetPrimaryAddr(); err == nil {
			addrID = primary.ID
		}
	}
	return idState.WithAddrKR(addrID, a.keyPassProvider.KeyPass(), fn)
}

// --- userevents handlers ---

func (a *AccountService) HandleRefreshEvent(ctx context.Context, _ proton.RefreshFlag, _ string) error {
	a.log.Info("Handling Proton refresh event in JMAP")
	a.identityMu.Lock()
	err := a.identity.OnRefreshEvent(ctx)
	a.identityMu.Unlock()
	if err != nil {
		return err
	}
	if a.server != nil {
		a.server.BumpSessionState()
	}
	return a.initialSync(ctx)
}

func (a *AccountService) HandleUserEvent(_ context.Context, u *proton.User) error {
	a.identityMu.Lock()
	a.identity.OnUserEvent(*u)
	a.identityMu.Unlock()
	return nil
}

func (a *AccountService) HandleAddressEvents(ctx context.Context, evts []proton.AddressEvent) error {
	a.identityMu.Lock()
	a.identity.OnAddressEvents(evts)
	a.identityMu.Unlock()

	if a.server != nil {
		a.server.BumpSessionState()
	}

	var lastIdentityState, lastPartIdentityState string
	for _, ev := range evts {
		action := "updated"
		switch ev.Action {
		case proton.EventCreate:
			action = "created"
		case proton.EventDelete:
			action = "destroyed"
		}
		if st, err := a.store.BumpState(ctx, DataTypeIdentity, ev.ID, action); err == nil {
			lastIdentityState = st
		}
		if st, err := a.store.BumpState(ctx, DataTypeParticipantIdentity, ev.ID, action); err == nil {
			lastPartIdentityState = st
		}
	}
	changed := make(map[string]string)
	if lastIdentityState != "" {
		changed[DataTypeIdentity] = lastIdentityState
	}
	if lastPartIdentityState != "" {
		changed[DataTypeParticipantIdentity] = lastPartIdentityState
	}
	if len(changed) > 0 {
		a.publishState(changed)
	}
	return nil
}

func (a *AccountService) HandleLabelEvents(ctx context.Context, evts []proton.LabelEvent) error {
	changedTypes := make(map[string]string)
	for _, ev := range evts {
		if ev.Label.Type == proton.LabelTypeContactGroup {
			switch ev.Action {
			case proton.EventCreate, proton.EventUpdate, proton.EventUpdateFlags:
				_ = a.store.UpsertContactGroup(ctx, ev.Label.ID, ev.Label.Name)
			case proton.EventDelete:
				_ = a.store.DeleteContactGroup(ctx, ev.ID)
			}
			continue
		}
		switch ev.Action {
		case proton.EventCreate, proton.EventUpdate, proton.EventUpdateFlags:
			changed, st, err := a.store.UpsertMailbox(ctx, ev.Label)
			if err != nil {
				return err
			}
			if changed {
				changedTypes[DataTypeMailbox] = st
			}
		case proton.EventDelete:
			_ = a.store.DeleteContactGroup(ctx, ev.ID)
			ct, err := a.store.DeleteMailbox(ctx, ev.ID)
			if err != nil {
				return err
			}
			maps.Copy(changedTypes, ct)
		}
	}
	if len(changedTypes) > 0 {
		a.publishState(changedTypes)
	}
	return nil
}

func (a *AccountService) HandleMessageEvents(ctx context.Context, evts []proton.MessageEvent) error {
	exposedMboxes, err := a.store.GetMailboxIDSet(ctx)
	if err != nil {
		return err
	}

	changedTypes := make(map[string]string)
	needBackfill := false

	for _, ev := range evts {
		switch ev.Action {
		case proton.EventCreate:
			convID, _ := a.hook.LookupConversationID(ev.Message.ID)
			rec := store.EmailFromProtonMetadata(ev.Message, convID, exposedMboxes)

			// In strict RFC reference-threading mode, fetch full message headers before
			// exposing a brand-new email so its initial threadId already reflects
			// In-Reply-To / References (some JMAP clients do not re-thread an email after first sync).
			var (
				fullMsg  proton.Message
				haveFull bool
			)
			if a.store.ThreadingMode() == store.ThreadingReferences && a.client != nil {
				if msg, fErr := a.client.GetMessage(ctx, ev.Message.ID); fErr == nil {
					fullMsg = msg
					haveFull = true
					extID, irt, refs := extractThreadingHeaders(msg)
					rec.ExternalID = cmp.Or(extID, rec.ExternalID)
					rec.InReplyTo = irt
					rec.References = refs
				} else {
					a.log.WithError(fErr).WithField("emailID", ev.Message.ID).Debug("Failed to eagerly fetch message headers for reference threading; deferring to backfill")
				}
			}

			ct, err := a.store.UpsertEmailMetadata(ctx, rec, false)
			if err != nil {
				return err
			}
			maps.Copy(changedTypes, ct)

			if haveFull {
				if bErr := a.decryptAndStoreBody(ctx, fullMsg); bErr != nil {
					a.log.WithError(bErr).WithField("emailID", ev.Message.ID).Debug("Eager body hydration failed on EventCreate")
					if isTransientAPIError(bErr) {
						needBackfill = true
					}
				}
			} else {
				needBackfill = true
			}

		case proton.EventUpdate, proton.EventUpdateFlags:
			invalidate := ev.Action == proton.EventUpdate && (ev.Message.IsDraft() || ev.Message.Flags.Has(proton.MessageFlagSent))
			convID, _ := a.hook.LookupConversationID(ev.Message.ID)
			rec := store.EmailFromProtonMetadata(ev.Message, convID, exposedMboxes)
			ct, err := a.store.UpsertEmailMetadata(ctx, rec, invalidate)
			if err != nil {
				return err
			}
			maps.Copy(changedTypes, ct)
			if invalidate {
				a.store.DeleteDraftRaw(ev.Message.ID)
				needBackfill = true
			}

		case proton.EventDelete:
			ct, err := a.store.SoftDeleteEmail(ctx, ev.ID)
			if err != nil {
				return err
			}
			a.store.DeleteDraftRaw(ev.ID)
			maps.Copy(changedTypes, ct)
		}
	}

	if len(changedTypes) > 0 {
		a.publishState(changedTypes)
	}
	if needBackfill {
		a.wakeBackfill()
	}
	return nil
}

func (a *AccountService) publishState(changed map[string]string) {
	if a.server != nil && len(changed) > 0 {
		a.server.pushHub.Publish(a.userID, changed)
	}
}

// --- Blob Upload & Download ---

// SaveUpload stores an uploaded blob for subsequent Email/import or Email/set usage.
func (a *AccountService) SaveUpload(data []byte, contentType string) (string, int64, error) {
	return a.store.SaveUpload(data, contentType)
}

// DownloadBlob serves uploaded blobs ("u:*"), full RFC 822 emails ("m:*"),
// Proton attachments ("a:<msgID>:<attID>"), MIME body parts ("p:<msgID>:<partID>"),
// and contact photos ("c:<contactID>:<mediaKey>").
func (a *AccountService) DownloadBlob(ctx context.Context, blobID string) ([]byte, string, error) {
	if strings.HasPrefix(blobID, "u:") {
		data, ct, err := a.store.ReadUpload(blobID)
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", errBlobNotFound
		}
		return data, ct, err
	}

	if strings.HasPrefix(blobID, "c:") {
		data, ct, ok, err := a.store.GetContactPhoto(ctx, blobID)
		if err != nil {
			return nil, "", err
		}
		if ok {
			return data, ct, nil
		}
		// Contact photo may not be hydrated yet; hydrate the owning contact on-demand.
		rest := strings.TrimPrefix(blobID, "c:")
		if contactID, _, hasSep := strings.Cut(rest, ":"); hasSep && contactID != "" && a.contactsClient != nil {
			if _, hErr := a.hydrateContact(ctx, contactID); hErr == nil {
				if data, ct, ok, err := a.store.GetContactPhoto(ctx, blobID); err == nil && ok {
					return data, ct, nil
				}
			}
		}
		return nil, "", errBlobNotFound
	}

	type blobResult struct {
		data []byte
		ct   string
	}

	v, err, _ := a.blobGroup.Do(blobID, func() (any, error) {
		switch {
		case strings.HasPrefix(blobID, "m:"):
			msgID := strings.TrimPrefix(blobID, "m:")
			if base, _, hasRev := strings.Cut(msgID, ":"); hasRev {
				msgID = base
			}
			data, err := a.downloadFullRFC822(ctx, blobID, msgID)
			return blobResult{data: data, ct: "message/rfc822"}, err

		case strings.HasPrefix(blobID, "a:"):
			rest := strings.TrimPrefix(blobID, "a:")
			msgID, attID, ok := strings.Cut(rest, ":")
			if !ok || msgID == "" || attID == "" {
				return blobResult{}, errBlobNotFound
			}
			data, ct, err := a.downloadProtonAttachment(ctx, blobID, msgID, attID)
			return blobResult{data: data, ct: ct}, err

		case strings.HasPrefix(blobID, "p:"):
			rest := strings.TrimPrefix(blobID, "p:")
			msgID, partID, ok := strings.Cut(rest, ":")
			if !ok || msgID == "" || partID == "" {
				return blobResult{}, errBlobNotFound
			}
			data, ct, err := a.downloadMIMEPart(ctx, blobID, msgID, partID)
			return blobResult{data: data, ct: ct}, err

		default:
			return blobResult{}, errBlobNotFound
		}
	})
	if err != nil {
		return nil, "", err
	}
	res := v.(blobResult)
	return res.data, res.ct, nil
}

func (a *AccountService) downloadFullRFC822(ctx context.Context, cacheKey, msgID string) ([]byte, error) {
	if cached, ok, err := a.store.GetBlobCache(cacheKey); err == nil && ok {
		return cached, nil
	}
	if draftRaw, ok, err := a.store.ReadDraftRaw(msgID); err == nil && ok {
		return draftRaw, nil
	}

	full, err := a.client.GetFullMessage(ctx, msgID, usertypes.NewProtonAPIScheduler(a.panicHandler), proton.NewDefaultAttachmentAllocator())
	if err != nil {
		if apiErr, ok := errors.AsType[*proton.APIError](err); ok && (apiErr.Status == http.StatusNotFound || apiErr.Status == http.StatusUnprocessableEntity) {
			return nil, errBlobNotFound
		}
		return nil, err
	}

	var buf bytes.Buffer
	opts := bmessage.JobOptions{
		IgnoreDecryptionErrors: true,
		SanitizeDate:           true,
		AddInternalID:          true,
		AddExternalID:          true,
		AddMessageDate:         true,
		AddMessageIDReference:  true,
		SanitizeMBOXHeaderLine: true,
	}

	if err := a.withAddrKR(full.AddressID, func(_, addrKR *crypto.KeyRing) error {
		return bmessage.DecryptAndBuildRFC822Into(addrKR, full.Message, full.AttData, opts, &buf)
	}); err != nil {
		return nil, err
	}

	data := buf.Bytes()
	_ = a.store.PutBlobCache(cacheKey, data)
	return data, nil
}

func (a *AccountService) downloadProtonAttachment(ctx context.Context, cacheKey, msgID, attID string) ([]byte, string, error) {
	if cached, ok, err := a.store.GetBlobCache(cacheKey); err == nil && ok {
		return cached, "application/octet-stream", nil
	}

	msg, err := a.client.GetMessage(ctx, msgID)
	if err != nil {
		if apiErr, ok := errors.AsType[*proton.APIError](err); ok && (apiErr.Status == http.StatusNotFound || apiErr.Status == http.StatusUnprocessableEntity) {
			return nil, "", errBlobNotFound
		}
		return nil, "", err
	}

	idx := slices.IndexFunc(msg.Attachments, func(att proton.Attachment) bool {
		return att.ID == attID
	})
	if idx < 0 {
		return nil, "", errBlobNotFound
	}
	att := msg.Attachments[idx]

	encData, err := a.client.GetAttachment(ctx, attID)
	if err != nil {
		return nil, "", err
	}

	var decData []byte
	err = a.withAddrKR(msg.AddressID, func(_, addrKR *crypto.KeyRing) error {
		kp, err := base64.StdEncoding.DecodeString(att.KeyPackets)
		if err != nil {
			return fmt.Errorf("decode key packets: %w", err)
		}
		stream, err := addrKR.DecryptStream(io.MultiReader(bytes.NewReader(kp), bytes.NewReader(encData)), nil, crypto.GetUnixTime())
		if err != nil {
			return fmt.Errorf("decrypt attachment stream: %w", err)
		}
		decData, err = io.ReadAll(stream)
		return err
	})
	if err != nil {
		return nil, "", err
	}

	_ = a.store.PutBlobCache(cacheKey, decData)
	ct := string(att.MIMEType)
	if ct == "" {
		ct = "application/octet-stream"
	}
	return decData, ct, nil
}

func (a *AccountService) downloadMIMEPart(ctx context.Context, cacheKey, msgID, partID string) ([]byte, string, error) {
	if cached, ok, err := a.store.GetBlobCache(cacheKey); err == nil && ok {
		return cached, "application/octet-stream", nil
	}

	msg, err := a.client.GetMessage(ctx, msgID)
	if err != nil {
		if apiErr, ok := errors.AsType[*proton.APIError](err); ok && (apiErr.Status == http.StatusNotFound || apiErr.Status == http.StatusUnprocessableEntity) {
			return nil, "", errBlobNotFound
		}
		return nil, "", err
	}

	var decBody []byte
	if err := a.withAddrKR(msg.AddressID, func(_, addrKR *crypto.KeyRing) error {
		var decErr error
		decBody, decErr = msg.Decrypt(addrKR)
		return decErr
	}); err != nil {
		return nil, "", err
	}

	if strings.EqualFold(string(msg.MIMEType), string(rfc822.MultipartMixed)) {
		data, ct, ok := ExtractMIMEPart(decBody, partID)
		if !ok {
			return nil, "", errBlobNotFound
		}
		_ = a.store.PutBlobCache(cacheKey, data)
		return data, ct, nil
	}

	if partID != "1" {
		return nil, "", errBlobNotFound
	}
	_ = a.store.PutBlobCache(cacheKey, decBody)
	ct := string(msg.MIMEType)
	if ct == "" {
		ct = "text/plain"
	}
	return decBody, ct, nil
}

func isTransientAPIError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	if _, ok := errors.AsType[*proton.NetError](err); ok {
		return true
	}
	if apiErr, ok := errors.AsType[*proton.APIError](err); ok {
		return apiErr.Status == http.StatusTooManyRequests || apiErr.Status >= 500
	}
	return false
}
