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

package smtp

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"mime"
	"net/mail"
	"runtime"
	"slices"
	"strings"

	"github.com/ProtonMail/gluon/async"
	"github.com/ProtonMail/gluon/rfc822"
	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/useridentity"
	"github.com/ProtonMail/proton-bridge/v3/internal/usertypes"
	"github.com/ProtonMail/proton-bridge/v3/pkg/message"
	"github.com/ProtonMail/proton-bridge/v3/pkg/message/parser"
	"github.com/bradenaw/juniper/parallel"
	"github.com/bradenaw/juniper/xslices"
)

// CreateDraftFromRFC822 parses a raw RFC 822 message and creates a Proton draft
// (uploading any attachments) encrypted with the sender address keyring.
func CreateDraftFromRFC822(
	ctx context.Context,
	client *proton.Client,
	panicHandler async.PanicHandler,
	identity *useridentity.State,
	keyPass []byte,
	addrMode usertypes.AddressMode,
	authAddrID string,
	rawRFC822 []byte,
) (proton.Message, error) {
	p, err := parser.New(bytes.NewReader(rawRFC822))
	if err != nil {
		return proton.Message{}, fmt.Errorf("failed to parse draft RFC822: %w", err)
	}

	fromAddr, err := resolveDraftAddress(identity, authAddrID, p)
	if err != nil {
		return proton.Message{}, err
	}

	var created proton.Message
	err = usertypes.WithAddrKR(identity.User, fromAddr, keyPass, func(_, addrKR *crypto.KeyRing) error {
		addrKR, err := addrKR.FirstKey()
		if err != nil {
			return fmt.Errorf("failed to get first address key: %w", err)
		}

		p.AttachEmptyTextPartIfNoneExists()

		parsed, err := message.ParseWithParser(p, false)
		if err != nil {
			return fmt.Errorf("failed to parse draft MIME: %w", err)
		}

		decBody, err := extractDraftBody(parsed)
		if err != nil {
			return err
		}

		refs := slices.Clone(parsed.References)
		if parsed.InReplyTo != "" {
			refs = append(refs, parsed.InReplyTo)
		}

		parentID, _, _ := getParentID(ctx, client, authAddrID, addrMode, refs)

		sender := parsed.Sender
		if sender == nil {
			sender = &mail.Address{Address: fromAddr.Email, Name: fromAddr.DisplayName}
		} else if sender.Address == "" {
			sender.Address = fromAddr.Email
		} else {
			sender.Address = constructEmail(sender.Address, fromAddr.Email)
		}

		var action proton.CreateDraftAction
		if len(parsed.InReplyTo) > 0 {
			if parsed.InReplyTo == parsed.XForward {
				action = proton.ForwardAction
			} else {
				action = proton.ReplyAction
			}
		} else {
			action = proton.ForwardAction
		}

		draft, err := client.CreateDraft(ctx, addrKR, proton.CreateDraftReq{
			Message: proton.DraftTemplate{
				Subject:    parsed.Subject,
				Body:       decBody,
				MIMEType:   parsed.MIMEType,
				Sender:     sender,
				ToList:     parsed.ToList,
				CCList:     parsed.CCList,
				BCCList:    parsed.BCCList,
				ExternalID: parsed.ExternalID,
			},
			ParentID: parentID,
			Action:   action,
		})
		if err != nil {
			return fmt.Errorf("failed to create Proton draft: %w", err)
		}

		if len(parsed.Attachments) > 0 {
			if _, err := uploadDraftAttachments(ctx, client, panicHandler, addrKR, draft.ID, parsed.Attachments); err != nil {
				return fmt.Errorf("failed to upload draft attachments: %w", err)
			}
			// Re-fetch draft so attachment metadata is populated.
			if refreshed, getErr := client.GetMessage(ctx, draft.ID); getErr == nil {
				draft = refreshed
			}
		}

		created = draft
		return nil
	})
	if err != nil {
		return proton.Message{}, err
	}

	return created, nil
}

// SendExistingDraft sends an existing Proton draft in-place via SendDraft so the
// Proton message ID is preserved across the Draft -> Sent transition.
// If explicitEnvelope is true, delivery is strictly restricted to envelopeTo (RFC 8621 §7.5);
// otherwise recipients are derived from the draft's To/CC/BCC headers.
// If rawRFC822 is provided, it is used to build MIME/text packages directly (with Bcc headers
// stripped from outbound MIME); otherwise the draft body and attachments are decrypted from Proton.
func SendExistingDraft(
	ctx context.Context,
	client *proton.Client,
	panicHandler async.PanicHandler,
	identity *useridentity.State,
	keyPass []byte,
	draftID string,
	fromEmail string,
	envelopeTo []string,
	explicitEnvelope bool,
	rawRFC822 []byte,
) (proton.Message, error) {
	if explicitEnvelope && len(envelopeTo) == 0 {
		return proton.Message{}, ErrInvalidListOfRecipients
	}

	draft, err := client.GetMessage(ctx, draftID)
	if err != nil {
		return proton.Message{}, fmt.Errorf("failed to load draft %s: %w", draftID, err)
	}

	fromAddr, err := resolveSendAddress(identity, fromEmail, draft)
	if err != nil {
		return proton.Message{}, err
	}

	if !bool(fromAddr.Send) || fromAddr.Status != proton.AddressStatusEnabled {
		return proton.Message{}, &ErrCannotSendFromAddress{address: fromAddr.Email}
	}

	settings, err := client.GetMailSettings(ctx)
	if err != nil {
		return proton.Message{}, fmt.Errorf("failed to get mail settings: %w", err)
	}

	// If no cached raw RFC 822 is available and the draft has attachments, fetch the full
	// message so outbound MIME packages include all attachments rather than body text alone.
	if len(rawRFC822) == 0 && len(draft.Attachments) > 0 {
		full, fErr := client.GetFullMessage(ctx, draftID, usertypes.NewProtonAPIScheduler(panicHandler), proton.NewDefaultAttachmentAllocator())
		if fErr != nil {
			return proton.Message{}, fmt.Errorf("failed to load full draft %s with attachments: %w", draftID, fErr)
		}
		var buf bytes.Buffer
		if bErr := usertypes.WithAddrKR(identity.User, fromAddr, keyPass, func(_, addrKR *crypto.KeyRing) error {
			return message.DecryptAndBuildRFC822Into(addrKR, full.Message, full.AttData, message.JobOptions{
				IgnoreDecryptionErrors: false,
				SanitizeDate:           true,
			}, &buf)
		}); bErr != nil {
			return proton.Message{}, fmt.Errorf("failed to reconstruct draft %s RFC822: %w", draftID, bErr)
		}
		rawRFC822 = buf.Bytes()
	}

	var sent proton.Message
	err = usertypes.WithAddrKR(identity.User, fromAddr, keyPass, func(userKR, addrKR *crypto.KeyRing) error {
		sendKR, err := addrKR.FirstKey()
		if err != nil {
			return fmt.Errorf("failed to get first address key: %w", err)
		}

		var (
			mimeBody      message.MIMEBody
			richBody      message.Body
			plainBody     message.Body
			draftBodyText string
			pubKeyData    string
			pubKeyName    string
			hasPubKey     bool
		)

		if settings.AttachPublicKey {
			pubKeyData, pubKeyName, hasPubKey = buildPublicKeyAttachment(sendKR)
		}

		if len(rawRFC822) > 0 {
			parsed, err := parseOutboundMIME(rawRFC822, hasPubKey, pubKeyData, pubKeyName)
			if err != nil {
				return err
			}

			mimeBody = parsed.MIMEBody
			richBody = parsed.RichBody
			plainBody = parsed.PlainBody
			if body, err := extractDraftBody(parsed); err == nil {
				draftBodyText = body
			}
		} else {
			dec, err := draft.Decrypt(addrKR)
			if err != nil {
				return fmt.Errorf("failed to decrypt draft body: %w", err)
			}

			switch draft.MIMEType {
			case rfc822.TextPlain:
				plainBody = message.Body(dec)
				richBody = message.Body(dec)
			default:
				richBody = message.Body(dec)
				plainBody = message.Body(dec)
			}
			mimeBody = message.MIMEBody(dec)
			draftBodyText = string(dec)
		}

		// Reconcile draft recipient lists with an explicit submission envelope (RFC 8621 §7.5)
		// so Proton sends exclusively to envelopeTo and never leaks or delivers to unlisted recipients.
		if explicitEnvelope {
			inEnv := func(addr string) bool {
				return slices.ContainsFunc(envelopeTo, func(rcpt string) bool {
					return strings.EqualFold(rcpt, addr)
				})
			}

			newTo := make([]*mail.Address, 0, len(draft.ToList))
			for _, a := range draft.ToList {
				if inEnv(a.Address) {
					newTo = append(newTo, a)
				}
			}
			newCC := make([]*mail.Address, 0, len(draft.CCList))
			for _, a := range draft.CCList {
				if inEnv(a.Address) {
					newCC = append(newCC, a)
				}
			}
			newBCC := make([]*mail.Address, 0, len(envelopeTo))
			for _, a := range draft.BCCList {
				if inEnv(a.Address) {
					newBCC = append(newBCC, a)
				}
			}
			for _, rcpt := range envelopeTo {
				if rcpt == "" {
					continue
				}
				alreadyListed := slices.ContainsFunc(xslices.Join(newTo, newCC, newBCC), func(a *mail.Address) bool {
					return strings.EqualFold(a.Address, rcpt)
				})
				if !alreadyListed {
					newBCC = append(newBCC, &mail.Address{Address: rcpt})
				}
			}

			listsDiffer := func(a, b []*mail.Address) bool {
				if len(a) != len(b) {
					return true
				}
				for i := range a {
					if !strings.EqualFold(a[i].Address, b[i].Address) {
						return true
					}
				}
				return false
			}

			if listsDiffer(draft.ToList, newTo) || listsDiffer(draft.CCList, newCC) || listsDiffer(draft.BCCList, newBCC) {
				sender := draft.Sender
				if sender == nil || sender.Address == "" {
					sender = &mail.Address{Address: fromAddr.Email, Name: fromAddr.DisplayName}
				}
				updatedDraft, err := client.UpdateDraft(ctx, draft.ID, sendKR, proton.UpdateDraftReq{
					Message: proton.DraftTemplate{
						Subject:    draft.Subject,
						Body:       draftBodyText,
						MIMEType:   draft.MIMEType,
						Sender:     sender,
						ToList:     newTo,
						CCList:     newCC,
						BCCList:    newBCC,
						ExternalID: draft.ExternalID,
					},
				})
				if err != nil {
					return fmt.Errorf("failed to sync envelope recipients onto draft %s: %w", draft.ID, err)
				}
				draft = updatedDraft
			}
		}

		// Decrypt session keys for all existing attachments on the draft.
		attKeys := make(map[string]*crypto.SessionKey, len(draft.Attachments)+1)
		pubKeyFilename := pubKeyName + ".asc"
		pubKeyAlreadyAttached := false
		for _, att := range draft.Attachments {
			if hasPubKey && strings.EqualFold(att.Name, pubKeyFilename) {
				pubKeyAlreadyAttached = true
			}
			kp, err := base64.StdEncoding.DecodeString(att.KeyPackets)
			if err != nil {
				return fmt.Errorf("failed to decode key packets for attachment %s: %w", att.ID, err)
			}
			sk, err := addrKR.DecryptSessionKey(kp)
			if err != nil {
				return fmt.Errorf("failed to decrypt session key for attachment %s: %w", att.ID, err)
			}
			attKeys[att.ID] = sk
		}

		// If the account has AttachPublicKey enabled and the draft doesn't already have it,
		// upload the armored public key attachment so non-PGP/MIME packages include it too.
		if hasPubKey && !pubKeyAlreadyAttached {
			uploaded, err := client.UploadAttachment(ctx, sendKR, proton.CreateAttachmentReq{
				Filename:    pubKeyFilename,
				MessageID:   draft.ID,
				MIMEType:    "application/pgp-keys",
				Disposition: proton.AttachmentDisposition,
				Body:        []byte(pubKeyData),
			})
			if err != nil {
				return fmt.Errorf("failed to upload public key attachment: %w", err)
			}
			kp, err := base64.StdEncoding.DecodeString(uploaded.KeyPackets)
			if err != nil {
				return fmt.Errorf("failed to decode public key attachment key packets: %w", err)
			}
			sk, err := addrKR.DecryptSessionKey(kp)
			if err != nil {
				return fmt.Errorf("failed to decrypt public key attachment session key: %w", err)
			}
			attKeys[uploaded.ID] = sk
		}

		rcpts, err := resolveRecipientPrefs(ctx, client, panicHandler, userKR, settings, draft, envelopeTo, explicitEnvelope)
		if err != nil {
			return err
		}

		sendReq, err := createSendReq(sendKR, mimeBody, richBody, plainBody, rcpts, attKeys)
		if err != nil {
			return fmt.Errorf("failed to create send packages: %w", err)
		}

		res, err := client.SendDraft(ctx, draft.ID, sendReq)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrSendMessageOperation, err)
		}

		sent = res
		return nil
	})
	if err != nil {
		return proton.Message{}, err
	}

	return sent, nil
}

// SendRawMessage creates a temporary Proton draft from rawRFC822 and sends it,
// returning the sent Proton message. Used when submitting a non-draft message
// (e.g. a read receipt imported into Sent with onSuccessDestroyEmail).
func SendRawMessage(
	ctx context.Context,
	client *proton.Client,
	panicHandler async.PanicHandler,
	identity *useridentity.State,
	keyPass []byte,
	addrMode usertypes.AddressMode,
	authAddrID string,
	fromEmail string,
	envelopeTo []string,
	explicitEnvelope bool,
	rawRFC822 []byte,
) (proton.Message, error) {
	draft, err := CreateDraftFromRFC822(ctx, client, panicHandler, identity, keyPass, addrMode, authAddrID, rawRFC822)
	if err != nil {
		return proton.Message{}, err
	}

	sent, err := SendExistingDraft(ctx, client, panicHandler, identity, keyPass, draft.ID, fromEmail, envelopeTo, explicitEnvelope, rawRFC822)
	if err != nil {
		_ = client.DeleteMessage(ctx, draft.ID)
		return proton.Message{}, err
	}

	return sent, nil
}

func resolveDraftAddress(identity *useridentity.State, authAddrID string, p *parser.Parser) (proton.Address, error) {
	if sender, ok := getMessageSender(p); ok {
		if addr, err := identity.GetAddr(sender); err == nil && addr.Status == proton.AddressStatusEnabled && bool(addr.Send) {
			return addr, nil
		}
	}

	if authAddrID != "" {
		if addr, ok := identity.GetAddrByID(authAddrID); ok && addr.Status == proton.AddressStatusEnabled && bool(addr.Send) {
			return addr, nil
		}
	}

	return identity.GetPrimaryAddr()
}

func resolveSendAddress(identity *useridentity.State, fromEmail string, draft proton.Message) (proton.Address, error) {
	if fromEmail != "" {
		if addr, err := identity.GetAddr(fromEmail); err == nil {
			return addr, nil
		}
		return proton.Address{}, ErrInvalidReturnPath
	}

	if draft.Sender != nil && draft.Sender.Address != "" {
		if addr, err := identity.GetAddr(draft.Sender.Address); err == nil {
			return addr, nil
		}
	}

	if draft.AddressID != "" {
		if addr, ok := identity.GetAddrByID(draft.AddressID); ok {
			return addr, nil
		}
	}

	return identity.GetPrimaryAddr()
}

func extractDraftBody(parsed message.Message) (string, error) {
	switch parsed.MIMEType {
	case rfc822.TextHTML:
		return string(parsed.RichBody), nil
	case rfc822.TextPlain:
		return string(parsed.PlainBody), nil
	default:
		return "", fmt.Errorf("%w: %v", ErrUnsupportedOutgoingMIME, parsed.MIMEType)
	}
}

func buildPublicKeyAttachment(addrKR *crypto.KeyRing) (string, string, bool) {
	key, err := addrKR.GetKey(0)
	if err != nil {
		return "", "", false
	}
	pubKey, err := key.GetArmoredPublicKey()
	if err != nil {
		return "", "", false
	}
	ids := addrKR.GetIdentities()
	if len(ids) == 0 {
		return "", "", false
	}
	return pubKey, fmt.Sprintf("publickey - %v - 0x%v", ids[0].Name, strings.ToUpper(key.GetFingerprint()[:8])), true
}

func uploadDraftAttachments(
	ctx context.Context,
	client *proton.Client,
	panicHandler async.PanicHandler,
	addrKR *crypto.KeyRing,
	draftID string,
	attachments []message.Attachment,
) (map[string]*crypto.SessionKey, error) {
	type attKey struct {
		attID string
		key   *crypto.SessionKey
	}

	keys, err := parallel.MapContext(ctx, runtime.NumCPU(), attachments, func(ctx context.Context, att message.Attachment) (attKey, error) {
		defer async.HandlePanic(panicHandler)

		switch att.Disposition {
		case proton.InlineDisposition:
			if att.ContentID == "" {
				att.Disposition = proton.AttachmentDisposition
			}
		case proton.AttachmentDisposition:
		default:
			if att.ContentID != "" {
				att.Disposition = proton.InlineDisposition
			} else {
				att.Disposition = proton.AttachmentDisposition
			}
		}

		delete(att.MIMEParams, "name")
		delete(att.MIMEParams, "filename")

		uploaded, err := client.UploadAttachment(ctx, addrKR, proton.CreateAttachmentReq{
			Filename:    att.Name,
			MessageID:   draftID,
			MIMEType:    rfc822.MIMEType(mime.FormatMediaType(att.MIMEType, att.MIMEParams)),
			Disposition: att.Disposition,
			ContentID:   att.ContentID,
			Body:        att.Data,
		})
		if err != nil {
			return attKey{}, fmt.Errorf("failed to upload attachment %q: %w", att.Name, err)
		}

		kp, err := base64.StdEncoding.DecodeString(uploaded.KeyPackets)
		if err != nil {
			return attKey{}, fmt.Errorf("failed to decode key packets: %w", err)
		}

		sk, err := addrKR.DecryptSessionKey(kp)
		if err != nil {
			return attKey{}, fmt.Errorf("failed to decrypt session key: %w", err)
		}

		return attKey{attID: uploaded.ID, key: sk}, nil
	})
	if err != nil {
		return nil, err
	}

	res := make(map[string]*crypto.SessionKey, len(keys))
	for _, k := range keys {
		res[k.attID] = k.key
	}

	return res, nil
}

func parseOutboundMIME(rawRFC822 []byte, hasPubKey bool, pubKeyData, pubKeyName string) (message.Message, error) {
	p, err := parser.New(bytes.NewReader(rawRFC822))
	if err != nil {
		return message.Message{}, fmt.Errorf("failed to parse raw message: %w", err)
	}
	// Never expose Bcc / Resent-Bcc headers inside outbound MIME packages!
	p.Root().Header.Del("Bcc")
	p.Root().Header.Del("Resent-Bcc")
	p.AttachEmptyTextPartIfNoneExists()

	if hasPubKey {
		p.AttachPublicKey(pubKeyData, pubKeyName)
	}

	parsed, err := message.ParseWithParser(p, false)
	if err != nil {
		return message.Message{}, fmt.Errorf("failed to parse message: %w", err)
	}
	return parsed, nil
}

func selectRecipientAddresses(draft proton.Message, envelopeTo []string, explicitEnvelope bool) ([]string, error) {
	var addrList []string
	if explicitEnvelope {
		for _, rcpt := range envelopeTo {
			if rcpt != "" && !slices.ContainsFunc(addrList, func(existing string) bool {
				return strings.EqualFold(existing, rcpt)
			}) {
				addrList = append(addrList, rcpt)
			}
		}
	} else {
		addrList = xslices.Map(xslices.Join(draft.ToList, draft.CCList, draft.BCCList), func(addr *mail.Address) string {
			return addr.Address
		})
	}

	if len(addrList) == 0 {
		return nil, ErrInvalidListOfRecipients
	}
	return addrList, nil
}

func resolveRecipientPrefs(
	ctx context.Context,
	client *proton.Client,
	panicHandler async.PanicHandler,
	userKR *crypto.KeyRing,
	settings proton.MailSettings,
	draft proton.Message,
	envelopeTo []string,
	explicitEnvelope bool,
) (recipients, error) {
	addrList, err := selectRecipientAddresses(draft, envelopeTo, explicitEnvelope)
	if err != nil {
		return nil, err
	}

	prefs, err := parallel.MapContext(ctx, runtime.NumCPU(), addrList, func(ctx context.Context, recipient string) (proton.SendPreferences, error) {
		defer async.HandlePanic(panicHandler)

		pubKeys, recType, err := client.GetPublicKeys(ctx, recipient)
		if err != nil {
			return proton.SendPreferences{}, fmt.Errorf("%w: failed to get public key for %s: %w", ErrLookupRecipientPublicKey, recipient, err)
		}

		contactSettings, err := getContactSettings(ctx, client, userKR, recipient)
		if err != nil {
			return proton.SendPreferences{}, fmt.Errorf("failed to get contact settings for %s: %w", recipient, err)
		}

		return buildSendPrefs(contactSettings, settings, pubKeys, draft.MIMEType, recType == proton.RecipientTypeInternal)
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGetSendPreferencesOperation, err)
	}

	res := make(recipients, len(prefs))
	for i, pref := range prefs {
		res[addrList[i]] = pref
	}

	return res, nil
}
