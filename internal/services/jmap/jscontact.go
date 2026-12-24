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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/jmap/store"
	"github.com/emersion/go-vcard"
	"github.com/sirupsen/logrus"
)

const jsContactVersion = "2.0"

// Proton signed-card vCard properties that must be preserved across JMAP edits.
var protonPreservedFields = map[string]struct{}{
	proton.FieldPMScheme:           {},
	proton.FieldPMSign:             {},
	proton.FieldPMEncrypt:          {},
	proton.FieldPMEncryptUntrusted: {},
	proton.FieldPMMIMEType:         {},
	"X-PM-TLS":                     {},
	"X-PM-PGP-SCHEME":              {},
}

var telTypeToFeature = map[string]string{
	"cell":        "mobile",
	"mobile":      "mobile",
	"fax":         "fax",
	"main-number": "main-number",
	"pager":       "pager",
	"text":        "text",
	"textphone":   "textphone",
	"video":       "video",
	"voice":       "voice",
}

var telFeatureToType = map[string]string{
	"mobile":      "cell",
	"fax":         "fax",
	"main-number": "main-number",
	"pager":       "pager",
	"text":        "text",
	"textphone":   "textphone",
	"video":       "video",
	"voice":       "voice",
}

var nComponentKinds = []string{
	"surname",
	"given",
	"given2",
	"title",
	"credential",
	"surname2",
	"generation",
}

var adrComponentKinds = []string{
	"postOfficeBox",
	"apartment",
	"name",
	"locality",
	"region",
	"postcode",
	"country",
}

// ContactStubFromMetadata creates a minimal ContactRecord from Proton's GET /contacts/v4
// metadata listing before full vCard decryption completes.
func ContactStubFromMetadata(c proton.Contact, groupNames map[string]string) store.ContactRecord {
	uid := cmp.Or(c.UID, "proton-contact-"+c.ID)
	card := map[string]any{
		"@type":          "Card",
		"version":        jsContactVersion,
		"id":             c.ID,
		"addressBookIds": map[string]bool{DefaultAddressBookID: true},
		"uid":            uid,
		"kind":           "individual",
	}
	if c.Name != "" {
		card["name"] = map[string]any{"full": c.Name}
	}
	if c.CreateTime > 0 {
		card["created"] = time.Unix(c.CreateTime, 0).UTC().Format(time.RFC3339)
	}
	if c.ModifyTime > 0 {
		card["updated"] = time.Unix(c.ModifyTime, 0).UTC().Format(time.RFC3339)
	}

	emails := make(map[string]any, len(c.ContactEmails))
	emailParts := make([]string, 0, len(c.ContactEmails))
	for i, ce := range c.ContactEmails {
		if ce.Email == "" {
			continue
		}
		key := fmt.Sprintf("e%d", i+1)
		entry := map[string]any{"address": ce.Email}
		if ctxs := typesToContexts(ce.Type); len(ctxs) > 0 {
			entry["contexts"] = ctxs
		}
		emails[key] = entry
		emailParts = append(emailParts, strings.ToLower(ce.Email))
	}
	if len(emails) > 0 {
		card["emails"] = emails
	}

	if kws := groupLabelKeywords(c.LabelIDs, c.ContactEmails, groupNames); len(kws) > 0 {
		card["keywords"] = kws
	}

	cardJSON, _ := json.Marshal(card)
	return store.ContactRecord{
		ID:         c.ID,
		UID:        uid,
		Name:       c.Name,
		Kind:       "individual",
		EmailsText: strings.Join(emailParts, " "),
		CardText:   strings.TrimSpace(c.Name + " " + strings.Join(emailParts, " ")),
		CreateTime: c.CreateTime,
		ModifyTime: c.ModifyTime,
		Size:       c.Size,
		Hydrated:   false,
		CardJSON:   string(cardJSON),
	}
}

// DecodeProtonContact decrypts all Proton vCard parts on contact, merges them, and converts
// them to an RFC 9553/9982 JSContact 2.0 ContactCard + extracted photo blobs.
func DecodeProtonContact(
	contact proton.Contact,
	groupNames map[string]string,
	userKR *crypto.KeyRing,
	log *logrus.Entry,
) (store.ContactRecord, []store.ContactPhoto, error) {
	merged := make(vcard.Card)
	var (
		signedRaw      string
		encRaw         string
		signedVerified = true
	)

	for _, c := range contact.Cards {
		if c == nil {
			continue
		}
		plainText, verified, err := decodeSingleProtonCard(*c, userKR, log, contact.ID)
		if err != nil {
			return store.ContactRecord{}, nil, err
		}
		if !verified {
			signedVerified = false
		}
		switch c.Type {
		case proton.CardTypeSigned, proton.CardTypeClear:
			if signedRaw == "" {
				signedRaw = plainText
			} else {
				signedRaw += "\r\n" + plainText
			}
		default:
			if encRaw == "" {
				encRaw = plainText
			} else {
				encRaw += "\r\n" + plainText
			}
		}

		decCard, err := parseVCardString(plainText)
		if err != nil {
			return store.ContactRecord{}, nil, fmt.Errorf("parse Proton vCard part for contact %s: %w", contact.ID, err)
		}
		for k, fields := range decCard {
			uk := strings.ToUpper(k)
			if uk == vcard.FieldVersion {
				continue
			}
			for _, f := range fields {
				merged.Add(uk, f)
			}
		}
	}

	cardMap, photos, meta := vCardToJSContact(contact, merged, groupNames)
	cardJSON, err := json.Marshal(cardMap)
	if err != nil {
		return store.ContactRecord{}, nil, err
	}

	rec := store.ContactRecord{
		ID:             contact.ID,
		UID:            meta.uid,
		Name:           meta.name,
		Kind:           meta.kind,
		EmailsText:     meta.emailsText,
		PhonesText:     meta.phonesText,
		OrgText:        meta.orgText,
		CardText:       meta.cardText,
		CreateTime:     contact.CreateTime,
		ModifyTime:     contact.ModifyTime,
		Size:           contact.Size,
		Hydrated:       true,
		SignedVerified: signedVerified,
		CardJSON:       string(cardJSON),
		SignedVCard:    signedRaw,
		EncryptedVCard: encRaw,
	}
	return rec, photos, nil
}

func decodeSingleProtonCard(c proton.Card, userKR *crypto.KeyRing, log *logrus.Entry, contactID string) (string, bool, error) {
	data := c.Data
	if c.Type&proton.CardTypeEncrypted != 0 {
		enc, err := crypto.NewPGPMessageFromArmored(data)
		if err != nil {
			return "", false, fmt.Errorf("parse encrypted contact card: %w", err)
		}
		dec, err := userKR.Decrypt(enc, nil, crypto.GetUnixTime())
		if err != nil {
			return "", false, fmt.Errorf("decrypt contact card: %w", err)
		}
		data = dec.GetString()
	}

	verified := true
	if c.Type&proton.CardTypeSigned != 0 {
		if c.Signature == "" {
			verified = false
			if log != nil {
				log.WithField("contactID", contactID).Warn("Signed Proton contact card is missing signature")
			}
		} else if sig, err := crypto.NewPGPSignatureFromArmored(c.Signature); err != nil {
			verified = false
			if log != nil {
				log.WithError(err).WithField("contactID", contactID).Warn("Failed to parse Proton contact card signature")
			}
		} else if vErr := userKR.VerifyDetached(crypto.NewPlainMessageFromString(data), sig, crypto.GetUnixTime()); vErr != nil {
			verified = false
			if log != nil {
				log.WithError(vErr).WithField("contactID", contactID).Warn("Proton contact card signature verification failed")
			}
		}
	}

	return data, verified, nil
}

func parseVCardString(raw string) (vcard.Card, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return make(vcard.Card), nil
	}
	dec := vcard.NewDecoder(strings.NewReader(trimmed))
	card, err := dec.Decode()
	if err != nil {
		return nil, err
	}
	return card, nil
}

type contactSearchMeta struct {
	uid        string
	name       string
	kind       string
	emailsText string
	phonesText string
	orgText    string
	cardText   string
}

func vCardToJSContact(
	contact proton.Contact,
	vc vcard.Card,
	groupNames map[string]string,
) (map[string]any, []store.ContactPhoto, contactSearchMeta) {
	uid := cmp.Or(strings.TrimSpace(vc.Value(vcard.FieldUID)), contact.UID, "proton-contact-"+contact.ID)
	kind := strings.ToLower(strings.TrimSpace(vc.Value(vcard.FieldKind)))
	switch kind {
	case "individual", "group", "org", "location", "device", "application":
	default:
		kind = "individual"
	}

	card := map[string]any{
		"@type":          "Card",
		"version":        jsContactVersion,
		"id":             contact.ID,
		"addressBookIds": map[string]bool{DefaultAddressBookID: true},
		"uid":            uid,
		"kind":           kind,
	}

	if prodID := strings.TrimSpace(vc.Value(vcard.FieldProductID)); prodID != "" {
		card["prodId"] = prodID
	}
	if lang := strings.TrimSpace(vc.Value("LANGUAGE")); lang != "" {
		card["language"] = lang
	}

	// Timestamps
	if created := parseVCardTimestamp(vc.Value("CREATED")); created != "" {
		card["created"] = created
	} else if contact.CreateTime > 0 {
		card["created"] = time.Unix(contact.CreateTime, 0).UTC().Format(time.RFC3339)
	}
	if updated := parseVCardTimestamp(vc.Value(vcard.FieldRevision)); updated != "" {
		card["updated"] = updated
	} else if contact.ModifyTime > 0 {
		card["updated"] = time.Unix(contact.ModifyTime, 0).UTC().Format(time.RFC3339)
	}

	// Name (FN + N)
	fn := strings.TrimSpace(vc.Value(vcard.FieldFormattedName))
	if fn == "" {
		fn = strings.TrimSpace(contact.Name)
	}
	nameObj := map[string]any{}
	if fn != "" {
		nameObj["full"] = fn
	}
	if nField := vc.Get(vcard.FieldName); nField != nil && nField.Value != "" {
		if comps := parseStructuredName(nField.Value); len(comps) > 0 {
			nameObj["components"] = comps
		}
	}
	if len(nameObj) > 0 {
		card["name"] = nameObj
	}

	var (
		emailSearch []string
		phoneSearch []string
		orgSearch   []string
		cardTokens  []string
		photos      []store.ContactPhoto
	)
	if fn != "" {
		cardTokens = append(cardTokens, fn)
	}

	// Nicknames
	if fields := vc[vcard.FieldNickname]; len(fields) > 0 {
		nicks := make(map[string]any, len(fields))
		for i, f := range fields {
			val := strings.TrimSpace(f.Value)
			if val == "" {
				continue
			}
			key := fieldPropID(f, fmt.Sprintf("nk%d", i+1))
			entry := map[string]any{"name": val}
			applyCommonParams(entry, f.Params, true, true, false)
			nicks[key] = entry
			cardTokens = append(cardTokens, val)
		}
		if len(nicks) > 0 {
			card["nicknames"] = nicks
		}
	}

	// Organizations
	if fields := vc[vcard.FieldOrganization]; len(fields) > 0 {
		orgs := make(map[string]any, len(fields))
		for i, f := range fields {
			parts := splitUnescaped(f.Value, ';')
			if len(parts) == 0 {
				continue
			}
			key := fieldPropID(f, fmt.Sprintf("org%d", i+1))
			entry := map[string]any{}
			if name := strings.TrimSpace(parts[0]); name != "" {
				entry["name"] = name
				orgSearch = append(orgSearch, name)
				cardTokens = append(cardTokens, name)
			}
			var units []map[string]any
			for _, u := range parts[1:] {
				u = strings.TrimSpace(u)
				if u != "" {
					units = append(units, map[string]any{"name": u})
					orgSearch = append(orgSearch, u)
					cardTokens = append(cardTokens, u)
				}
			}
			if len(units) > 0 {
				entry["units"] = units
			}
			applyCommonParams(entry, f.Params, true, false, false)
			if len(entry) > 0 {
				orgs[key] = entry
			}
		}
		if len(orgs) > 0 {
			card["organizations"] = orgs
		}
	}

	// Titles & Roles
	titles := make(map[string]any)
	for i, f := range vc[vcard.FieldTitle] {
		val := strings.TrimSpace(f.Value)
		if val == "" {
			continue
		}
		key := fieldPropID(f, fmt.Sprintf("t%d", i+1))
		titles[key] = map[string]any{"kind": "title", "name": val}
		cardTokens = append(cardTokens, val)
	}
	for i, f := range vc[vcard.FieldRole] {
		val := strings.TrimSpace(f.Value)
		if val == "" {
			continue
		}
		key := fieldPropID(f, fmt.Sprintf("r%d", i+1))
		titles[key] = map[string]any{"kind": "role", "name": val}
		cardTokens = append(cardTokens, val)
	}
	if len(titles) > 0 {
		card["titles"] = titles
	}

	// Emails (merge vCard EMAILs + fallback to ContactEmails if vCard had none)
	emails := make(map[string]any)
	for i, f := range vc[vcard.FieldEmail] {
		addr := strings.TrimSpace(f.Value)
		if addr == "" {
			continue
		}
		key := fieldPropID(f, fmt.Sprintf("e%d", i+1))
		entry := map[string]any{"address": addr}
		applyCommonParams(entry, f.Params, true, true, true)
		emails[key] = entry
		emailSearch = append(emailSearch, strings.ToLower(addr))
		cardTokens = append(cardTokens, addr)
	}
	if len(emails) == 0 && len(contact.ContactEmails) > 0 {
		for i, ce := range contact.ContactEmails {
			if ce.Email == "" {
				continue
			}
			key := fmt.Sprintf("e%d", i+1)
			entry := map[string]any{"address": ce.Email}
			if ctxs := typesToContexts(ce.Type); len(ctxs) > 0 {
				entry["contexts"] = ctxs
			}
			emails[key] = entry
			emailSearch = append(emailSearch, strings.ToLower(ce.Email))
			cardTokens = append(cardTokens, ce.Email)
		}
	}
	if len(emails) > 0 {
		card["emails"] = emails
	}

	// Phones
	if fields := vc[vcard.FieldTelephone]; len(fields) > 0 {
		phones := make(map[string]any, len(fields))
		for i, f := range fields {
			num := strings.TrimSpace(f.Value)
			if num == "" {
				continue
			}
			if after, ok := strings.CutPrefix(strings.ToLower(num), "tel:"); ok {
				num = strings.TrimSpace(after)
			}
			key := fieldPropID(f, fmt.Sprintf("p%d", i+1))
			entry := map[string]any{"number": num}
			applyCommonParams(entry, f.Params, true, true, true)
			if feats := telTypesToFeatures(f.Params.Types()); len(feats) > 0 {
				entry["features"] = feats
			}
			phones[key] = entry
			phoneSearch = append(phoneSearch, num)
			cardTokens = append(cardTokens, num)
		}
		if len(phones) > 0 {
			card["phones"] = phones
		}
	}

	// Addresses
	if fields := vc[vcard.FieldAddress]; len(fields) > 0 {
		addrs := make(map[string]any, len(fields))
		for i, f := range fields {
			key := fieldPropID(f, fmt.Sprintf("a%d", i+1))
			entry := map[string]any{}
			if comps, toks := parseStructuredAddress(f.Value); len(comps) > 0 {
				entry["components"] = comps
				cardTokens = append(cardTokens, toks...)
			}
			if label := strings.TrimSpace(f.Params.Get("LABEL")); label != "" {
				entry["full"] = label
				cardTokens = append(cardTokens, label)
			}
			applyCommonParams(entry, f.Params, true, true, false)
			if len(entry) > 0 {
				addrs[key] = entry
			}
		}
		if len(addrs) > 0 {
			card["addresses"] = addrs
		}
	}

	// Links (URL + CONTACT-URI)
	links := make(map[string]any)
	for i, f := range vc[vcard.FieldURL] {
		u := strings.TrimSpace(f.Value)
		if u == "" {
			continue
		}
		key := fieldPropID(f, fmt.Sprintf("l%d", i+1))
		entry := map[string]any{"uri": u}
		applyCommonParams(entry, f.Params, true, true, true)
		if mt := strings.TrimSpace(f.Params.Get(vcard.ParamMediaType)); mt != "" {
			entry["mediaType"] = mt
		}
		links[key] = entry
		cardTokens = append(cardTokens, u)
	}
	for i, f := range vc["CONTACT-URI"] {
		u := strings.TrimSpace(f.Value)
		if u == "" {
			continue
		}
		key := fieldPropID(f, fmt.Sprintf("cu%d", i+1))
		entry := map[string]any{"kind": "contact", "uri": u}
		applyCommonParams(entry, f.Params, true, true, true)
		links[key] = entry
		cardTokens = append(cardTokens, u)
	}
	if len(links) > 0 {
		card["links"] = links
	}

	// Online Services (IMPP + SOCIALPROFILE)
	online := make(map[string]any)
	for i, f := range vc[vcard.FieldIMPP] {
		val := strings.TrimSpace(f.Value)
		if val == "" {
			continue
		}
		key := fieldPropID(f, fmt.Sprintf("im%d", i+1))
		entry := map[string]any{}
		if hasURIScheme(val) {
			entry["uri"] = val
		} else {
			entry["user"] = val
		}
		if svc := strings.TrimSpace(f.Params.Get("X-SERVICE-TYPE")); svc != "" {
			entry["service"] = svc
		}
		applyCommonParams(entry, f.Params, true, true, true)
		online[key] = entry
		cardTokens = append(cardTokens, val)
	}
	for i, f := range vc["SOCIALPROFILE"] {
		val := strings.TrimSpace(f.Value)
		if val == "" {
			continue
		}
		key := fieldPropID(f, fmt.Sprintf("sp%d", i+1))
		entry := map[string]any{}
		if hasURIScheme(val) {
			entry["uri"] = val
		} else {
			entry["user"] = val
		}
		if svc := strings.TrimSpace(f.Params.Get("X-SERVICE-TYPE")); svc != "" {
			entry["service"] = svc
		} else if types := f.Params.Types(); len(types) > 0 {
			entry["service"] = types[0]
		}
		applyCommonParams(entry, f.Params, true, true, true)
		online[key] = entry
		cardTokens = append(cardTokens, val)
	}
	if len(online) > 0 {
		card["onlineServices"] = online
	}

	// Anniversaries (BDAY, ANNIVERSARY, DEATHDATE)
	anniv := make(map[string]any)
	addAnniv := func(fields []*vcard.Field, kind, prefix string) {
		for i, f := range fields {
			dateObj := parseVCardAnniversaryDate(f.Value)
			if dateObj == nil {
				continue
			}
			key := fieldPropID(f, fmt.Sprintf("%s%d", prefix, i+1))
			anniv[key] = map[string]any{"kind": kind, "date": dateObj}
		}
	}
	addAnniv(vc[vcard.FieldBirthday], "birth", "bday")
	addAnniv(vc[vcard.FieldAnniversary], "wedding", "ann")
	addAnniv(vc["DEATHDATE"], "death", "death")
	if len(anniv) > 0 {
		card["anniversaries"] = anniv
	}

	// Notes
	if fields := vc[vcard.FieldNote]; len(fields) > 0 {
		notes := make(map[string]any, len(fields))
		for i, f := range fields {
			val := f.Value
			if val == "" {
				continue
			}
			key := fieldPropID(f, fmt.Sprintf("n%d", i+1))
			notes[key] = map[string]any{"note": val}
			cardTokens = append(cardTokens, val)
		}
		if len(notes) > 0 {
			card["notes"] = notes
		}
	}

	// Preferred Languages (LANG)
	if fields := vc[vcard.FieldLanguage]; len(fields) > 0 {
		langs := make(map[string]any, len(fields))
		for i, f := range fields {
			val := strings.TrimSpace(f.Value)
			if val == "" {
				continue
			}
			key := fieldPropID(f, fmt.Sprintf("lang%d", i+1))
			entry := map[string]any{"language": val}
			applyCommonParams(entry, f.Params, true, true, false)
			langs[key] = entry
		}
		if len(langs) > 0 {
			card["preferredLanguages"] = langs
		}
	}

	// SpeakToAs (GENDER / PRONOUNS)
	speak := map[string]any{}
	if gField := vc.Get(vcard.FieldGender); gField != nil && strings.TrimSpace(gField.Value) != "" {
		sex, identity := vc.Gender()
		switch strings.ToUpper(string(sex)) {
		case "M":
			speak["grammaticalGender"] = "masculine"
		case "F":
			speak["grammaticalGender"] = "feminine"
		case "N":
			speak["grammaticalGender"] = "neuter"
		}
		if identity != "" {
			speak["pronouns"] = map[string]any{
				"p1": map[string]any{"pronouns": identity},
			}
		}
	}
	if fields := vc["PRONOUNS"]; len(fields) > 0 {
		prons := make(map[string]any, len(fields))
		for i, f := range fields {
			val := strings.TrimSpace(f.Value)
			if val == "" {
				continue
			}
			key := fieldPropID(f, fmt.Sprintf("pr%d", i+1))
			entry := map[string]any{"pronouns": val}
			applyCommonParams(entry, f.Params, true, true, false)
			prons[key] = entry
		}
		if len(prons) > 0 {
			speak["pronouns"] = prons
		}
	}
	if len(speak) > 0 {
		card["speakToAs"] = speak
	}

	// Media (PHOTO, LOGO, SOUND)
	media := make(map[string]any)
	addMedia := func(fields []*vcard.Field, mediaKind, prefix string) {
		for i, f := range fields {
			val := strings.TrimSpace(f.Value)
			if val == "" {
				continue
			}
			key := fieldPropID(f, fmt.Sprintf("%s%d", prefix, i+1))
			entry := map[string]any{"kind": mediaKind}
			applyCommonParams(entry, f.Params, true, true, true)

			if rawBytes, mt, isInline := decodeInlineMedia(val, f.Params); isInline && len(rawBytes) > 0 {
				if contact.ID != "" {
					blobID := "c:" + contact.ID + ":" + key
					entry["blobId"] = blobID
					entry["mediaType"] = mt
					photos = append(photos, store.ContactPhoto{
						BlobID:    blobID,
						ContactID: contact.ID,
						MediaType: mt,
						Data:      rawBytes,
					})
				} else {
					entry["uri"] = "data:" + mt + ";base64," + base64.StdEncoding.EncodeToString(rawBytes)
					entry["mediaType"] = mt
				}
			} else {
				entry["uri"] = val
				if mt := strings.TrimSpace(f.Params.Get(vcard.ParamMediaType)); mt != "" {
					entry["mediaType"] = mt
				}
			}
			media[key] = entry
		}
	}
	addMedia(vc[vcard.FieldPhoto], "photo", "photo")
	addMedia(vc[vcard.FieldLogo], "logo", "logo")
	addMedia(vc[vcard.FieldSound], "sound", "sound")
	if len(media) > 0 {
		card["media"] = media
	}

	// Calendars / Scheduling / Directories / CryptoKeys
	cals := make(map[string]any)
	for i, f := range vc[vcard.FieldCalendarURI] {
		if u := strings.TrimSpace(f.Value); u != "" {
			key := fieldPropID(f, fmt.Sprintf("cal%d", i+1))
			entry := map[string]any{"kind": "calendar", "uri": u}
			applyCommonParams(entry, f.Params, true, true, true)
			cals[key] = entry
		}
	}
	for i, f := range vc["FBURL"] {
		if u := strings.TrimSpace(f.Value); u != "" {
			key := fieldPropID(f, fmt.Sprintf("fb%d", i+1))
			entry := map[string]any{"kind": "freeBusy", "uri": u}
			applyCommonParams(entry, f.Params, true, true, true)
			cals[key] = entry
		}
	}
	if len(cals) > 0 {
		card["calendars"] = cals
	}

	if fields := vc[vcard.FieldCalendarAddressURI]; len(fields) > 0 {
		sched := make(map[string]any, len(fields))
		for i, f := range fields {
			if u := strings.TrimSpace(f.Value); u != "" {
				key := fieldPropID(f, fmt.Sprintf("sa%d", i+1))
				entry := map[string]any{"uri": u}
				applyCommonParams(entry, f.Params, true, true, true)
				sched[key] = entry
			}
		}
		if len(sched) > 0 {
			card["schedulingAddresses"] = sched
		}
	}

	// Only expose standalone KEY fields (not Proton's per-email grouped pinned keys which are
	// already preserved in signed_vcard; exposing them as generic cryptoKeys would clutter UIs
	// unless present without a Proton X-PM group).
	if fields := vc[vcard.FieldKey]; len(fields) > 0 {
		ckeys := make(map[string]any)
		for i, f := range fields {
			val := strings.TrimSpace(f.Value)
			if val == "" || f.Group != "" {
				continue
			}
			key := fieldPropID(f, fmt.Sprintf("k%d", i+1))
			entry := map[string]any{"uri": val}
			applyCommonParams(entry, f.Params, true, true, true)
			ckeys[key] = entry
		}
		if len(ckeys) > 0 {
			card["cryptoKeys"] = ckeys
		}
	}

	// Keywords (CATEGORIES + Proton ContactGroup labels)
	kws := make(map[string]bool)
	for _, cat := range vc.Categories() {
		cat = strings.TrimSpace(cat)
		if cat != "" {
			kws[cat] = true
			cardTokens = append(cardTokens, cat)
		}
	}
	for k := range groupLabelKeywords(contact.LabelIDs, contact.ContactEmails, groupNames) {
		kws[k] = true
		cardTokens = append(cardTokens, k)
	}
	if len(kws) > 0 {
		card["keywords"] = kws
	}

	// Members (for kind: "group")
	if fields := vc[vcard.FieldMember]; len(fields) > 0 {
		members := make(map[string]bool, len(fields))
		for _, f := range fields {
			if m := strings.TrimSpace(f.Value); m != "" {
				members[m] = true
			}
		}
		if len(members) > 0 {
			card["members"] = members
		}
	}

	// RelatedTo
	if fields := vc[vcard.FieldRelated]; len(fields) > 0 {
		rel := make(map[string]any, len(fields))
		for _, f := range fields {
			if v := strings.TrimSpace(f.Value); v != "" {
				relMap := map[string]bool{}
				for _, t := range f.Params.Types() {
					relMap[strings.ToLower(t)] = true
				}
				entry := map[string]any{}
				if len(relMap) > 0 {
					entry["relation"] = relMap
				}
				rel[v] = entry
			}
		}
		if len(rel) > 0 {
			card["relatedTo"] = rel
		}
	}

	// Apply any JSPROP;JSPTR=... round-trip extensions
	for _, f := range vc["JSPROP"] {
		ptr := strings.TrimSpace(f.Params.Get("JSPTR"))
		if ptr == "" {
			continue
		}
		var val any
		if err := json.Unmarshal([]byte(f.Value), &val); err != nil {
			continue
		}
		ptr = strings.TrimPrefix(ptr, "/")
		if ptr != "" && ptr != "id" && ptr != "addressBookIds" && ptr != "@type" && ptr != "version" {
			_ = applySinglePatch(card, ptr, val)
		}
	}

	meta := contactSearchMeta{
		uid:        uid,
		name:       fn,
		kind:       kind,
		emailsText: strings.Join(emailSearch, " "),
		phonesText: strings.Join(phoneSearch, " "),
		orgText:    strings.Join(orgSearch, " "),
		cardText:   strings.Join(cardTokens, " "),
	}
	return card, photos, meta
}

// EncodeProtonContact converts a JSContact 2.0 map into Proton's two vCard parts:
//   - CardTypeSigned (cleartext signed): VERSION, UID, FN, CATEGORIES, EMAIL + preserved X-PM-* & per-email KEY
//   - CardTypeEncrypted|CardTypeSigned (encrypted+signed): all private contact fields & JSPROP extensions
func EncodeProtonContact(
	card map[string]any,
	prevSignedVCard string,
	resolveBlob func(blobID string) ([]byte, string, error),
	userKR *crypto.KeyRing,
) (proton.Cards, string, string, error) {
	signedVC := make(vcard.Card)
	signedVC.AddValue(vcard.FieldVersion, "4.0")

	encVC := make(vcard.Card)
	encVC.AddValue(vcard.FieldVersion, "4.0")

	// Parse previous signed vCard to preserve Proton X-PM-* & per-email KEY fields by email address.
	preservedByEmail := extractPreservedEmailGroups(prevSignedVCard)

	uid := stringField(card, "uid")
	if uid != "" {
		signedVC.SetValue(vcard.FieldUID, uid)
	}

	// Name -> FN (signed) + N (encrypted)
	fn := ""
	if nameObj := mapField(card, "name"); nameObj != nil {
		fn = stringField(nameObj, "full")
		if comps, ok := nameObj["components"].([]any); ok && len(comps) > 0 {
			nVal, derivedFN := buildStructuredName(comps, nameObj)
			if nVal != "" {
				encVC.Add(vcard.FieldName, &vcard.Field{Value: nVal})
			}
			if fn == "" {
				fn = derivedFN
			}
		}
	}
	if fn == "" {
		// Fallback to first email or organization name so Proton's FN is non-empty.
		if emails := mapField(card, "emails"); len(emails) > 0 {
			for _, k := range sortedKeys(emails) {
				if eo := asMap(emails[k]); eo != nil {
					if addr := stringField(eo, "address"); addr != "" {
						fn = addr
						break
					}
				}
			}
		}
	}
	if fn == "" {
		fn = "Unnamed Contact"
	}
	signedVC.SetValue(vcard.FieldFormattedName, fn)

	// Kind, ProdID, Language -> encrypted card
	if kind := stringField(card, "kind"); kind != "" && kind != "individual" {
		encVC.SetValue(vcard.FieldKind, kind)
	}
	if prodID := stringField(card, "prodId"); prodID != "" {
		encVC.SetValue(vcard.FieldProductID, prodID)
	}
	if lang := stringField(card, "language"); lang != "" {
		encVC.SetValue("LANGUAGE", lang)
	}

	// Emails -> signed card with itemN grouping + preserved X-PM-* & KEY fields
	if emails := mapField(card, "emails"); len(emails) > 0 {
		itemIdx := 0
		for _, k := range sortedKeys(emails) {
			eo := asMap(emails[k])
			if eo == nil {
				continue
			}
			addr := strings.TrimSpace(stringField(eo, "address"))
			if addr == "" {
				continue
			}
			itemIdx++
			grp := fmt.Sprintf("item%d", itemIdx)
			params := buildCommonParams(eo, k, true, true, true)
			signedVC.Add(vcard.FieldEmail, &vcard.Field{
				Value:  addr,
				Params: params,
				Group:  grp,
			})
			// Re-attach preserved Proton PGP settings/keys for this email address.
			if extras, ok := preservedByEmail[strings.ToLower(addr)]; ok {
				for _, ef := range extras {
					cloned := &vcard.Field{
						Value:  ef.field.Value,
						Params: cloneVCardParams(ef.field.Params),
						Group:  grp,
					}
					signedVC.Add(ef.key, cloned)
				}
			}
		}
	}

	// Keywords -> CATEGORIES on signed card
	if kws := mapField(card, "keywords"); len(kws) > 0 {
		var cats []string
		for _, k := range sortedKeys(kws) {
			if on, _ := kws[k].(bool); on {
				cats = append(cats, k)
			}
		}
		if len(cats) > 0 {
			signedVC.SetCategories(cats)
		}
	}

	// Nicknames -> encrypted
	if nicks := mapField(card, "nicknames"); len(nicks) > 0 {
		for _, k := range sortedKeys(nicks) {
			no := asMap(nicks[k])
			if no == nil {
				continue
			}
			if val := stringField(no, "name"); val != "" {
				encVC.Add(vcard.FieldNickname, &vcard.Field{
					Value:  val,
					Params: buildCommonParams(no, k, true, true, false),
				})
			}
		}
	}

	// Organizations -> encrypted
	if orgs := mapField(card, "organizations"); len(orgs) > 0 {
		for _, k := range sortedKeys(orgs) {
			oo := asMap(orgs[k])
			if oo == nil {
				continue
			}
			parts := []string{escapeVCardComponent(stringField(oo, "name"))}
			if units, ok := oo["units"].([]any); ok {
				for _, u := range units {
					if uo := asMap(u); uo != nil {
						if un := stringField(uo, "name"); un != "" {
							parts = append(parts, escapeVCardComponent(un))
						}
					}
				}
			}
			if strings.Join(parts, "") != "" {
				encVC.Add(vcard.FieldOrganization, &vcard.Field{
					Value:  strings.Join(parts, ";"),
					Params: buildCommonParams(oo, k, true, false, false),
				})
			}
		}
	}

	// Titles & Roles -> encrypted
	if titles := mapField(card, "titles"); len(titles) > 0 {
		for _, k := range sortedKeys(titles) {
			to := asMap(titles[k])
			if to == nil {
				continue
			}
			val := stringField(to, "name")
			if val == "" {
				continue
			}
			fieldName := vcard.FieldTitle
			if stringField(to, "kind") == "role" {
				fieldName = vcard.FieldRole
			}
			encVC.Add(fieldName, &vcard.Field{
				Value:  val,
				Params: buildCommonParams(to, k, false, false, false),
			})
		}
	}

	// Phones -> encrypted
	if phones := mapField(card, "phones"); len(phones) > 0 {
		for _, k := range sortedKeys(phones) {
			po := asMap(phones[k])
			if po == nil {
				continue
			}
			num := strings.TrimSpace(stringField(po, "number"))
			if num == "" {
				continue
			}
			params := buildCommonParams(po, k, true, true, true)
			if feats := mapField(po, "features"); len(feats) > 0 {
				for _, fk := range sortedKeys(feats) {
					if on, _ := feats[fk].(bool); on {
						if vt, ok := telFeatureToType[fk]; ok {
							params.Add(vcard.ParamType, vt)
						}
					}
				}
			}
			encVC.Add(vcard.FieldTelephone, &vcard.Field{Value: num, Params: params})
		}
	}

	// Addresses -> encrypted
	if addrs := mapField(card, "addresses"); len(addrs) > 0 {
		for _, k := range sortedKeys(addrs) {
			ao := asMap(addrs[k])
			if ao == nil {
				continue
			}
			params := buildCommonParams(ao, k, true, true, false)
			if full := stringField(ao, "full"); full != "" {
				params.Set("LABEL", full)
			}
			val := ";;;;;;"
			if comps, ok := ao["components"].([]any); ok && len(comps) > 0 {
				val = buildStructuredAddress(comps)
			}
			encVC.Add(vcard.FieldAddress, &vcard.Field{Value: val, Params: params})
		}
	}

	// Links -> URL / CONTACT-URI
	if links := mapField(card, "links"); len(links) > 0 {
		for _, k := range sortedKeys(links) {
			lo := asMap(links[k])
			if lo == nil {
				continue
			}
			u := stringField(lo, "uri")
			if u == "" {
				continue
			}
			fieldName := vcard.FieldURL
			if stringField(lo, "kind") == "contact" {
				fieldName = "CONTACT-URI"
			}
			params := buildCommonParams(lo, k, true, true, true)
			if mt := stringField(lo, "mediaType"); mt != "" {
				params.Set(vcard.ParamMediaType, mt)
			}
			encVC.Add(fieldName, &vcard.Field{Value: u, Params: params})
		}
	}

	// Online Services -> IMPP
	if online := mapField(card, "onlineServices"); len(online) > 0 {
		for _, k := range sortedKeys(online) {
			oo := asMap(online[k])
			if oo == nil {
				continue
			}
			val := cmp.Or(stringField(oo, "uri"), stringField(oo, "user"))
			if val == "" {
				continue
			}
			params := buildCommonParams(oo, k, true, true, true)
			if svc := stringField(oo, "service"); svc != "" {
				params.Set("X-SERVICE-TYPE", svc)
			}
			encVC.Add(vcard.FieldIMPP, &vcard.Field{Value: val, Params: params})
		}
	}

	// Anniversaries -> BDAY / ANNIVERSARY / DEATHDATE
	if annivs := mapField(card, "anniversaries"); len(annivs) > 0 {
		for _, k := range sortedKeys(annivs) {
			ao := asMap(annivs[k])
			if ao == nil {
				continue
			}
			dateVal := formatVCardAnniversaryDate(ao["date"])
			if dateVal == "" {
				continue
			}
			fieldName := vcard.FieldAnniversary
			switch stringField(ao, "kind") {
			case "birth":
				fieldName = vcard.FieldBirthday
			case "death":
				fieldName = "DEATHDATE"
			}
			encVC.Add(fieldName, &vcard.Field{
				Value:  dateVal,
				Params: buildCommonParams(ao, k, false, false, false),
			})
		}
	}

	// Notes -> NOTE
	if notes := mapField(card, "notes"); len(notes) > 0 {
		for _, k := range sortedKeys(notes) {
			no := asMap(notes[k])
			if no == nil {
				continue
			}
			if val := stringField(no, "note"); val != "" {
				encVC.Add(vcard.FieldNote, &vcard.Field{
					Value:  val,
					Params: buildCommonParams(no, k, false, false, false),
				})
			}
		}
	}

	// Preferred Languages -> LANG
	if langs := mapField(card, "preferredLanguages"); len(langs) > 0 {
		for _, k := range sortedKeys(langs) {
			lo := asMap(langs[k])
			if lo == nil {
				continue
			}
			if val := stringField(lo, "language"); val != "" {
				encVC.Add(vcard.FieldLanguage, &vcard.Field{
					Value:  val,
					Params: buildCommonParams(lo, k, true, true, false),
				})
			}
		}
	}

	// SpeakToAs -> GENDER / PRONOUNS
	if speak := mapField(card, "speakToAs"); len(speak) > 0 {
		var sex vcard.Sex
		switch stringField(speak, "grammaticalGender") {
		case "masculine":
			sex = vcard.SexMale
		case "feminine":
			sex = vcard.SexFemale
		case "neuter":
			sex = vcard.SexNone
		}
		if sex != "" {
			encVC.SetGender(sex, "")
		}
		if prons := mapField(speak, "pronouns"); len(prons) > 0 {
			for _, k := range sortedKeys(prons) {
				po := asMap(prons[k])
				if po == nil {
					continue
				}
				if val := stringField(po, "pronouns"); val != "" {
					encVC.Add("PRONOUNS", &vcard.Field{
						Value:  val,
						Params: buildCommonParams(po, k, true, true, false),
					})
				}
			}
		}
	}

	// Media -> PHOTO / LOGO / SOUND (resolving blobId if provided)
	if media := mapField(card, "media"); len(media) > 0 {
		for _, k := range sortedKeys(media) {
			mo := asMap(media[k])
			if mo == nil {
				continue
			}
			fieldName := vcard.FieldPhoto
			switch stringField(mo, "kind") {
			case "logo":
				fieldName = vcard.FieldLogo
			case "sound":
				fieldName = vcard.FieldSound
			}
			params := buildCommonParams(mo, k, true, true, true)
			val := stringField(mo, "uri")
			if val == "" {
				if blobID := stringField(mo, "blobId"); blobID != "" && resolveBlob != nil {
					if data, ct, err := resolveBlob(blobID); err == nil && len(data) > 0 {
						mt := cmp.Or(stringField(mo, "mediaType"), ct, "image/jpeg")
						val = "data:" + mt + ";base64," + base64.StdEncoding.EncodeToString(data)
					}
				}
			}
			if val != "" {
				encVC.Add(fieldName, &vcard.Field{Value: val, Params: params})
			}
		}
	}

	// Calendars / Scheduling / CryptoKeys / Members / RelatedTo
	if cals := mapField(card, "calendars"); len(cals) > 0 {
		for _, k := range sortedKeys(cals) {
			co := asMap(cals[k])
			if co == nil {
				continue
			}
			if u := stringField(co, "uri"); u != "" {
				fn := vcard.FieldCalendarURI
				if stringField(co, "kind") == "freeBusy" {
					fn = "FBURL"
				}
				encVC.Add(fn, &vcard.Field{Value: u, Params: buildCommonParams(co, k, true, true, true)})
			}
		}
	}
	if sched := mapField(card, "schedulingAddresses"); len(sched) > 0 {
		for _, k := range sortedKeys(sched) {
			so := asMap(sched[k])
			if so == nil {
				continue
			}
			if u := stringField(so, "uri"); u != "" {
				encVC.Add(vcard.FieldCalendarAddressURI, &vcard.Field{Value: u, Params: buildCommonParams(so, k, true, true, true)})
			}
		}
	}
	if ckeys := mapField(card, "cryptoKeys"); len(ckeys) > 0 {
		for _, k := range sortedKeys(ckeys) {
			ko := asMap(ckeys[k])
			if ko == nil {
				continue
			}
			if u := stringField(ko, "uri"); u != "" {
				encVC.Add(vcard.FieldKey, &vcard.Field{Value: u, Params: buildCommonParams(ko, k, true, true, true)})
			}
		}
	}
	if members := mapField(card, "members"); len(members) > 0 {
		for _, m := range sortedKeys(members) {
			if on, _ := members[m].(bool); on {
				encVC.Add(vcard.FieldMember, &vcard.Field{Value: m})
			}
		}
	}
	if rel := mapField(card, "relatedTo"); len(rel) > 0 {
		for _, target := range sortedKeys(rel) {
			params := vcard.Params{}
			if ro := asMap(rel[target]); ro != nil {
				if rmap := mapField(ro, "relation"); len(rmap) > 0 {
					for _, rk := range sortedKeys(rmap) {
						if on, _ := rmap[rk].(bool); on {
							params.Add(vcard.ParamType, rk)
						}
					}
				}
			}
			encVC.Add(vcard.FieldRelated, &vcard.Field{Value: target, Params: params})
		}
	}

	// Preserve any unknown/extension JSContact top-level properties in JSPROP;JSPTR=...
	knownTop := map[string]struct{}{
		"@type": {}, "version": {}, "id": {}, "addressBookIds": {}, "uid": {}, "kind": {},
		"prodId": {}, "language": {}, "created": {}, "updated": {}, "name": {}, "nicknames": {},
		"organizations": {}, "titles": {}, "emails": {}, "phones": {}, "addresses": {},
		"links": {}, "onlineServices": {}, "anniversaries": {}, "notes": {}, "preferredLanguages": {},
		"speakToAs": {}, "media": {}, "calendars": {}, "schedulingAddresses": {}, "cryptoKeys": {},
		"keywords": {}, "members": {}, "relatedTo": {}, "vCardProps": {}, "vCardParams": {},
	}
	for _, k := range sortedKeys(card) {
		if _, known := knownTop[k]; known || strings.HasPrefix(k, "vCard") {
			continue
		}
		if b, err := json.Marshal(card[k]); err == nil {
			params := vcard.Params{}
			params.Set("JSPTR", "/"+escapeJSONPointerToken(k))
			encVC.Add("JSPROP", &vcard.Field{Value: string(b), Params: params})
		}
	}

	signedText, err := encodeVCardString(signedVC)
	if err != nil {
		return nil, "", "", fmt.Errorf("encode signed vcard: %w", err)
	}
	encText, err := encodeVCardString(encVC)
	if err != nil {
		return nil, "", "", fmt.Errorf("encode encrypted vcard: %w", err)
	}

	signKR, err := userKR.FirstKey()
	if err != nil {
		return nil, "", "", fmt.Errorf("unlock primary user key for contacts: %w", err)
	}

	signedCard, err := signProtonCard(signKR, signedText, proton.CardTypeSigned)
	if err != nil {
		return nil, "", "", fmt.Errorf("sign contact card: %w", err)
	}

	cards := proton.Cards{signedCard}
	if len(encVC) > 1 { // more than just VERSION
		encCard, err := signProtonCard(signKR, encText, proton.CardTypeEncrypted|proton.CardTypeSigned)
		if err != nil {
			return nil, "", "", fmt.Errorf("encrypt contact card: %w", err)
		}
		cards = append(cards, encCard)
	}

	return cards, signedText, encText, nil
}

func signProtonCard(kr *crypto.KeyRing, plainText string, cardType proton.CardType) (*proton.Card, error) {
	c := &proton.Card{Type: cardType}
	if cardType&proton.CardTypeSigned != 0 {
		sig, err := kr.SignDetached(crypto.NewPlainMessageFromString(plainText))
		if err != nil {
			return nil, err
		}
		armSig, err := sig.GetArmored()
		if err != nil {
			return nil, err
		}
		c.Signature = armSig
	}
	if cardType&proton.CardTypeEncrypted != 0 {
		enc, err := kr.Encrypt(crypto.NewPlainMessageFromString(plainText), nil)
		if err != nil {
			return nil, err
		}
		armEnc, err := enc.GetArmored()
		if err != nil {
			return nil, err
		}
		c.Data = armEnc
	} else {
		c.Data = plainText
	}
	return c, nil
}

func encodeVCardString(vc vcard.Card) (string, error) {
	var buf bytes.Buffer
	if err := vcard.NewEncoder(&buf).Encode(vc); err != nil {
		return "", err
	}
	return buf.String(), nil
}

type preservedField struct {
	key   string
	field *vcard.Field
}

func extractPreservedEmailGroups(rawSigned string) map[string][]preservedField {
	res := make(map[string][]preservedField)
	if strings.TrimSpace(rawSigned) == "" {
		return res
	}
	vc, err := parseVCardString(rawSigned)
	if err != nil {
		return res
	}
	groupToEmail := make(map[string]string)
	for _, f := range vc[vcard.FieldEmail] {
		if f.Group != "" && f.Value != "" {
			groupToEmail[f.Group] = strings.ToLower(strings.TrimSpace(f.Value))
		}
	}
	if len(groupToEmail) == 0 {
		return res
	}
	for k, fields := range vc {
		uk := strings.ToUpper(k)
		_, isPM := protonPreservedFields[uk]
		if !isPM && !strings.HasPrefix(uk, "X-PM-") && uk != vcard.FieldKey {
			continue
		}
		for _, f := range fields {
			if f.Group == "" {
				continue
			}
			if email, ok := groupToEmail[f.Group]; ok {
				res[email] = append(res[email], preservedField{key: uk, field: f})
			}
		}
	}
	return res
}

// --- RFC 8620 §5.3 JSON Pointer PatchObject applier ---

// ApplyJSONPatchObject applies an RFC 8620 PatchObject atomically to target.
func ApplyJSONPatchObject(target map[string]any, patch map[string]any) error {
	// Work on a deep clone so failures leave target unchanged.
	clonedBytes, err := json.Marshal(target)
	if err != nil {
		return err
	}
	var working map[string]any
	if err := json.Unmarshal(clonedBytes, &working); err != nil {
		return err
	}

	// Sort keys so shallower paths are validated cleanly and application order is deterministic.
	keys := sortedKeys(patch)
	for _, k := range keys {
		if err := applySinglePatch(working, k, patch[k]); err != nil {
			return err
		}
	}

	clear(target)
	maps.Copy(target, working)
	return nil
}

func applySinglePatch(root map[string]any, pointer string, val any) error {
	if pointer == "" {
		return errors.New("empty patch pointer")
	}
	parts := strings.Split(pointer, "/")
	for i := range parts {
		parts[i] = unescapeJSONPointerToken(parts[i])
	}

	cur := root
	for i := range len(parts) - 1 {
		tok := parts[i]
		next, exists := cur[tok]
		if !exists || next == nil {
			if val == nil {
				// Deleting under a non-existent ancestor is a no-op if valid.
				return nil
			}
			child := make(map[string]any)
			cur[tok] = child
			cur = child
			continue
		}
		childMap, ok := next.(map[string]any)
		if !ok {
			return fmt.Errorf("patch path %q traverses non-object at %q", pointer, tok)
		}
		cur = childMap
	}

	leaf := parts[len(parts)-1]
	if val == nil {
		delete(cur, leaf)
	} else {
		cur[leaf] = val
	}
	return nil
}

func escapeJSONPointerToken(tok string) string {
	tok = strings.ReplaceAll(tok, "~", "~0")
	tok = strings.ReplaceAll(tok, "/", "~1")
	return tok
}

func unescapeJSONPointerToken(tok string) string {
	tok = strings.ReplaceAll(tok, "~1", "/")
	tok = strings.ReplaceAll(tok, "~0", "~")
	return tok
}

// --- Helpers ---

func fieldPropID(f *vcard.Field, fallback string) string {
	if id := strings.TrimSpace(f.Params.Get("PROP-ID")); id != "" {
		return id
	}
	return fallback
}

func applyCommonParams(entry map[string]any, params vcard.Params, withContexts, withPref, withLabel bool) {
	if withContexts {
		if ctxs := typesToContexts(params.Types()); len(ctxs) > 0 {
			entry["contexts"] = ctxs
		}
	}
	if withPref {
		if ps := strings.TrimSpace(params.Get(vcard.ParamPreferred)); ps != "" {
			if n, err := strconv.Atoi(ps); err == nil && n >= 1 && n <= 100 {
				entry["pref"] = n
			}
		}
	}
	if withLabel {
		if lbl := strings.TrimSpace(params.Get("LABEL")); lbl != "" {
			entry["label"] = lbl
		}
	}
}

func buildCommonParams(obj map[string]any, propID string, withContexts, withPref, withLabel bool) vcard.Params {
	params := vcard.Params{}
	if propID != "" {
		params.Set("PROP-ID", propID)
	}
	if withContexts {
		if ctxs := mapField(obj, "contexts"); len(ctxs) > 0 {
			for _, k := range sortedKeys(ctxs) {
				if on, _ := ctxs[k].(bool); !on {
					continue
				}
				switch strings.ToLower(k) {
				case "private":
					params.Add(vcard.ParamType, "home")
				case "work":
					params.Add(vcard.ParamType, "work")
				default:
					params.Add(vcard.ParamType, k)
				}
			}
		}
	}
	if withPref {
		if pf, ok := obj["pref"].(float64); ok && pf >= 1 && pf <= 100 {
			params.Set(vcard.ParamPreferred, strconv.Itoa(int(pf)))
		}
	}
	if withLabel {
		if lbl := stringField(obj, "label"); lbl != "" {
			params.Set("LABEL", lbl)
		}
	}
	return params
}

func typesToContexts(types []string) map[string]bool {
	ctxs := make(map[string]bool)
	for _, t := range types {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "work":
			ctxs["work"] = true
		case "home", "private":
			ctxs["private"] = true
		}
	}
	return ctxs
}

func telTypesToFeatures(types []string) map[string]bool {
	feats := make(map[string]bool)
	for _, t := range types {
		if f, ok := telTypeToFeature[strings.ToLower(strings.TrimSpace(t))]; ok {
			feats[f] = true
		}
	}
	return feats
}

func groupLabelKeywords(contactLabels []string, contactEmails []proton.ContactEmail, groupNames map[string]string) map[string]bool {
	kws := make(map[string]bool)
	for _, id := range contactLabels {
		if name := strings.TrimSpace(groupNames[id]); name != "" {
			kws[name] = true
		}
	}
	for _, ce := range contactEmails {
		for _, id := range ce.LabelIDs {
			if name := strings.TrimSpace(groupNames[id]); name != "" {
				kws[name] = true
			}
		}
	}
	return kws
}

func parseStructuredName(val string) []map[string]any {
	parts := splitUnescaped(val, ';')
	var comps []map[string]any
	for i, kind := range nComponentKinds {
		if i >= len(parts) {
			break
		}
		for sub := range strings.SplitSeq(parts[i], ",") {
			sub = strings.TrimSpace(unescapeVCardText(sub))
			if sub != "" {
				comps = append(comps, map[string]any{"kind": kind, "value": sub})
			}
		}
	}
	return comps
}

func buildStructuredName(comps []any, nameObj map[string]any) (string, string) {
	buckets := make([][]string, len(nComponentKinds))
	var derivedParts []string
	for _, raw := range comps {
		co := asMap(raw)
		if co == nil {
			continue
		}
		kind := stringField(co, "kind")
		val := strings.TrimSpace(stringField(co, "value"))
		if val == "" || kind == "separator" {
			continue
		}
		if idx := slices.Index(nComponentKinds, kind); idx >= 0 {
			buckets[idx] = append(buckets[idx], escapeVCardComponent(val))
		}
	}
	// Derive full name in standard display order if FN is absent.
	for _, idx := range []int{3, 1, 2, 0, 5, 6, 4} {
		for _, v := range buckets[idx] {
			derivedParts = append(derivedParts, unescapeVCardText(v))
		}
	}
	// Trim trailing empty slots past standard 5 N components.
	lastNonEmpty := 4
	for i := len(buckets) - 1; i >= 5; i-- {
		if len(buckets[i]) > 0 {
			lastNonEmpty = i
			break
		}
	}
	hasAny := false
	out := make([]string, lastNonEmpty+1)
	for i := range lastNonEmpty + 1 {
		if len(buckets[i]) > 0 {
			hasAny = true
			out[i] = strings.Join(buckets[i], ",")
		}
	}
	if !hasAny {
		return "", stringField(nameObj, "full")
	}
	return strings.Join(out, ";"), strings.Join(derivedParts, " ")
}

func parseStructuredAddress(val string) ([]map[string]any, []string) {
	parts := splitUnescaped(val, ';')
	var comps []map[string]any
	var toks []string
	for i, kind := range adrComponentKinds {
		if i >= len(parts) {
			break
		}
		v := strings.TrimSpace(unescapeVCardText(parts[i]))
		if v != "" {
			comps = append(comps, map[string]any{"kind": kind, "value": v})
			toks = append(toks, v)
		}
	}
	return comps, toks
}

func buildStructuredAddress(comps []any) string {
	buckets := make([][]string, len(adrComponentKinds))
	for _, raw := range comps {
		co := asMap(raw)
		if co == nil {
			continue
		}
		kind := stringField(co, "kind")
		val := strings.TrimSpace(stringField(co, "value"))
		if val == "" || kind == "separator" {
			continue
		}
		idx := slices.Index(adrComponentKinds, kind)
		if idx < 0 {
			// Fold RFC 9554 street-level kinds into street slot (index 2).
			switch kind {
			case "number", "building", "block", "landmark", "direction":
				idx = 2
			case "room", "floor":
				idx = 1
			case "district", "subdistrict":
				idx = 3
			}
		}
		if idx >= 0 {
			buckets[idx] = append(buckets[idx], escapeVCardComponent(val))
		}
	}
	out := make([]string, len(adrComponentKinds))
	for i := range out {
		out[i] = strings.Join(buckets[i], " ")
	}
	return strings.Join(out, ";")
}

func parseVCardTimestamp(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for _, layout := range []string{
		time.RFC3339,
		"20060102T150405Z",
		"20060102T150405-0700",
		"20060102T150405",
		"2006-01-02T15:04:05Z",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return ""
}

func parseVCardAnniversaryDate(s string) map[string]any {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	// Strip time portion if present.
	if datePart, _, hasT := strings.Cut(s, "T"); hasT {
		s = datePart
	}
	out := map[string]any{"@type": "PartialDate"}
	// Formats: YYYY-MM-DD, YYYYMMDD, --MM-DD, --MMDD, YYYY
	if after, ok := strings.CutPrefix(s, "--"); ok {
		clean := strings.ReplaceAll(after, "-", "")
		if len(clean) == 4 {
			if m, err := strconv.Atoi(clean[:2]); err == nil && m >= 1 && m <= 12 {
				out["month"] = m
			}
			if d, err := strconv.Atoi(clean[2:]); err == nil && d >= 1 && d <= 31 {
				out["day"] = d
			}
		}
		if len(out) > 1 {
			return out
		}
		return nil
	}
	clean := strings.ReplaceAll(s, "-", "")
	if len(clean) >= 4 {
		if y, err := strconv.Atoi(clean[:4]); err == nil && y > 0 {
			out["year"] = y
		}
	}
	if len(clean) >= 6 {
		if m, err := strconv.Atoi(clean[4:6]); err == nil && m >= 1 && m <= 12 {
			out["month"] = m
		}
	}
	if len(clean) >= 8 {
		if d, err := strconv.Atoi(clean[6:8]); err == nil && d >= 1 && d <= 31 {
			out["day"] = d
		}
	}
	if len(out) > 1 {
		return out
	}
	return nil
}

func formatVCardAnniversaryDate(raw any) string {
	switch v := raw.(type) {
	case string:
		return strings.TrimSpace(v)
	case map[string]any:
		y, hasY := intField(v, "year")
		m, hasM := intField(v, "month")
		d, hasD := intField(v, "day")
		switch {
		case hasY && hasM && hasD:
			return fmt.Sprintf("%04d%02d%02d", y, m, d)
		case hasM && hasD:
			return fmt.Sprintf("--%02d%02d", m, d)
		case hasY:
			return fmt.Sprintf("%04d", y)
		}
	}
	return ""
}

func decodeInlineMedia(val string, params vcard.Params) ([]byte, string, bool) {
	if strings.HasPrefix(strings.ToLower(val), "data:") {
		rest := val[5:]
		meta, payload, ok := strings.Cut(rest, ",")
		if !ok {
			return nil, "", false
		}
		if !strings.Contains(strings.ToLower(meta), ";base64") {
			return nil, "", false
		}
		mt, _, _ := strings.Cut(meta, ";")
		mt = cmp.Or(strings.TrimSpace(mt), "image/jpeg")
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(payload))
		if err != nil {
			return nil, "", false
		}
		return raw, mt, true
	}

	enc := strings.ToUpper(params.Get("ENCODING"))
	if enc == "B" || enc == "BASE64" {
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(val))
		if err != nil {
			return nil, "", false
		}
		mt := strings.TrimSpace(params.Get(vcard.ParamMediaType))
		if mt == "" {
			for _, t := range params.Types() {
				lt := strings.ToLower(t)
				switch lt {
				case "jpeg", "jpg":
					mt = "image/jpeg"
				case "png":
					mt = "image/png"
				case "gif":
					mt = "image/gif"
				case "webp":
					mt = "image/webp"
				}
			}
		}
		mt = cmp.Or(mt, "image/jpeg")
		return raw, mt, true
	}

	return nil, "", false
}

func hasURIScheme(s string) bool {
	scheme, _, ok := strings.Cut(s, ":")
	if !ok || scheme == "" {
		return false
	}
	for i := range len(scheme) {
		c := scheme[i]
		if i == 0 && !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}

func splitUnescaped(s string, sep byte) []string {
	var parts []string
	var cur strings.Builder
	escaped := false
	for i := range len(s) {
		ch := s[i]
		if escaped {
			cur.WriteByte('\\')
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == sep {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if escaped {
		cur.WriteByte('\\')
	}
	parts = append(parts, cur.String())
	return parts
}

func escapeVCardComponent(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `;`, `\;`)
	s = strings.ReplaceAll(s, `,`, `\,`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func unescapeVCardText(s string) string {
	var out strings.Builder
	escaped := false
	for i := range len(s) {
		ch := s[i]
		if escaped {
			switch ch {
			case 'n', 'N':
				out.WriteByte('\n')
			default:
				out.WriteByte(ch)
			}
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		out.WriteByte(ch)
	}
	if escaped {
		out.WriteByte('\\')
	}
	return out.String()
}

func cloneVCardParams(p vcard.Params) vcard.Params {
	if p == nil {
		return nil
	}
	out := make(vcard.Params, len(p))
	for k, v := range p {
		out[k] = slices.Clone(v)
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func mapField(m map[string]any, key string) map[string]any {
	return asMap(m[key])
}

func stringField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func intField(m map[string]any, key string) (int, bool) {
	switch v := m[key].(type) {
	case float64:
		return int(v), true
	case int:
		return v, true
	case int64:
		return int(v), true
	default:
		return 0, false
	}
}
