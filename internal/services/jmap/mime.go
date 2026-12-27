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
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ProtonMail/gluon/rfc822"
	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/gopenpgp/v2/crypto"
	"github.com/ProtonMail/proton-bridge/v3/internal/services/jmap/store"
	"golang.org/x/net/html"
	"golang.org/x/text/encoding/ianaindex"
)

// EmailHeader is an RFC 8621 §4.1.2 EmailHeader object.
type EmailHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// BodyPart is an RFC 8621 §4.1.4 EmailBodyPart object.
type BodyPart struct {
	PartID      string        `json:"partId,omitempty"`
	BlobID      string        `json:"blobId,omitempty"`
	Size        int64         `json:"size"`
	Headers     []EmailHeader `json:"headers,omitempty"`
	Name        *string       `json:"name"`
	Type        string        `json:"type"`
	Charset     string        `json:"charset,omitempty"`
	Disposition *string       `json:"disposition"`
	CID         *string       `json:"cid"`
	Language    []string      `json:"language,omitempty"`
	Location    string        `json:"location,omitempty"`
	SubParts    []BodyPart    `json:"subParts,omitempty"`
}

// BodyValue is an RFC 8621 §4.1.4 EmailBodyValue object.
type BodyValue struct {
	Value             string `json:"value"`
	IsEncodingProblem bool   `json:"isEncodingProblem"`
	IsTruncated       bool   `json:"isTruncated"`
}

// StoredBodyStructure is persisted in emails.body_structure_json.
type StoredBodyStructure struct {
	BodyStructure BodyPart          `json:"bodyStructure"`
	TextBody      []BodyPart        `json:"textBody"`
	HTMLBody      []BodyPart        `json:"htmlBody"`
	Attachments   []BodyPart        `json:"attachments"`
	PartValues    map[string]string `json:"partValues,omitempty"`
}

var (
	wordDecoder = &mime.WordDecoder{
		CharsetReader: func(charset string, input io.Reader) (io.Reader, error) {
			enc, err := ianaindex.MIME.Encoding(charset)
			if err != nil || enc == nil {
				return input, nil
			}
			return enc.NewDecoder().Reader(input), nil
		},
	}
	urlRegex = regexp.MustCompile(`<([^>]+)>`)
)

func extractThreadingHeadersFromParsed(parsedHeaders []EmailHeader) (extID string, inReplyTo, references []string) {
	if mids := extractMessageIDs(headerFirstRaw(parsedHeaders, "Message-ID")); len(mids) > 0 {
		extID = mids[0]
	}
	inReplyTo = extractMessageIDs(headerFirstRaw(parsedHeaders, "In-Reply-To"))
	references = extractMessageIDs(headerFirstRaw(parsedHeaders, "References"))
	return extID, inReplyTo, references
}

func extractThreadingHeadersFromRaw(raw string) (extID string, inReplyTo, references []string) {
	if strings.TrimSpace(raw) == "" {
		return "", nil, nil
	}
	return extractThreadingHeadersFromParsed(parseRawHeaders(raw))
}

func extractThreadingHeaders(msg proton.Message) (extID string, inReplyTo, references []string) {
	hdrExtID, inReplyTo, references := extractThreadingHeadersFromRaw(msg.Header)
	extID = cmp.Or(strings.Trim(strings.TrimSpace(msg.ExternalID), "<>"), hdrExtID)
	return extID, inReplyTo, references
}

// HydrateProtonMessage decrypts a Proton Message body (without downloading attachments),
// extracts RFC 5322 headers, builds JMAP body structure, preview, and FTS5 searchable text.
func HydrateProtonMessage(msg proton.Message, addrKR *crypto.KeyRing) (store.HydratedBody, error) {
	var decrypted []byte
	if msg.Body != "" {
		var err error
		decrypted, err = msg.Decrypt(addrKR)
		if err != nil {
			return store.HydratedBody{}, fmt.Errorf("decrypt message %s: %w", msg.ID, err)
		}
	}

	rawHeaders := msg.Header
	if strings.TrimSpace(rawHeaders) == "" {
		rawHeaders = synthesizeHeaders(msg)
	}

	parsedHeaders := parseRawHeaders(rawHeaders)
	hdrExtID, inReplyTo, references := extractThreadingHeadersFromParsed(parsedHeaders)
	extID := cmp.Or(strings.Trim(strings.TrimSpace(msg.ExternalID), "<>"), hdrExtID)

	sentAt := msg.Time
	if dateRaw := headerFirstRaw(parsedHeaders, "Date"); dateRaw != "" {
		if t, err := parseMailDate(dateRaw); err == nil {
			sentAt = t.Unix()
		}
	}

	var (
		structData StoredBodyStructure
		plainParts []string
		htmlParts  []string
	)

	if strings.EqualFold(string(msg.MIMEType), string(rfc822.MultipartMixed)) {
		structData, plainParts, htmlParts = parseMIMEMessage(msg.ID, decrypted)
		// If outer MIME body also has separate Proton attachment objects (rare), append them.
		for _, att := range msg.Attachments {
			structData.Attachments = append(structData.Attachments, protonAttachmentToBodyPart(msg.ID, att))
		}
	} else {
		mediaType := strings.ToLower(strings.TrimSpace(string(msg.MIMEType)))
		if mediaType == "" {
			mediaType = "text/plain"
		}
		textStr := string(decrypted)
		bodyPart := BodyPart{
			PartID:  "1",
			BlobID:  fmt.Sprintf("p:%s:1", msg.ID),
			Size:    int64(len(decrypted)),
			Type:    mediaType,
			Charset: "utf-8",
			Headers: []EmailHeader{
				{Name: "Content-Type", Value: " " + mediaType + "; charset=utf-8"},
			},
		}
		structData.PartValues = map[string]string{"1": textStr}

		if mediaType == "text/html" {
			htmlParts = append(htmlParts, textStr)
			structData.HTMLBody = []BodyPart{bodyPart}
			// Synthesize a text/plain alternative only for FTS/preview; keep htmlBody accurate.
		} else {
			plainParts = append(plainParts, textStr)
			structData.TextBody = []BodyPart{bodyPart}
		}

		for _, att := range msg.Attachments {
			structData.Attachments = append(structData.Attachments, protonAttachmentToBodyPart(msg.ID, att))
		}

		if len(structData.Attachments) == 0 {
			structData.BodyStructure = bodyPart
		} else {
			sub := make([]BodyPart, 0, 1+len(structData.Attachments))
			sub = append(sub, bodyPart)
			sub = append(sub, structData.Attachments...)
			structData.BodyStructure = BodyPart{
				Type:     "multipart/mixed",
				SubParts: sub,
			}
		}
	}

	bodyPlain := strings.Join(plainParts, "\n")
	bodyHTML := strings.Join(htmlParts, "\n")

	var searchText string
	if bodyPlain != "" {
		searchText = bodyPlain
	}
	if bodyHTML != "" {
		stripped := stripHTMLText(bodyHTML)
		if searchText == "" {
			searchText = stripped
		} else if stripped != "" && stripped != searchText {
			searchText += "\n" + stripped
		}
	}

	preview := makePreview(bodyPlain, bodyHTML)

	hasAtt := false
	for _, att := range structData.Attachments {
		isInline := att.Disposition != nil && strings.EqualFold(*att.Disposition, "inline") && att.CID != nil && *att.CID != ""
		if !isInline {
			hasAtt = true
			break
		}
	}

	structJSON, err := json.Marshal(structData)
	if err != nil {
		return store.HydratedBody{}, err
	}

	return store.HydratedBody{
		ExternalID:    extID,
		SentAt:        sentAt,
		Preview:       preview,
		InReplyTo:     inReplyTo,
		References:    references,
		RawHeaders:    rawHeaders,
		BodyStructure: structJSON,
		BodyPlain:     bodyPlain,
		BodyHTML:      bodyHTML,
		BodyText:      searchText,
		HasAttachment: hasAtt,
	}, nil
}

func protonAttachmentToBodyPart(msgID string, att proton.Attachment) BodyPart {
	mediaType, params, err := mime.ParseMediaType(string(att.MIMEType))
	if err != nil || mediaType == "" {
		mediaType = strings.ToLower(strings.TrimSpace(string(att.MIMEType)))
		if mediaType == "" {
			mediaType = "application/octet-stream"
		}
	} else {
		mediaType = strings.ToLower(mediaType)
	}

	var namePtr *string
	if att.Name != "" {
		namePtr = new(att.Name)
	}

	disp := strings.ToLower(strings.TrimSpace(string(att.Disposition)))
	var dispPtr *string
	if disp != "" {
		dispPtr = new(disp)
	}

	var cidPtr *string
	for k, vals := range att.Headers.Values {
		if strings.EqualFold(k, "Content-ID") && len(vals) > 0 {
			if cid := strings.Trim(strings.TrimSpace(vals[0]), "<>"); cid != "" {
				cidPtr = new(cid)
				break
			}
		}
	}

	ctHeader := string(att.MIMEType)
	if ctHeader == "" {
		ctHeader = mediaType
	}

	headers := []EmailHeader{
		{Name: "Content-Type", Value: " " + ctHeader},
	}
	if disp != "" {
		headers = append(headers, EmailHeader{Name: "Content-Disposition", Value: " " + disp})
	}
	if cidPtr != nil {
		headers = append(headers, EmailHeader{Name: "Content-ID", Value: " <" + *cidPtr + ">"})
	}

	return BodyPart{
		PartID:      "att:" + att.ID,
		BlobID:      fmt.Sprintf("a:%s:%s", msgID, att.ID),
		Size:        att.Size,
		Headers:     headers,
		Name:        namePtr,
		Type:        mediaType,
		Charset:     params["charset"],
		Disposition: dispPtr,
		CID:         cidPtr,
	}
}

func parseMIMEMessage(msgID string, raw []byte) (StoredBodyStructure, []string, []string) {
	res := StoredBodyStructure{
		PartValues: make(map[string]string),
	}
	var plainParts, htmlParts []string

	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		// Fall back to treating raw bytes as plain text.
		text := string(raw)
		bp := BodyPart{
			PartID:  "1",
			BlobID:  fmt.Sprintf("p:%s:1", msgID),
			Size:    int64(len(raw)),
			Type:    "text/plain",
			Charset: "utf-8",
			Headers: []EmailHeader{{Name: "Content-Type", Value: " text/plain; charset=utf-8"}},
		}
		res.BodyStructure = bp
		res.TextBody = []BodyPart{bp}
		res.PartValues["1"] = text
		return res, []string{text}, nil
	}

	// Preserve raw headers of the root MIME entity.
	rootHeaderRaw := extractMIMEHeaderBlock(raw)
	rootPart := walkMIMEPart(msgID, "1", textproto.MIMEHeader(m.Header), rootHeaderRaw, m.Body, &res, &plainParts, &htmlParts)
	res.BodyStructure = rootPart
	return res, plainParts, htmlParts
}

func walkMIMEPart(
	msgID, partID string,
	hdr textproto.MIMEHeader,
	rawHeaderBlock string,
	body io.Reader,
	out *StoredBodyStructure,
	plainParts, htmlParts *[]string,
) BodyPart {
	ctRaw := hdr.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(ctRaw)
	if err != nil || mediaType == "" {
		mediaType = "text/plain"
		params = map[string]string{"charset": "utf-8"}
	} else {
		mediaType = strings.ToLower(mediaType)
	}

	headers := parseRawHeaders(rawHeaderBlock)
	if len(headers) == 0 && ctRaw != "" {
		headers = []EmailHeader{{Name: "Content-Type", Value: " " + ctRaw}}
	}

	if strings.HasPrefix(mediaType, "multipart/") && params["boundary"] != "" {
		mr := multipart.NewReader(body, params["boundary"])
		var subParts []BodyPart
		idx := 1
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			childID := fmt.Sprintf("%s.%d", partID, idx)
			idx++
			var rawHdr strings.Builder
			for k, vals := range part.Header {
				for _, v := range vals {
					rawHdr.WriteString(k)
					rawHdr.WriteString(": ")
					rawHdr.WriteString(v)
					rawHdr.WriteString("\r\n")
				}
			}
			sub := walkMIMEPart(msgID, childID, part.Header, rawHdr.String(), part, out, plainParts, htmlParts)
			subParts = append(subParts, sub)
			_ = part.Close()
		}
		return BodyPart{
			Type:     mediaType,
			Headers:  headers,
			SubParts: subParts,
		}
	}

	rawBytes, _ := io.ReadAll(body)
	decoded := decodeTransferEncoding(rawBytes, hdr.Get("Content-Transfer-Encoding"))

	dispType, dispParams, _ := mime.ParseMediaType(hdr.Get("Content-Disposition"))
	dispType = strings.ToLower(strings.TrimSpace(dispType))
	var dispPtr *string
	if dispType != "" {
		dispPtr = new(dispType)
	}

	filename := dispParams["filename"]
	if filename == "" {
		filename = params["name"]
	}
	if filename != "" {
		if decName, err := wordDecoder.DecodeHeader(filename); err == nil {
			filename = decName
		}
	}
	var namePtr *string
	if filename != "" {
		namePtr = new(filename)
	}

	var cidPtr *string
	if cid := strings.Trim(strings.TrimSpace(hdr.Get("Content-ID")), "<>"); cid != "" {
		cidPtr = new(cid)
	}

	bp := BodyPart{
		PartID:      partID,
		BlobID:      fmt.Sprintf("p:%s:%s", msgID, partID),
		Size:        int64(len(decoded)),
		Headers:     headers,
		Name:        namePtr,
		Type:        mediaType,
		Charset:     params["charset"],
		Disposition: dispPtr,
		CID:         cidPtr,
	}

	isAttachment := dispType == "attachment" || (filename != "" && mediaType != "text/plain" && mediaType != "text/html")
	if !isAttachment && (mediaType == "text/plain" || mediaType == "text/html") {
		text := decodeCharset(decoded, params["charset"])
		if len(text) <= 1024*1024 {
			out.PartValues[partID] = text
		}
		if mediaType == "text/html" {
			out.HTMLBody = append(out.HTMLBody, bp)
			*htmlParts = append(*htmlParts, text)
		} else {
			out.TextBody = append(out.TextBody, bp)
			*plainParts = append(*plainParts, text)
		}
	} else {
		out.Attachments = append(out.Attachments, bp)
	}

	return bp
}

// ExtractMIMEPart extracts the decoded bytes and content-type of partID from a decrypted multipart message.
func ExtractMIMEPart(raw []byte, targetPartID string) ([]byte, string, bool) {
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		if targetPartID == "1" {
			return raw, "text/plain", true
		}
		return nil, "", false
	}
	return findMIMEPart("1", textproto.MIMEHeader(m.Header), m.Body, targetPartID)
}

func findMIMEPart(partID string, hdr textproto.MIMEHeader, body io.Reader, target string) ([]byte, string, bool) {
	ctRaw := hdr.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(ctRaw)
	if err != nil || mediaType == "" {
		mediaType = "text/plain"
	} else {
		mediaType = strings.ToLower(mediaType)
	}

	if strings.HasPrefix(mediaType, "multipart/") && params["boundary"] != "" {
		mr := multipart.NewReader(body, params["boundary"])
		idx := 1
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			childID := fmt.Sprintf("%s.%d", partID, idx)
			idx++
			data, ct, ok := findMIMEPart(childID, part.Header, part, target)
			_ = part.Close()
			if ok {
				return data, ct, true
			}
		}
		return nil, "", false
	}

	if partID != target {
		_, _ = io.Copy(io.Discard, body)
		return nil, "", false
	}

	rawBytes, _ := io.ReadAll(body)
	return decodeTransferEncoding(rawBytes, hdr.Get("Content-Transfer-Encoding")), mediaType, true
}

func decodeTransferEncoding(data []byte, enc string) []byte {
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "base64":
		cleaned := bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, data)
		if out, err := base64.StdEncoding.DecodeString(string(cleaned)); err == nil {
			return out
		}
		if out, err := base64.RawStdEncoding.DecodeString(string(cleaned)); err == nil {
			return out
		}
	case "quoted-printable":
		if out, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(data))); err == nil {
			return out
		}
	}
	return data
}

func decodeCharset(data []byte, charset string) string {
	charset = strings.TrimSpace(charset)
	if charset == "" || strings.EqualFold(charset, "utf-8") || strings.EqualFold(charset, "us-ascii") {
		return string(data)
	}
	enc, err := ianaindex.MIME.Encoding(charset)
	if err != nil || enc == nil {
		return string(data)
	}
	out, err := enc.NewDecoder().Bytes(data)
	if err != nil {
		return string(data)
	}
	return string(out)
}

func extractMIMEHeaderBlock(raw []byte) string {
	if idx := bytes.Index(raw, []byte("\r\n\r\n")); idx >= 0 {
		return string(raw[:idx])
	}
	if idx := bytes.Index(raw, []byte("\n\n")); idx >= 0 {
		return string(raw[:idx])
	}
	return ""
}

// parseRawHeaders parses an RFC 5322 header block preserving header order and folded raw values
// (each Value begins immediately after ':', matching RFC 8621 §4.1.2).
func parseRawHeaders(raw string) []EmailHeader {
	if raw == "" {
		return nil
	}
	normalized := strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(normalized, "\n")

	var headers []EmailHeader
	for _, line := range lines {
		if line == "" {
			break
		}
		if (line[0] == ' ' || line[0] == '\t') && len(headers) > 0 {
			headers[len(headers)-1].Value += "\r\n" + line
			continue
		}
		name, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		headers = append(headers, EmailHeader{
			Name:  strings.TrimSpace(name),
			Value: val,
		})
	}
	return headers
}

func headerFirstRaw(headers []EmailHeader, name string) string {
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			return h.Value
		}
	}
	return ""
}

// ProjectHeader evaluates an RFC 8621 §4.1.3 header property spec:
// "header:<name>[:asRaw|:asText|:asAddresses|:asGroupedAddresses|:asMessageIds|:asDate|:asURLs][:all]".
func ProjectHeader(headers []EmailHeader, prop string) (any, bool) {
	rest, ok := strings.CutPrefix(prop, "header:")
	if !ok {
		return nil, false
	}

	parts := strings.Split(rest, ":")
	name := parts[0]
	form := "asRaw"
	all := false

	for _, modifier := range parts[1:] {
		switch modifier {
		case "all":
			all = true
		case "asRaw", "asText", "asAddresses", "asGroupedAddresses", "asMessageIds", "asDate", "asURLs":
			form = modifier
		}
	}

	var matched []string
	for _, h := range headers {
		if strings.EqualFold(h.Name, name) {
			matched = append(matched, h.Value)
		}
	}

	if all {
		if len(matched) == 0 {
			return []any{}, true
		}
		out := make([]any, 0, len(matched))
		for _, rawVal := range matched {
			out = append(out, convertHeaderForm(rawVal, form))
		}
		return out, true
	}

	if len(matched) == 0 {
		return nil, true
	}
	// RFC 8621 §4.1.3: without :all, return the last occurrence in the header block.
	return convertHeaderForm(matched[len(matched)-1], form), true
}

func convertHeaderForm(rawVal, form string) any {
	unfolded := unfoldHeader(rawVal)
	switch form {
	case "asRaw":
		return rawVal
	case "asText":
		dec, err := wordDecoder.DecodeHeader(strings.TrimSpace(unfolded))
		if err != nil {
			return strings.TrimSpace(unfolded)
		}
		return dec
	case "asMessageIds":
		mids := extractMessageIDs(unfolded)
		if len(mids) == 0 {
			return nil
		}
		return mids
	case "asAddresses":
		addrs, err := mail.ParseAddressList(strings.TrimSpace(unfolded))
		if err != nil || len(addrs) == 0 {
			return nil
		}
		out := make([]store.EmailAddress, 0, len(addrs))
		for _, a := range addrs {
			out = append(out, store.EmailAddress{Name: a.Name, Email: a.Address})
		}
		return out
	case "asGroupedAddresses":
		addrs, err := mail.ParseAddressList(strings.TrimSpace(unfolded))
		if err != nil || len(addrs) == 0 {
			return nil
		}
		group := make([]store.EmailAddress, 0, len(addrs))
		for _, a := range addrs {
			group = append(group, store.EmailAddress{Name: a.Name, Email: a.Address})
		}
		return []map[string]any{{"name": nil, "addresses": group}}
	case "asDate":
		t, err := parseMailDate(unfolded)
		if err != nil {
			return nil
		}
		return t.UTC().Format(time.RFC3339)
	case "asURLs":
		matches := urlRegex.FindAllStringSubmatch(unfolded, -1)
		if len(matches) == 0 {
			return nil
		}
		urls := make([]string, 0, len(matches))
		for _, m := range matches {
			urls = append(urls, strings.TrimSpace(m[1]))
		}
		return urls
	default:
		return rawVal
	}
}

func unfoldHeader(val string) string {
	val = strings.ReplaceAll(val, "\r\n", "\n")
	val = strings.ReplaceAll(val, "\n\t", " ")
	val = strings.ReplaceAll(val, "\n ", " ")
	return strings.ReplaceAll(val, "\n", " ")
}

func extractMessageIDs(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	matches := urlRegex.FindAllStringSubmatch(raw, -1)
	if len(matches) == 0 {
		trimmed := strings.Trim(strings.TrimSpace(raw), "<>")
		if trimmed != "" {
			return []string{trimmed}
		}
		return nil
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if id := strings.TrimSpace(m[1]); id != "" {
			out = append(out, id)
		}
	}
	return out
}

func parseMailDate(raw string) (time.Time, error) {
	s := strings.TrimSpace(unfoldHeader(raw))
	if t, err := mail.ParseDate(s); err == nil {
		return t, nil
	}
	for _, layout := range []string{
		time.RFC1123Z,
		time.RFC1123,
		time.RFC822Z,
		time.RFC822,
		time.RFC3339,
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unparseable mail date %q", s)
}

func synthesizeHeaders(msg proton.Message) string {
	var b strings.Builder
	if msg.Sender != nil {
		b.WriteString("From: ")
		b.WriteString(msg.Sender.String())
		b.WriteString("\r\n")
	}
	if len(msg.ToList) > 0 {
		b.WriteString("To: ")
		for i, a := range msg.ToList {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(a.String())
		}
		b.WriteString("\r\n")
	}
	if msg.Subject != "" {
		b.WriteString("Subject: ")
		b.WriteString(msg.Subject)
		b.WriteString("\r\n")
	}
	if msg.ExternalID != "" {
		b.WriteString("Message-ID: <")
		b.WriteString(strings.Trim(msg.ExternalID, "<>"))
		b.WriteString(">\r\n")
	}
	if msg.Time > 0 {
		b.WriteString("Date: ")
		b.WriteString(time.Unix(msg.Time, 0).UTC().Format(time.RFC1123Z))
		b.WriteString("\r\n")
	}
	return b.String()
}

func stripHTMLText(htmlBody string) string {
	z := html.NewTokenizer(strings.NewReader(htmlBody))
	var b strings.Builder
	skipDepth := 0

	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			return collapseWhitespace(b.String())
		case html.StartTagToken:
			tn, _ := z.TagName()
			tag := strings.ToLower(string(tn))
			if tag == "style" || tag == "script" || tag == "head" {
				skipDepth++
			} else if isBlockTag(tag) {
				b.WriteByte(' ')
			}
		case html.EndTagToken:
			tn, _ := z.TagName()
			tag := strings.ToLower(string(tn))
			if (tag == "style" || tag == "script" || tag == "head") && skipDepth > 0 {
				skipDepth--
			} else if isBlockTag(tag) {
				b.WriteByte(' ')
			}
		case html.TextToken:
			if skipDepth == 0 {
				b.Write(z.Text())
			}
		}
	}
}

func isBlockTag(tag string) bool {
	switch tag {
	case "p", "div", "br", "tr", "td", "th", "li", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "hr":
		return true
	}
	return false
}

func collapseWhitespace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func makePreview(plain, htmlBody string) string {
	src := strings.TrimSpace(plain)
	if src == "" && htmlBody != "" {
		src = stripHTMLText(htmlBody)
	}
	src = collapseWhitespace(src)
	if utf8.RuneCountInString(src) <= 256 {
		return src
	}
	runes := []rune(src)
	return string(runes[:256])
}

// projectBodyPart filters a BodyPart down to requested bodyProperties (including header:*).
func projectBodyPart(bp BodyPart, bodyProps []string) map[string]any {
	if len(bodyProps) == 0 {
		// Default RFC 8621 §4.1.4 bodyProperties.
		bodyProps = []string{
			"partId", "blobId", "size", "name", "type", "charset",
			"disposition", "cid", "language", "location", "subParts",
		}
	}

	out := make(map[string]any, len(bodyProps))
	for _, prop := range bodyProps {
		switch prop {
		case "partId":
			if bp.PartID != "" {
				out["partId"] = bp.PartID
			} else {
				out["partId"] = nil
			}
		case "blobId":
			if bp.BlobID != "" {
				out["blobId"] = bp.BlobID
			} else {
				out["blobId"] = nil
			}
		case "size":
			out["size"] = bp.Size
		case "headers":
			if bp.Headers == nil {
				out["headers"] = []EmailHeader{}
			} else {
				out["headers"] = bp.Headers
			}
		case "name":
			out["name"] = bp.Name
		case "type":
			out["type"] = bp.Type
		case "charset":
			if bp.Charset != "" {
				out["charset"] = bp.Charset
			} else {
				out["charset"] = nil
			}
		case "disposition":
			out["disposition"] = bp.Disposition
		case "cid":
			out["cid"] = bp.CID
		case "language":
			out["language"] = bp.Language
		case "location":
			if bp.Location != "" {
				out["location"] = bp.Location
			} else {
				out["location"] = nil
			}
		case "subParts":
			if len(bp.SubParts) == 0 {
				out["subParts"] = nil
			} else {
				subs := make([]map[string]any, 0, len(bp.SubParts))
				for _, sub := range bp.SubParts {
					subs = append(subs, projectBodyPart(sub, bodyProps))
				}
				out["subParts"] = subs
			}
		default:
			if strings.HasPrefix(prop, "header:") {
				if val, ok := ProjectHeader(bp.Headers, prop); ok {
					out[prop] = val
				}
			}
		}
	}
	return out
}
