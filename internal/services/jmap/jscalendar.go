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
	"crypto/sha1" //nolint:gosec // RFC 9562 UUIDv5 & Proton X-PM-TOKEN require SHA-1
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/proton-bridge/v3/internal/services/jmap/store"
)

const jsCalendarVersion = "2.0"

// Standard JSCalendar-iCalendar mapping UUIDv5 namespace (draft-ietf-calext-jscalendar-icalendar §2.1.4).
var jscalUUID5Namespace = [16]byte{
	0x7f, 0x1e, 0x19, 0x65, 0xae, 0x73, 0x44, 0x54,
	0xb0, 0x88, 0x23, 0x2c, 0x90, 0x73, 0x0c, 0xe2,
}

func jscalUUID5(name string) string {
	h := sha1.New() //nolint:gosec // UUIDv5 specification
	h.Write(jscalUUID5Namespace[:])
	h.Write([]byte(name))
	sum := h.Sum(nil)
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func protonAttendeeToken(uid, email string) string {
	canonical := canonicalizeAttendeeEmail(email)
	sum := sha1.Sum([]byte(uid + canonical)) //nolint:gosec // Proton X-PM-TOKEN protocol spec
	return hex.EncodeToString(sum[:])
}

func canonicalizeAttendeeEmail(email string) string {
	email = strings.TrimSpace(strings.ToLower(email))
	if after, ok := strings.CutPrefix(email, "mailto:"); ok {
		email = strings.TrimSpace(after)
	}
	return email
}

// --- Lightweight RFC 5545 iCalendar VEVENT line parser & serializer ---

type icalProp struct {
	Name   string
	Params map[string][]string
	Value  string
}

func (p icalProp) Param(name string) string {
	vals := p.Params[strings.ToUpper(name)]
	if len(vals) == 0 {
		return ""
	}
	return vals[0]
}

// parseVEventProps extracts all VEVENT properties (ignoring nested VALARM blocks) from one or more
// iCalendar VCALENDAR/VEVENT text snippets.
func parseVEventProps(snippets ...string) []icalProp {
	var props []icalProp
	for _, raw := range snippets {
		unfolded := unfoldICalLines(raw)
		inVEvent := false
		depth := 0
		for _, line := range unfolded {
			if line == "" {
				continue
			}
			upper := strings.ToUpper(line)
			switch {
			case upper == "BEGIN:VEVENT":
				inVEvent = true
				depth = 0
				continue
			case upper == "END:VEVENT":
				inVEvent = false
				continue
			case strings.HasPrefix(upper, "BEGIN:"):
				if inVEvent {
					depth++
				}
				continue
			case strings.HasPrefix(upper, "END:"):
				if inVEvent && depth > 0 {
					depth--
				}
				continue
			}
			// If snippet has no BEGIN:VEVENT wrapper, accept top-level lines; otherwise only VEVENT body (depth == 0).
			if inVEvent && depth > 0 {
				continue
			}
			p, ok := parseICalLine(line)
			if !ok {
				continue
			}
			switch p.Name {
			case "VERSION", "PRODID", "CALSCALE", "METHOD":
				if !inVEvent {
					continue
				}
			}
			props = append(props, p)
		}
	}
	return props
}

func unfoldICalLines(raw string) []string {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	raw = strings.ReplaceAll(raw, "\r", "\n")
	lines := strings.Split(raw, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') && len(out) > 0 {
			out[len(out)-1] += line[1:]
		} else {
			out = append(out, line)
		}
	}
	return out
}

func parseICalLine(line string) (icalProp, bool) {
	// Find first ':' outside double quotes.
	colonIdx := -1
	inQuotes := false
	for i := range len(line) {
		switch line[i] {
		case '"':
			inQuotes = !inQuotes
		case ':':
			if !inQuotes {
				colonIdx = i
			}
		}
		if colonIdx >= 0 {
			break
		}
	}
	if colonIdx <= 0 {
		return icalProp{}, false
	}

	left := line[:colonIdx]
	val := line[colonIdx+1:]

	// Split left by ';' outside quotes.
	parts := splitOutsideQuotes(left, ';')
	name := strings.ToUpper(strings.TrimSpace(parts[0]))
	if name == "" {
		return icalProp{}, false
	}

	params := make(map[string][]string)
	for _, seg := range parts[1:] {
		k, v, ok := strings.Cut(seg, "=")
		if !ok {
			continue
		}
		pk := strings.ToUpper(strings.TrimSpace(k))
		for pv := range strings.SplitSeq(v, ",") {
			pv = strings.Trim(strings.TrimSpace(pv), `"`)
			params[pk] = append(params[pk], pv)
		}
	}

	return icalProp{Name: name, Params: params, Value: val}, true
}

func splitOutsideQuotes(s string, sep byte) []string {
	var out []string
	start := 0
	inQuotes := false
	for i := range len(s) {
		switch s[i] {
		case '"':
			inQuotes = !inQuotes
		case sep:
			if !inQuotes {
				out = append(out, s[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, s[start:])
	return out
}

func unescapeICalText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	escaped := false
	for i := range len(s) {
		ch := s[i]
		if escaped {
			switch ch {
			case 'n', 'N':
				b.WriteByte('\n')
			case '\\', ',', ';':
				b.WriteByte(ch)
			default:
				b.WriteByte('\\')
				b.WriteByte(ch)
			}
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		b.WriteByte(ch)
	}
	if escaped {
		b.WriteByte('\\')
	}
	return b.String()
}

func escapeICalText(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `;`, `\;`)
	s = strings.ReplaceAll(s, `,`, `\,`)
	s = strings.ReplaceAll(s, "\r\n", `\n`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func formatICalParamValue(v string) string {
	if strings.ContainsAny(v, ":;, ") {
		return `"` + strings.ReplaceAll(v, `"`, `'`) + `"`
	}
	return v
}

func wrapProtonVEvent(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\n")
	for _, l := range lines {
		b.WriteString(l)
		b.WriteString("\r\n")
	}
	b.WriteString("END:VEVENT\r\nEND:VCALENDAR")
	return b.String()
}

// --- Proton CalendarEvent -> JSCalendar 2.0 ---

// DecodeProtonCalendarEvent converts a Proton CalendarEvent and its decrypted iCalendar snippets
// into a JSCalendar 2.0 store.CalendarEventRecord.
func DecodeProtonCalendarEvent(
	ev ProtonCalendarEvent,
	sharedParts, calParts, attendeeParts []string,
) (store.CalendarEventRecord, error) {
	allSnippets := make([]string, 0, len(sharedParts)+len(calParts)+len(attendeeParts))
	allSnippets = append(allSnippets, sharedParts...)
	allSnippets = append(allSnippets, calParts...)
	allSnippets = append(allSnippets, attendeeParts...)

	props := parseVEventProps(allSnippets...)

	// Index single-valued and multi-valued properties.
	firstProp := make(map[string]icalProp)
	var (
		attendees []icalProp
		exdates   []icalProp
		jsprops   []icalProp
	)
	for _, p := range props {
		switch p.Name {
		case "ATTENDEE":
			attendees = append(attendees, p)
		case "EXDATE":
			exdates = append(exdates, p)
		case "JSPROP":
			jsprops = append(jsprops, p)
		default:
			if _, exists := firstProp[p.Name]; !exists {
				firstProp[p.Name] = p
			}
		}
	}

	uid := cmp.Or(strings.TrimSpace(firstProp["UID"].Value), ev.UID, "proton-event-"+ev.ID)
	title := unescapeICalText(firstProp["SUMMARY"].Value)
	desc := unescapeICalText(firstProp["DESCRIPTION"].Value)
	location := unescapeICalText(firstProp["LOCATION"].Value)

	// Start, End, TimeZone, Duration, ShowWithoutTime.
	fullDay := ev.FullDay != 0
	var (
		startLocal string
		startTZ    string
		endLocal   string
		endTZ      string
		startUTC   time.Time
		endUTC     time.Time
	)

	if p, ok := firstProp["DTSTART"]; ok {
		l, tz, t, isDate := parseICalDateTime(p)
		if isDate {
			fullDay = true
		}
		startLocal, startTZ, startUTC = l, tz, t
	}
	if startLocal == "" {
		startUTC = time.Unix(ev.StartTime, 0).UTC()
		startTZ = cmp.Or(ev.StartTimezone, "Etc/UTC")
		startLocal = formatLocalInTZ(startUTC, startTZ, fullDay)
	}

	if p, ok := firstProp["DTEND"]; ok {
		l, tz, t, _ := parseICalDateTime(p)
		endLocal, endTZ, endUTC = l, tz, t
	}
	if endLocal == "" {
		endUTC = time.Unix(ev.EndTime, 0).UTC()
		endTZ = cmp.Or(ev.EndTimezone, startTZ, "Etc/UTC")
		endLocal = formatLocalInTZ(endUTC, endTZ, fullDay)
	}
	_ = endLocal

	if ev.StartTime > 0 && startUTC.IsZero() {
		startUTC = time.Unix(ev.StartTime, 0).UTC()
	}
	if ev.EndTime > 0 && endUTC.IsZero() {
		endUTC = time.Unix(ev.EndTime, 0).UTC()
	}

	duration := computeJSCalDuration(startUTC, endUTC, fullDay, firstProp["DURATION"].Value)

	eventMap := map[string]any{
		"@type":                  "Event",
		"version":                jsCalendarVersion,
		"id":                     ev.ID,
		"uid":                    uid,
		"calendarIds":            map[string]bool{ev.CalendarID: true},
		"isDraft":                false,
		"isOrigin":               ev.IsOrganizer != 0 || len(attendees) == 0,
		"title":                  title,
		"description":            desc,
		"descriptionContentType": "text/plain",
		"start":                  startLocal,
		"duration":               duration,
		"showWithoutTime":        fullDay,
		"useDefaultAlerts":       ev.Notifications == nil,
	}

	if fullDay {
		eventMap["timeZone"] = nil
	} else if startTZ != "" {
		eventMap["timeZone"] = canonicalTZName(startTZ)
	} else {
		eventMap["timeZone"] = "Etc/UTC"
	}
	if !fullDay && endTZ != "" && canonicalTZName(endTZ) != canonicalTZName(startTZ) {
		eventMap["endTimeZone"] = canonicalTZName(endTZ)
	}

	if !startUTC.IsZero() {
		eventMap["utcStart"] = startUTC.UTC().Format(time.RFC3339)
	}
	if !endUTC.IsZero() {
		eventMap["utcEnd"] = endUTC.UTC().Format(time.RFC3339)
	}

	// Timestamps
	if ev.CreateTime > 0 {
		eventMap["created"] = time.Unix(ev.CreateTime, 0).UTC().Format(time.RFC3339)
	} else if p, ok := firstProp["CREATED"]; ok {
		if _, _, t, _ := parseICalDateTime(p); !t.IsZero() {
			eventMap["created"] = t.UTC().Format(time.RFC3339)
		}
	}
	if ev.ModifyTime > 0 {
		eventMap["updated"] = time.Unix(ev.ModifyTime, 0).UTC().Format(time.RFC3339)
	} else if p, ok := firstProp["LAST-MODIFIED"]; ok {
		if _, _, t, _ := parseICalDateTime(p); !t.IsZero() {
			eventMap["updated"] = t.UTC().Format(time.RFC3339)
		}
	}

	// Status / FreeBusy / Privacy / Sequence / Color
	switch strings.ToUpper(strings.TrimSpace(firstProp["STATUS"].Value)) {
	case "TENTATIVE":
		eventMap["status"] = "tentative"
	case "CANCELLED":
		eventMap["status"] = "cancelled"
	default:
		eventMap["status"] = "confirmed"
	}
	if strings.EqualFold(strings.TrimSpace(firstProp["TRANSP"].Value), "TRANSPARENT") {
		eventMap["freeBusyStatus"] = "free"
	} else {
		eventMap["freeBusyStatus"] = "busy"
	}
	switch strings.ToUpper(strings.TrimSpace(firstProp["CLASS"].Value)) {
	case "PRIVATE":
		eventMap["privacy"] = "private"
	case "CONFIDENTIAL":
		eventMap["privacy"] = "secret"
	default:
		eventMap["privacy"] = "public"
	}
	if seqStr := strings.TrimSpace(firstProp["SEQUENCE"].Value); seqStr != "" {
		if seq, err := strconv.Atoi(seqStr); err == nil {
			eventMap["sequence"] = seq
		}
	}
	if ev.Color != nil && *ev.Color != "" {
		eventMap["color"] = *ev.Color
	}

	// Locations & VirtualLocations
	if location != "" {
		locID := jscalUUID5("location:" + location)
		eventMap["locations"] = map[string]any{
			locID: map[string]any{
				"@type": "Location",
				"name":  location,
			},
		}
	}
	if confURL := strings.TrimSpace(firstProp["X-PM-CONFERENCE-URL"].Value); confURL != "" {
		vlocID := jscalUUID5("vloc:" + confURL)
		eventMap["virtualLocations"] = map[string]any{
			vlocID: map[string]any{
				"@type": "VirtualLocation",
				"uri":   confURL,
			},
		}
	}

	// RecurrenceID (for single-edit child events)
	var recIDLocal string
	recIDUnix := ev.RecurrenceID
	if p, ok := firstProp["RECURRENCE-ID"]; ok {
		l, tz, recUTC, _ := parseICalDateTime(p)
		recIDLocal = l
		if recIDLocal != "" {
			eventMap["recurrenceId"] = recIDLocal
			if tz != "" && !fullDay {
				eventMap["recurrenceIdTimeZone"] = canonicalTZName(tz)
			}
		}
		if recIDUnix == nil && !recUTC.IsZero() {
			recIDUnix = new(recUTC.Unix())
		}
	} else if ev.RecurrenceID != nil {
		recUTC := time.Unix(*ev.RecurrenceID, 0).UTC()
		recIDLocal = formatLocalInTZ(recUTC, startTZ, fullDay)
		eventMap["recurrenceId"] = recIDLocal
		if !fullDay && startTZ != "" {
			eventMap["recurrenceIdTimeZone"] = canonicalTZName(startTZ)
		}
	}

	// RecurrenceRule (RRULE)
	isRecurring := false
	rruleStr := strings.TrimSpace(firstProp["RRULE"].Value)
	if rruleStr == "" && ev.RRule != nil {
		rruleStr = strings.TrimSpace(*ev.RRule)
	}
	if rruleStr != "" {
		if rr := parseICalRRule(rruleStr, startTZ, fullDay); len(rr) > 0 {
			eventMap["recurrenceRule"] = rr
			isRecurring = true
		}
	}

	// Exdates -> recurrenceOverrides[localDateTime] = {"excluded": true}
	overrides := make(map[string]any)
	for _, p := range exdates {
		for part := range strings.SplitSeq(p.Value, ",") {
			sub := icalProp{Name: "EXDATE", Params: p.Params, Value: strings.TrimSpace(part)}
			l, _, _, _ := parseICalDateTime(sub)
			if l != "" {
				overrides[l] = map[string]any{"excluded": true}
			}
		}
	}
	for _, ts := range ev.Exdates {
		l := formatLocalInTZ(time.Unix(ts, 0).UTC(), startTZ, fullDay)
		if l != "" {
			overrides[l] = map[string]any{"excluded": true}
		}
	}
	if len(overrides) > 0 {
		eventMap["recurrenceOverrides"] = overrides
	}

	// Participants (ORGANIZER + ATTENDEE merged with AttendeesInfo status/comment)
	statusByToken := make(map[string]ProtonCalendarAttendee)
	var apiAttendees []ProtonCalendarAttendee
	if ev.AttendeesInfo != nil {
		apiAttendees = ev.AttendeesInfo.Attendees
	} else {
		apiAttendees = ev.Attendees
	}
	for _, a := range apiAttendees {
		if a.Token != "" {
			statusByToken[a.Token] = a
		}
	}

	participants := make(map[string]any)
	var partSearch []string

	var organizerURI string
	if orgProp, ok := firstProp["ORGANIZER"]; ok && strings.TrimSpace(orgProp.Value) != "" {
		email := canonicalizeAttendeeEmail(orgProp.Value)
		if email != "" {
			organizerURI = "mailto:" + email
			eventMap["organizerCalendarAddress"] = organizerURI
			key := jscalUUID5(organizerURI)
			pObj := map[string]any{
				"@type":           "Participant",
				"calendarAddress": organizerURI,
				"sendTo":          map[string]string{"imip": organizerURI},
				"roles":           map[string]bool{"owner": true},
			}
			if cn := strings.TrimSpace(orgProp.Param("CN")); cn != "" {
				pObj["name"] = cn
				partSearch = append(partSearch, cn)
			}
			participants[key] = pObj
			partSearch = append(partSearch, email)
		}
	}

	for _, ap := range attendees {
		email := canonicalizeAttendeeEmail(ap.Value)
		if email == "" {
			continue
		}
		uri := "mailto:" + email
		key := jscalUUID5(uri)

		roles := map[string]bool{"attendee": true}
		switch strings.ToUpper(ap.Param("ROLE")) {
		case "CHAIR":
			roles["chair"] = true
		case "OPT-PARTICIPANT":
			roles["optional"] = true
		case "NON-PARTICIPANT":
			roles["informational"] = true
		}
		if uri == organizerURI {
			roles["owner"] = true
		}

		partstat := strings.ToLower(ap.Param("PARTSTAT"))
		token := ap.Param("X-PM-TOKEN")
		if apiAtt, ok := statusByToken[token]; ok {
			partstat = protonAttendeeStatusToJSCal(apiAtt.Status)
		}
		switch partstat {
		case "accepted", "declined", "tentative", "delegated", "needs-action":
		default:
			partstat = "needs-action"
		}

		pObj := map[string]any{
			"@type":               "Participant",
			"calendarAddress":     uri,
			"sendTo":              map[string]string{"imip": uri},
			"roles":               roles,
			"participationStatus": partstat,
		}
		if cn := strings.TrimSpace(ap.Param("CN")); cn != "" {
			pObj["name"] = cn
			partSearch = append(partSearch, cn)
		}
		if strings.EqualFold(ap.Param("RSVP"), "TRUE") {
			pObj["expectReply"] = true
		}
		participants[key] = pObj
		partSearch = append(partSearch, email)
	}
	if len(participants) > 0 {
		eventMap["participants"] = participants
	}

	// Alerts (from Proton Notifications when not using defaults)
	if ev.Notifications != nil && len(*ev.Notifications) > 0 {
		alertsMap := protonNotificationsToJSCalAlerts(*ev.Notifications)
		if len(alertsMap) > 0 {
			eventMap["alerts"] = alertsMap
		}
	}

	// Apply any JSPROP;JSPTR=... round-trip extensions.
	for _, jp := range jsprops {
		ptr := strings.TrimPrefix(strings.TrimSpace(jp.Param("JSPTR")), "/")
		if ptr == "" || ptr == "id" || ptr == "calendarIds" || ptr == "@type" || ptr == "version" {
			continue
		}
		var val any
		if err := json.Unmarshal([]byte(jp.Value), &val); err == nil {
			_ = applySinglePatch(eventMap, ptr, val)
		}
	}

	eventJSON, err := json.Marshal(eventMap)
	if err != nil {
		return store.CalendarEventRecord{}, err
	}

	var sharedKP, calKP, addrKP string
	if ev.SharedKeyPacket != nil {
		sharedKP = *ev.SharedKeyPacket
	}
	if ev.CalendarKeyPacket != nil {
		calKP = *ev.CalendarKeyPacket
	}
	if ev.AddressKeyPacket != nil {
		addrKP = *ev.AddressKeyPacket
	}

	return store.CalendarEventRecord{
		ID:                ev.ID,
		CalendarID:        ev.CalendarID,
		UID:               uid,
		SharedEventID:     ev.SharedEventID,
		RecurrenceID:      recIDUnix,
		RecurrenceIDLocal: recIDLocal,
		IsOrganizer:       ev.IsOrganizer != 0 || len(attendees) == 0,
		Permissions:       ev.Permissions,
		StartTime:         ev.StartTime,
		EndTime:           ev.EndTime,
		FullDay:           fullDay,
		IsRecurring:       isRecurring,
		ModifyTime:        ev.ModifyTime,
		SharedKeyPacket:   sharedKP,
		CalendarKeyPacket: calKP,
		AddressKeyPacket:  addrKP,
		Title:             title,
		Description:       desc,
		Location:          location,
		ParticipantsText:  strings.Join(partSearch, " "),
		EventJSON:         string(eventJSON),
		RawVEvent:         strings.Join(allSnippets, "\n"),
	}, nil
}

// FoldOverridesIntoEvent merges Proton single-edit child events into a master JSCalendar event's
// recurrenceOverrides map so Flectar Mail and RFC clients see a unified JSCalendar series.
func FoldOverridesIntoEvent(master map[string]any, children []store.CalendarEventRecord) {
	if len(children) == 0 {
		return
	}
	overrides := mapField(master, "recurrenceOverrides")
	if overrides == nil {
		overrides = make(map[string]any)
	}
	skipKeys := map[string]struct{}{
		"@type": {}, "version": {}, "id": {}, "uid": {}, "calendarIds": {},
		"isDraft": {}, "isOrigin": {}, "recurrenceId": {}, "recurrenceIdTimeZone": {},
		"recurrenceRule": {}, "recurrenceOverrides": {}, "created": {}, "updated": {},
		"utcStart": {}, "utcEnd": {},
	}
	for _, child := range children {
		if child.RecurrenceIDLocal == "" {
			continue
		}
		var childMap map[string]any
		if err := json.Unmarshal([]byte(child.EventJSON), &childMap); err != nil {
			continue
		}
		patch := make(map[string]any)
		for k, v := range childMap {
			if _, skip := skipKeys[k]; skip {
				continue
			}
			// Include fields that differ from master (or start if moved from recurrenceId).
			if k == "start" {
				if s, _ := v.(string); s != "" && s != child.RecurrenceIDLocal {
					patch["start"] = s
				}
				continue
			}
			mBytes, _ := json.Marshal(master[k])
			cBytes, _ := json.Marshal(v)
			if string(mBytes) != string(cBytes) {
				patch[k] = v
			}
		}
		for k := range master {
			if _, skip := skipKeys[k]; skip || k == "start" {
				continue
			}
			if _, existsInChild := childMap[k]; !existsInChild {
				patch[k] = nil
			}
		}
		overrides[child.RecurrenceIDLocal] = patch
	}
	if len(overrides) > 0 {
		master["recurrenceOverrides"] = overrides
	}
}

// BuildOverrideChildEvents materializes every non-excluded entry in masterMap["recurrenceOverrides"]
// into a complete child JSCalendar event map (with recurrenceId, recurrenceIdTimeZone, and patch applied)
// ready to be synced to Proton as a detached RECURRENCE-ID child event.
func BuildOverrideChildEvents(masterMap map[string]any) (map[string]map[string]any, error) {
	overrides := mapField(masterMap, "recurrenceOverrides")
	if len(overrides) == 0 {
		return nil, nil
	}

	out := make(map[string]map[string]any)
	masterBytes, err := json.Marshal(masterMap)
	if err != nil {
		return nil, err
	}

	for _, occKey := range sortedKeys(overrides) {
		patch := asMap(overrides[occKey])
		if patch == nil {
			continue
		}
		if excl, _ := patch["excluded"].(bool); excl {
			continue
		}

		var child map[string]any
		if err := json.Unmarshal(masterBytes, &child); err != nil {
			return nil, err
		}
		delete(child, "id")
		delete(child, "recurrenceRule")
		delete(child, "recurrenceRules")
		delete(child, "recurrenceOverrides")
		delete(child, "excluded")
		delete(child, "utcStart")
		delete(child, "utcEnd")

		child["start"] = occKey
		child["recurrenceId"] = occKey
		if tz := stringField(masterMap, "timeZone"); tz != "" {
			child["recurrenceIdTimeZone"] = tz
		}

		if len(patch) > 0 {
			if err := ApplyJSONPatchObject(child, patch); err != nil {
				return nil, fmt.Errorf("invalid recurrenceOverride patch for %q: %w", occKey, err)
			}
		}
		delete(child, "excluded")
		out[occKey] = child
	}
	return out, nil
}

// --- JSCalendar 2.0 -> Proton Split VEVENT Parts ---

// JSCalendarToProtonParts converts a JSCalendar 2.0 event map into Proton's exact signed/encrypted
// VEVENT parts, cleartext attendees, notifications, and color.
func JSCalendarToProtonParts(eventMap map[string]any, defaultOrganizerEmail string) (ProtonEventPlainParts, error) {
	uid := strings.TrimSpace(stringField(eventMap, "uid"))
	if uid == "" {
		return ProtonEventPlainParts{}, fmt.Errorf("missing event uid")
	}

	dtstamp := time.Now().UTC().Format("20060102T150405Z")
	fullDay, _ := eventMap["showWithoutTime"].(bool)
	tzName := canonicalTZName(stringField(eventMap, "timeZone"))
	startStr := strings.TrimSpace(stringField(eventMap, "start"))
	if startStr == "" {
		return ProtonEventPlainParts{}, fmt.Errorf("missing event start")
	}

	startTime, err := parseJSCalLocalDateTime(startStr, tzName, fullDay)
	if err != nil {
		return ProtonEventPlainParts{}, fmt.Errorf("invalid event start %q: %w", startStr, err)
	}
	dur := parseISO8601Duration(stringField(eventMap, "duration"))
	if dur == 0 {
		if fullDay {
			dur = 24 * time.Hour
		} else {
			dur = 30 * time.Minute
		}
	}
	endTime := startTime.Add(dur)

	// SharedSigned: UID, DTSTAMP, DTSTART, DTEND, RECURRENCE-ID, RRULE, EXDATE, ORGANIZER, SEQUENCE
	sharedSignedLines := []string{
		"UID:" + uid,
		"DTSTAMP:" + dtstamp,
		formatICalDateTimeLine("DTSTART", startStr, startTime, tzName, fullDay),
		formatICalDateTimeLine("DTEND", "", endTime, cmp.Or(canonicalTZName(stringField(eventMap, "endTimeZone")), tzName), fullDay),
	}

	if recID := stringField(eventMap, "recurrenceId"); recID != "" {
		recTZ := cmp.Or(canonicalTZName(stringField(eventMap, "recurrenceIdTimeZone")), tzName)
		recT, recErr := parseJSCalLocalDateTime(recID, recTZ, fullDay)
		if recErr != nil {
			return ProtonEventPlainParts{}, fmt.Errorf("invalid recurrenceId %q: %w", recID, recErr)
		}
		sharedSignedLines = append(sharedSignedLines, formatICalDateTimeLine("RECURRENCE-ID", recID, recT, recTZ, fullDay))
	}

	if rr := mapField(eventMap, "recurrenceRule"); len(rr) > 0 {
		if rruleLine := formatJSCalRRule(rr, tzName, fullDay); rruleLine != "" {
			sharedSignedLines = append(sharedSignedLines, "RRULE:"+rruleLine)
		}
	}

	// Excluded occurrences -> EXDATE lines
	if overrides := mapField(eventMap, "recurrenceOverrides"); len(overrides) > 0 {
		for _, occKey := range sortedKeys(overrides) {
			patch := asMap(overrides[occKey])
			if patch == nil {
				continue
			}
			if excl, _ := patch["excluded"].(bool); excl {
				occT, err := parseJSCalLocalDateTime(occKey, tzName, fullDay)
				if err == nil {
					sharedSignedLines = append(sharedSignedLines, formatICalDateTimeLine("EXDATE", occKey, occT, tzName, fullDay))
				}
			}
		}
	}

	// Organizer & Attendees
	var (
		attendeeLines  []string
		attendeesClear []ProtonSyncAttendee
	)
	orgAddr := canonicalizeAttendeeEmail(stringField(eventMap, "organizerCalendarAddress"))
	participants := mapField(eventMap, "participants")
	orgName := ""

	if len(participants) > 0 {
		for _, pk := range sortedKeys(participants) {
			po := asMap(participants[pk])
			if po == nil {
				continue
			}
			email := canonicalizeAttendeeEmail(stringField(po, "calendarAddress"))
			if email == "" {
				if sendTo := mapField(po, "sendTo"); sendTo != nil {
					email = canonicalizeAttendeeEmail(stringField(sendTo, "imip"))
				}
			}
			if email == "" {
				continue
			}
			roles := mapField(po, "roles")
			isOwner := false
			if roles != nil {
				isOwner, _ = roles["owner"].(bool)
			}
			if isOwner && orgAddr == "" {
				orgAddr = email
				orgName = stringField(po, "name")
			}
			if email == orgAddr && isOwner {
				if orgName == "" {
					orgName = stringField(po, "name")
				}
				continue
			}

			token := protonAttendeeToken(uid, email)
			status := jscalPartstatToProton(stringField(po, "participationStatus"))
			attendeesClear = append(attendeesClear, ProtonSyncAttendee{Token: token, Status: status})

			var paramParts []string
			cn := cmp.Or(stringField(po, "name"), email)
			paramParts = append(paramParts, "CN="+formatICalParamValue(cn))
			roleStr := "REQ-PARTICIPANT"
			if roles != nil {
				if opt, _ := roles["optional"].(bool); opt {
					roleStr = "OPT-PARTICIPANT"
				} else if info, _ := roles["informational"].(bool); info {
					roleStr = "NON-PARTICIPANT"
				}
			}
			paramParts = append(paramParts, "ROLE="+roleStr)
			if rsvp, _ := po["expectReply"].(bool); rsvp {
				paramParts = append(paramParts, "RSVP=TRUE")
			}
			paramParts = append(paramParts, "X-PM-TOKEN="+token)
			attendeeLines = append(attendeeLines, "ATTENDEE;"+strings.Join(paramParts, ";")+":mailto:"+email)
		}
	}

	if orgAddr == "" && len(attendeeLines) > 0 && defaultOrganizerEmail != "" {
		orgAddr = canonicalizeAttendeeEmail(defaultOrganizerEmail)
	}
	if orgAddr != "" {
		cn := cmp.Or(orgName, orgAddr)
		sharedSignedLines = append(sharedSignedLines, fmt.Sprintf("ORGANIZER;CN=%s:mailto:%s", formatICalParamValue(cn), orgAddr))
	}

	if seq, ok := intField(eventMap, "sequence"); ok && seq > 0 {
		sharedSignedLines = append(sharedSignedLines, "SEQUENCE:"+strconv.Itoa(seq))
	}

	// SharedEncrypted: UID, DTSTAMP, SUMMARY, DESCRIPTION, LOCATION, X-PM-CONFERENCE-URL
	sharedEncLines := []string{
		"UID:" + uid,
		"DTSTAMP:" + dtstamp,
	}
	if title := stringField(eventMap, "title"); title != "" {
		sharedEncLines = append(sharedEncLines, "SUMMARY:"+escapeICalText(title))
	}
	if desc := stringField(eventMap, "description"); desc != "" {
		sharedEncLines = append(sharedEncLines, "DESCRIPTION:"+escapeICalText(desc))
	}
	if locs := mapField(eventMap, "locations"); len(locs) > 0 {
		for _, lk := range sortedKeys(locs) {
			if lo := asMap(locs[lk]); lo != nil {
				if name := stringField(lo, "name"); name != "" {
					sharedEncLines = append(sharedEncLines, "LOCATION:"+escapeICalText(name))
					break
				}
			}
		}
	}
	if vlocs := mapField(eventMap, "virtualLocations"); len(vlocs) > 0 {
		for _, vk := range sortedKeys(vlocs) {
			if vo := asMap(vlocs[vk]); vo != nil {
				if uri := stringField(vo, "uri"); uri != "" {
					sharedEncLines = append(sharedEncLines, "X-PM-CONFERENCE-URL:"+uri)
					break
				}
			}
		}
	}

	// CalendarSigned: UID, DTSTAMP, STATUS, TRANSP
	var calSignedLines []string
	statusVal := ""
	switch stringField(eventMap, "status") {
	case "tentative":
		statusVal = "TENTATIVE"
	case "cancelled":
		statusVal = "CANCELLED"
	case "confirmed", "":
		statusVal = "CONFIRMED"
	}
	transpVal := "OPAQUE"
	if stringField(eventMap, "freeBusyStatus") == "free" {
		transpVal = "TRANSPARENT"
	}
	if statusVal != "CONFIRMED" || transpVal != "OPAQUE" {
		calSignedLines = []string{
			"UID:" + uid,
			"DTSTAMP:" + dtstamp,
			"STATUS:" + statusVal,
			"TRANSP:" + transpVal,
		}
	}

	// AttendeesEncrypted: UID + ATTENDEE lines
	var attEncWrapped string
	if len(attendeeLines) > 0 {
		lines := append([]string{"UID:" + uid}, attendeeLines...)
		attEncWrapped = wrapProtonVEvent(lines)
	}

	// Notifications
	var notifs *[]ProtonCalendarNotification
	useDefault, _ := eventMap["useDefaultAlerts"].(bool)
	if !useDefault {
		converted := jscalAlertsToProtonNotifications(mapField(eventMap, "alerts"))
		notifs = &converted
	}

	var colorPtr *string
	if c := stringField(eventMap, "color"); c != "" {
		colorPtr = new(c)
	}

	isOrg := 1
	if orig, ok := eventMap["isOrigin"].(bool); ok && !orig {
		isOrg = 0
	}

	return ProtonEventPlainParts{
		SharedSigned:       wrapProtonVEvent(sharedSignedLines),
		SharedEncrypted:    wrapProtonVEvent(sharedEncLines),
		CalendarSigned:     wrapProtonVEvent(calSignedLines),
		AttendeesEncrypted: attEncWrapped,
		AttendeesClear:     attendeesClear,
		Notifications:      notifs,
		Color:              colorPtr,
		IsOrganizer:        isOrg,
		Permissions:        3,
	}, nil
}

// --- Alerts / Notifications helpers ---

func protonNotificationsToJSCalAlerts(notifs []ProtonCalendarNotification) map[string]any {
	if len(notifs) == 0 {
		return nil
	}
	out := make(map[string]any, len(notifs))
	for _, n := range notifs {
		if n.Trigger == "" {
			continue
		}
		action := "display"
		if n.Type == ProtonNotifTypeEmail {
			action = "email"
		}
		key := jscalUUID5(fmt.Sprintf("alert:%s:%s", action, n.Trigger))
		out[key] = map[string]any{
			"@type":  "Alert",
			"action": action,
			"trigger": map[string]any{
				"@type":      "OffsetTrigger",
				"offset":     n.Trigger,
				"relativeTo": "start",
			},
		}
	}
	return out
}

func jscalAlertsToProtonNotifications(alerts map[string]any) []ProtonCalendarNotification {
	if len(alerts) == 0 {
		return []ProtonCalendarNotification{}
	}
	out := make([]ProtonCalendarNotification, 0, len(alerts))
	for _, k := range sortedKeys(alerts) {
		ao := asMap(alerts[k])
		if ao == nil {
			continue
		}
		trig := mapField(ao, "trigger")
		if trig == nil {
			continue
		}
		offset := stringField(trig, "offset")
		if offset == "" {
			continue
		}
		typ := ProtonNotifTypeDevice
		if stringField(ao, "action") == "email" {
			typ = ProtonNotifTypeEmail
		}
		out = append(out, ProtonCalendarNotification{Type: typ, Trigger: offset})
	}
	return out
}

// --- Date/Time, Duration, RRULE, Status helpers ---

func parseICalDateTime(p icalProp) (localStr, tz string, utc time.Time, isDate bool) {
	val := strings.TrimSpace(p.Value)
	if val == "" {
		return "", "", time.Time{}, false
	}
	tz = strings.TrimSpace(p.Param("TZID"))
	if strings.EqualFold(p.Param("VALUE"), "DATE") || (len(val) == 8 && !strings.Contains(val, "T")) {
		t, err := time.Parse("20060102", val)
		if err != nil {
			return "", "", time.Time{}, true
		}
		return t.Format("2006-01-02") + "T00:00:00", "", t.UTC(), true
	}

	if strings.HasSuffix(val, "Z") {
		t, err := time.Parse("20060102T150405Z", val)
		if err != nil {
			return "", "", time.Time{}, false
		}
		return t.UTC().Format("2006-01-02T15:04:05"), "Etc/UTC", t.UTC(), false
	}

	loc := time.UTC
	if tz != "" {
		if loaded, err := time.LoadLocation(tz); err == nil {
			loc = loaded
		}
	}
	t, err := time.ParseInLocation("20060102T150405", val, loc)
	if err != nil {
		return "", "", time.Time{}, false
	}
	return t.Format("2006-01-02T15:04:05"), tz, t.UTC(), false
}

func formatLocalInTZ(utc time.Time, tz string, fullDay bool) string {
	loc := time.UTC
	if tz != "" {
		if loaded, err := time.LoadLocation(tz); err == nil {
			loc = loaded
		}
	}
	lt := utc.In(loc)
	if fullDay {
		return lt.Format("2006-01-02") + "T00:00:00"
	}
	return lt.Format("2006-01-02T15:04:05")
}

func parseJSCalLocalDateTime(localStr, tz string, fullDay bool) (time.Time, error) {
	clean := strings.TrimSuffix(strings.TrimSpace(localStr), "Z")
	loc := time.UTC
	if !fullDay && tz != "" && tz != "Etc/UTC" && tz != "UTC" {
		if loaded, err := time.LoadLocation(tz); err == nil {
			loc = loaded
		}
	}
	for _, layout := range []string{
		"2006-01-02T15:04:05",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02",
	} {
		if t, err := time.ParseInLocation(layout, clean, loc); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unparseable local datetime %q", localStr)
}

func formatICalDateTimeLine(propName, origLocal string, t time.Time, tz string, fullDay bool) string {
	if fullDay {
		if len(origLocal) >= 10 {
			d := strings.ReplaceAll(origLocal[:10], "-", "")
			return propName + ";VALUE=DATE:" + d
		}
		return propName + ";VALUE=DATE:" + t.UTC().Format("20060102")
	}
	tz = canonicalTZName(tz)
	if tz == "" || tz == "Etc/UTC" || tz == "UTC" {
		return propName + ":" + t.UTC().Format("20060102T150405Z")
	}
	loc := time.UTC
	if loaded, err := time.LoadLocation(tz); err == nil {
		loc = loaded
	}
	return fmt.Sprintf("%s;TZID=%s:%s", propName, tz, t.In(loc).Format("20060102T150405"))
}

func canonicalTZName(tz string) string {
	switch strings.TrimSpace(tz) {
	case "", "UTC", "GMT", "Z":
		return "Etc/UTC"
	default:
		return strings.TrimSpace(tz)
	}
}

func computeJSCalDuration(startUTC, endUTC time.Time, fullDay bool, explicitDur string) string {
	if strings.TrimSpace(explicitDur) != "" {
		return strings.TrimSpace(explicitDur)
	}
	if startUTC.IsZero() || endUTC.IsZero() || !endUTC.After(startUTC) {
		if fullDay {
			return "P1D"
		}
		return "PT0S"
	}
	diff := endUTC.Sub(startUTC)
	if fullDay {
		days := max(int(diff.Round(time.Hour)/(24*time.Hour)), 1)
		return fmt.Sprintf("P%dD", days)
	}
	secs := int64(diff.Seconds())
	hours := secs / 3600
	mins := (secs % 3600) / 60
	rem := secs % 60
	var b strings.Builder
	b.WriteString("PT")
	if hours > 0 {
		fmt.Fprintf(&b, "%dH", hours)
	}
	if mins > 0 {
		fmt.Fprintf(&b, "%dM", mins)
	}
	if rem > 0 || (hours == 0 && mins == 0) {
		fmt.Fprintf(&b, "%dS", rem)
	}
	return b.String()
}

func parseISO8601Duration(s string) time.Duration {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" {
		return 0
	}
	neg := false
	if after, ok := strings.CutPrefix(s, "-"); ok {
		neg = true
		s = after
	}
	s = strings.TrimPrefix(s, "+")
	s = strings.TrimPrefix(s, "P")

	var total time.Duration
	inTime := false
	num := 0
	for i := range len(s) {
		ch := s[i]
		if ch == 'T' {
			inTime = true
			continue
		}
		if ch >= '0' && ch <= '9' {
			num = num*10 + int(ch-'0')
			continue
		}
		switch ch {
		case 'W':
			total += time.Duration(num) * 7 * 24 * time.Hour
		case 'D':
			total += time.Duration(num) * 24 * time.Hour
		case 'H':
			total += time.Duration(num) * time.Hour
		case 'M':
			if inTime {
				total += time.Duration(num) * time.Minute
			} else {
				total += time.Duration(num) * 30 * 24 * time.Hour
			}
		case 'S':
			total += time.Duration(num) * time.Second
		}
		num = 0
	}
	if neg {
		return -total
	}
	return total
}

func parseICalRRule(rrule, tz string, fullDay bool) map[string]any {
	out := map[string]any{"@type": "RecurrenceRule"}
	for part := range strings.SplitSeq(rrule, ";") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		k = strings.ToUpper(strings.TrimSpace(k))
		v = strings.TrimSpace(v)
		switch k {
		case "FREQ":
			out["frequency"] = strings.ToLower(v)
		case "INTERVAL":
			if n, err := strconv.Atoi(v); err == nil && n > 1 {
				out["interval"] = n
			}
		case "COUNT":
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				out["count"] = n
			}
		case "WKST":
			out["firstDayOfWeek"] = strings.ToLower(v)
		case "UNTIL":
			l, _, t, isDate := parseICalDateTime(icalProp{Value: v})
			if !t.IsZero() {
				if isDate || fullDay {
					out["until"] = t.UTC().Format("2006-01-02") + "T00:00:00"
				} else {
					out["until"] = formatLocalInTZ(t, tz, false)
				}
			} else if l != "" {
				out["until"] = l
			}
		case "BYDAY":
			var days []map[string]any
			for tok := range strings.SplitSeq(v, ",") {
				tok = strings.TrimSpace(tok)
				if len(tok) < 2 {
					continue
				}
				dayCode := strings.ToLower(tok[len(tok)-2:])
				nd := map[string]any{"@type": "NDay", "day": dayCode}
				if len(tok) > 2 {
					if nth, err := strconv.Atoi(tok[:len(tok)-2]); err == nil && nth != 0 {
						nd["nthOfPeriod"] = nth
					}
				}
				days = append(days, nd)
			}
			if len(days) > 0 {
				out["byDay"] = days
			}
		case "BYMONTHDAY":
			if ints := parseCSVInts(v); len(ints) > 0 {
				out["byMonthDay"] = ints
			}
		case "BYMONTH":
			var months []string
			for tok := range strings.SplitSeq(v, ",") {
				if tok = strings.TrimSpace(tok); tok != "" {
					months = append(months, tok)
				}
			}
			if len(months) > 0 {
				out["byMonth"] = months
			}
		case "BYSETPOS":
			if ints := parseCSVInts(v); len(ints) > 0 {
				out["bySetPosition"] = ints
			}
		}
	}
	if _, hasFreq := out["frequency"]; !hasFreq {
		return nil
	}
	return out
}

func formatJSCalRRule(rr map[string]any, tz string, fullDay bool) string {
	freq := strings.ToUpper(stringField(rr, "frequency"))
	if freq == "" {
		return ""
	}
	parts := []string{"FREQ=" + freq}
	if iv, ok := intField(rr, "interval"); ok && iv > 1 {
		parts = append(parts, "INTERVAL="+strconv.Itoa(iv))
	}
	if cnt, ok := intField(rr, "count"); ok && cnt > 0 {
		parts = append(parts, "COUNT="+strconv.Itoa(cnt))
	}
	if until := stringField(rr, "until"); until != "" {
		if t, err := parseJSCalLocalDateTime(until, tz, fullDay); err == nil {
			if fullDay {
				parts = append(parts, "UNTIL="+t.UTC().Format("20060102"))
			} else {
				parts = append(parts, "UNTIL="+t.UTC().Format("20060102T150405Z"))
			}
		}
	}
	if rawDays, ok := rr["byDay"].([]any); ok && len(rawDays) > 0 {
		var days []string
		for _, item := range rawDays {
			if dObj := asMap(item); dObj != nil {
				day := strings.ToUpper(stringField(dObj, "day"))
				if day == "" {
					continue
				}
				if nth, ok := intField(dObj, "nthOfPeriod"); ok && nth != 0 {
					days = append(days, strconv.Itoa(nth)+day)
				} else {
					days = append(days, day)
				}
			}
		}
		if len(days) > 0 {
			parts = append(parts, "BYDAY="+strings.Join(days, ","))
		}
	}
	if rawMD, ok := rr["byMonthDay"].([]any); ok && len(rawMD) > 0 {
		parts = append(parts, "BYMONTHDAY="+joinAnyInts(rawMD))
	}
	if rawM, ok := rr["byMonth"].([]any); ok && len(rawM) > 0 {
		var ms []string
		for _, item := range rawM {
			if s, ok := item.(string); ok && s != "" {
				ms = append(ms, s)
			}
		}
		if len(ms) > 0 {
			parts = append(parts, "BYMONTH="+strings.Join(ms, ","))
		}
	}
	if rawSP, ok := rr["bySetPosition"].([]any); ok && len(rawSP) > 0 {
		parts = append(parts, "BYSETPOS="+joinAnyInts(rawSP))
	}
	if wkst := strings.ToUpper(stringField(rr, "firstDayOfWeek")); wkst != "" {
		parts = append(parts, "WKST="+wkst)
	}
	return strings.Join(parts, ";")
}

func parseCSVInts(v string) []int {
	var out []int
	for tok := range strings.SplitSeq(v, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(tok)); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func joinAnyInts(items []any) string {
	var out []string
	for _, item := range items {
		switch v := item.(type) {
		case float64:
			out = append(out, strconv.Itoa(int(v)))
		case int:
			out = append(out, strconv.Itoa(v))
		}
	}
	return strings.Join(out, ",")
}

func protonAttendeeStatusToJSCal(status int) string {
	switch status {
	case ProtonAttendeeTentative:
		return "tentative"
	case ProtonAttendeeDeclined:
		return "declined"
	case ProtonAttendeeAccepted:
		return "accepted"
	default:
		return "needs-action"
	}
}

func jscalPartstatToProton(partstat string) int {
	switch strings.ToLower(strings.TrimSpace(partstat)) {
	case "tentative":
		return ProtonAttendeeTentative
	case "declined":
		return ProtonAttendeeDeclined
	case "accepted":
		return ProtonAttendeeAccepted
	default:
		return ProtonAttendeeNeedsAction
	}
}
