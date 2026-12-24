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

package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Comparator is an RFC 8620 §5.5 sort comparator.
type Comparator struct {
	Property    string `json:"property"`
	IsAscending bool   `json:"isAscending"`
}

// EmailQueryParams holds parsed arguments for Email/query.
type EmailQueryParams struct {
	Filter          json.RawMessage
	Sort            []Comparator
	Position        int
	Anchor          string
	AnchorOffset    int
	Limit           *int
	CalculateTotal  bool
	CollapseThreads bool
}

// QueryResult is the output of Email/query or Mailbox/query.
type QueryResult struct {
	QueryState          string
	CanCalculateChanges bool
	Position            int
	IDs                 []string
	Total               *int
}

// QueryEmails executes an RFC 8621 Email/query against SQLite + FTS5.
func (s *Store) QueryEmails(ctx context.Context, p EmailQueryParams) (QueryResult, error) {
	state, err := s.State(ctx, "Email")
	if err != nil {
		return QueryResult{}, err
	}

	whereClause := "e.deleted = 0"
	var args []any

	if len(p.Filter) > 0 && string(p.Filter) != "null" {
		sqlCond, condArgs, err := compileEmailFilter(p.Filter)
		if err != nil {
			return QueryResult{}, err
		}
		if sqlCond != "" {
			whereClause += " AND (" + sqlCond + ")"
			args = append(args, condArgs...)
		}
	}

	orderBy := buildEmailOrderBy(p.Sort)

	// Fast SQL LIMIT/OFFSET path when not collapsing threads or anchoring/negative-positioning.
	// Uses idx_emails_received directly instead of scanning all matching rows into Go memory on every page.
	if !p.CollapseThreads && p.Anchor == "" && p.Position >= 0 {
		var totalPtr *int
		if p.CalculateTotal {
			var total int
			if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM emails e WHERE "+whereClause, args...).Scan(&total); err != nil {
				return QueryResult{}, fmt.Errorf("email query count failed: %w", err)
			}
			totalPtr = &total
		}

		paged := make([]string, 0)
		if p.Limit == nil || *p.Limit > 0 {
			limitVal := -1
			if p.Limit != nil {
				limitVal = *p.Limit
			}
			pageArgs := append(append([]any(nil), args...), limitVal, p.Position)
			rows, err := s.db.QueryContext(ctx,
				"SELECT e.id FROM emails e WHERE "+whereClause+" ORDER BY "+orderBy+" LIMIT ? OFFSET ?",
				pageArgs...,
			)
			if err != nil {
				return QueryResult{}, fmt.Errorf("email query failed: %w", err)
			}
			defer func() { _ = rows.Close() }()

			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					return QueryResult{}, err
				}
				paged = append(paged, id)
			}
			if err := rows.Err(); err != nil {
				return QueryResult{}, err
			}
		}

		return QueryResult{
			QueryState:          state,
			CanCalculateChanges: false,
			Position:            p.Position,
			IDs:                 paged,
			Total:               totalPtr,
		}, nil
	}

	// Fallback full scan path for collapseThreads, anchor positioning, or negative positions.
	var querySQL string
	if p.CollapseThreads {
		querySQL = "SELECT e.id, e.thread_id FROM emails e WHERE " + whereClause + " ORDER BY " + orderBy
	} else {
		querySQL = "SELECT e.id FROM emails e WHERE " + whereClause + " ORDER BY " + orderBy
	}

	rows, err := s.db.QueryContext(ctx, querySQL, args...)
	if err != nil {
		return QueryResult{}, fmt.Errorf("email query failed: %w", err)
	}
	defer func() { _ = rows.Close() }()

	allIDs := make([]string, 0)
	if p.CollapseThreads {
		seenThreads := make(map[string]struct{})
		for rows.Next() {
			var id, tid string
			if err := rows.Scan(&id, &tid); err != nil {
				return QueryResult{}, err
			}
			if _, ok := seenThreads[tid]; ok {
				continue
			}
			seenThreads[tid] = struct{}{}
			allIDs = append(allIDs, id)
		}
	} else {
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				return QueryResult{}, err
			}
			allIDs = append(allIDs, id)
		}
	}
	if err := rows.Err(); err != nil {
		return QueryResult{}, err
	}

	totalCount := len(allIDs)
	pos := p.Position
	if p.Anchor != "" {
		found := -1
		for i, id := range allIDs {
			if id == p.Anchor {
				found = i
				break
			}
		}
		if found < 0 {
			return QueryResult{}, fmt.Errorf("anchorNotFound")
		}
		pos = max(found+p.AnchorOffset, 0)
	} else if pos < 0 {
		pos = max(totalCount+pos, 0)
	}

	var paged []string
	if pos >= totalCount {
		paged = []string{}
	} else {
		end := totalCount
		if p.Limit != nil {
			if *p.Limit <= 0 {
				end = pos
			} else {
				end = min(pos+*p.Limit, totalCount)
			}
		}
		paged = allIDs[pos:end]
	}

	res := QueryResult{
		QueryState:          state,
		CanCalculateChanges: false,
		Position:            pos,
		IDs:                 paged,
	}
	if p.CalculateTotal {
		res.Total = new(totalCount)
	}
	return res, nil
}

func buildEmailOrderBy(sort []Comparator) string {
	if len(sort) == 0 {
		return "e.received_at DESC, e.id ASC"
	}

	var parts []string
	for _, c := range sort {
		dir := "DESC"
		if c.IsAscending {
			dir = "ASC"
		}
		switch c.Property {
		case "receivedAt":
			parts = append(parts, "e.received_at "+dir)
		case "sentAt":
			parts = append(parts, "e.sent_at "+dir)
		case "size":
			parts = append(parts, "e.size "+dir)
		case "from":
			parts = append(parts, "e.from_search "+dir)
		case "to":
			parts = append(parts, "e.to_search "+dir)
		case "subject":
			parts = append(parts, "e.subject COLLATE NOCASE "+dir)
		case "hasKeyword":
			// Handled cleanly as fallback to receivedAt if unsupported keyword comparator.
			parts = append(parts, "e.received_at "+dir)
		}
	}
	parts = append(parts, "e.id ASC")
	return strings.Join(parts, ", ")
}

func compileEmailFilter(raw json.RawMessage) (string, []any, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "", nil, fmt.Errorf("invalidArguments: filter must be an object")
	}

	// FilterOperator (AND / OR / NOT)
	if opRaw, hasOp := obj["operator"]; hasOp {
		var op string
		if err := json.Unmarshal(opRaw, &op); err != nil {
			return "", nil, fmt.Errorf("invalidArguments: operator must be string")
		}
		var conds []json.RawMessage
		if err := json.Unmarshal(obj["conditions"], &conds); err != nil {
			return "", nil, fmt.Errorf("invalidArguments: conditions must be array")
		}
		if len(conds) == 0 {
			switch op {
			case "AND":
				return "1=1", nil, nil
			case "OR":
				return "1=0", nil, nil
			case "NOT":
				return "1=1", nil, nil
			}
		}

		var sqlParts []string
		var args []any
		for _, c := range conds {
			part, partArgs, err := compileEmailFilter(c)
			if err != nil {
				return "", nil, err
			}
			if part == "" {
				part = "1=1"
			}
			sqlParts = append(sqlParts, "("+part+")")
			args = append(args, partArgs...)
		}

		switch op {
		case "AND":
			return strings.Join(sqlParts, " AND "), args, nil
		case "OR":
			return strings.Join(sqlParts, " OR "), args, nil
		case "NOT":
			return "NOT (" + strings.Join(sqlParts, " OR ") + ")", args, nil
		default:
			return "", nil, fmt.Errorf("unsupportedFilter: unknown operator %q", op)
		}
	}

	// FilterCondition
	var parts []string
	var args []any

	for key, val := range obj {
		switch key {
		case "inMailbox":
			var mboxID string
			if err := json.Unmarshal(val, &mboxID); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: inMailbox must be string")
			}
			parts = append(parts, "EXISTS (SELECT 1 FROM email_mailboxes em WHERE em.email_id = e.id AND em.mailbox_id = ?)")
			args = append(args, mboxID)

		case "inMailboxOtherThan":
			var mboxIDs []string
			if err := json.Unmarshal(val, &mboxIDs); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: inMailboxOtherThan must be array of strings")
			}
			if len(mboxIDs) == 0 {
				parts = append(parts, "EXISTS (SELECT 1 FROM email_mailboxes em WHERE em.email_id = e.id)")
			} else {
				ph := strings.Repeat("?,", len(mboxIDs))
				parts = append(parts, "EXISTS (SELECT 1 FROM email_mailboxes em WHERE em.email_id = e.id AND em.mailbox_id NOT IN ("+ph[:len(ph)-1]+"))")
				for _, id := range mboxIDs {
					args = append(args, id)
				}
			}

		case "before":
			ts, err := parseUTCDate(val)
			if err != nil {
				return "", nil, err
			}
			parts = append(parts, "e.received_at < ?")
			args = append(args, ts)

		case "after":
			ts, err := parseUTCDate(val)
			if err != nil {
				return "", nil, err
			}
			parts = append(parts, "e.received_at >= ?")
			args = append(args, ts)

		case "minSize":
			var n int64
			if err := json.Unmarshal(val, &n); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: minSize")
			}
			parts = append(parts, "e.size >= ?")
			args = append(args, n)

		case "maxSize":
			var n int64
			if err := json.Unmarshal(val, &n); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: maxSize")
			}
			parts = append(parts, "e.size < ?")
			args = append(args, n)

		case "hasKeyword":
			var kw string
			if err := json.Unmarshal(val, &kw); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: hasKeyword")
			}
			cond, kwArgs := keywordMatchSQL("e", kw, true)
			parts = append(parts, cond)
			args = append(args, kwArgs...)

		case "notKeyword":
			var kw string
			if err := json.Unmarshal(val, &kw); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: notKeyword")
			}
			cond, kwArgs := keywordMatchSQL("e", kw, false)
			parts = append(parts, cond)
			args = append(args, kwArgs...)

		case "someInThreadHaveKeyword":
			var kw string
			if err := json.Unmarshal(val, &kw); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: someInThreadHaveKeyword")
			}
			cond, kwArgs := keywordMatchSQL("t", kw, true)
			parts = append(parts, "EXISTS (SELECT 1 FROM emails t WHERE t.deleted = 0 AND t.thread_id = e.thread_id AND "+cond+")")
			args = append(args, kwArgs...)

		case "noneInThreadHaveKeyword":
			var kw string
			if err := json.Unmarshal(val, &kw); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: noneInThreadHaveKeyword")
			}
			cond, kwArgs := keywordMatchSQL("t", kw, true)
			parts = append(parts, "NOT EXISTS (SELECT 1 FROM emails t WHERE t.deleted = 0 AND t.thread_id = e.thread_id AND "+cond+")")
			args = append(args, kwArgs...)

		case "allInThreadHaveKeyword":
			var kw string
			if err := json.Unmarshal(val, &kw); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: allInThreadHaveKeyword")
			}
			cond, kwArgs := keywordMatchSQL("t", kw, false)
			parts = append(parts, "NOT EXISTS (SELECT 1 FROM emails t WHERE t.deleted = 0 AND t.thread_id = e.thread_id AND "+cond+")")
			args = append(args, kwArgs...)

		case "hasAttachment":
			var b bool
			if err := json.Unmarshal(val, &b); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: hasAttachment")
			}
			parts = append(parts, "e.has_attachment = ?")
			args = append(args, boolToInt(b))

		case "text":
			var q string
			if err := json.Unmarshal(val, &q); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: text")
			}
			if fts := buildFTSQuery("", q); fts != "" {
				parts = append(parts, "e.id IN (SELECT email_id FROM emails_fts WHERE emails_fts MATCH ?)")
				args = append(args, fts)
			}

		case "body":
			var q string
			if err := json.Unmarshal(val, &q); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: body")
			}
			if fts := buildFTSQuery("body_text", q); fts != "" {
				parts = append(parts, "e.id IN (SELECT email_id FROM emails_fts WHERE emails_fts MATCH ?)")
				args = append(args, fts)
			}

		case "subject":
			var q string
			if err := json.Unmarshal(val, &q); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: subject")
			}
			if strings.TrimSpace(q) != "" {
				parts = append(parts, "LOWER(e.subject) LIKE ?")
				args = append(args, "%"+strings.ToLower(q)+"%")
			}

		case "from":
			var q string
			if err := json.Unmarshal(val, &q); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: from")
			}
			if strings.TrimSpace(q) != "" {
				parts = append(parts, "e.from_search LIKE ?")
				args = append(args, "%"+strings.ToLower(q)+"%")
			}

		case "to":
			var q string
			if err := json.Unmarshal(val, &q); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: to")
			}
			if strings.TrimSpace(q) != "" {
				parts = append(parts, "e.to_search LIKE ?")
				args = append(args, "%"+strings.ToLower(q)+"%")
			}

		case "cc":
			var q string
			if err := json.Unmarshal(val, &q); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: cc")
			}
			if strings.TrimSpace(q) != "" {
				parts = append(parts, "e.cc_search LIKE ?")
				args = append(args, "%"+strings.ToLower(q)+"%")
			}

		case "bcc":
			var q string
			if err := json.Unmarshal(val, &q); err != nil {
				return "", nil, fmt.Errorf("invalidArguments: bcc")
			}
			if strings.TrimSpace(q) != "" {
				parts = append(parts, "e.bcc_search LIKE ?")
				args = append(args, "%"+strings.ToLower(q)+"%")
			}

		case "header":
			var hdr []string
			if err := json.Unmarshal(val, &hdr); err != nil || len(hdr) < 1 || len(hdr) > 2 {
				return "", nil, fmt.Errorf("invalidArguments: header must be [name] or [name, value]")
			}
			name := strings.ToLower(strings.TrimSpace(hdr[0]))
			if name == "message-id" && len(hdr) == 2 {
				trimmed := strings.ToLower(strings.Trim(strings.TrimSpace(hdr[1]), "<>"))
				// Match exact ExternalID (Proton's parsed Message-ID) or exact line-anchored Message-ID header,
				// never crossing newlines into References / In-Reply-To headers.
				parts = append(parts, `(LOWER(e.external_id) = ? OR LOWER(REPLACE(e.raw_headers, char(13), '')) LIKE ? OR LOWER(REPLACE(e.raw_headers, char(13), '')) LIKE ?)`)
				args = append(args,
					trimmed,
					"message-id: <"+trimmed+">\n%",
					"%\nmessage-id: <"+trimmed+">\n%",
				)
			} else if len(hdr) == 1 {
				parts = append(parts, "(LOWER(e.raw_headers) LIKE ? OR LOWER(e.raw_headers) LIKE ?)")
				args = append(args, name+":%", "%\n"+name+":%")
			} else {
				parts = append(parts, "LOWER(e.raw_headers) LIKE ?")
				args = append(args, "%"+name+":%"+strings.ToLower(hdr[1])+"%")
			}

		default:
			return "", nil, fmt.Errorf("unsupportedFilter: unsupported filter property %q", key)
		}
	}

	if len(parts) == 0 {
		return "1=1", nil, nil
	}
	return strings.Join(parts, " AND "), args, nil
}

func keywordMatchSQL(alias, kw string, want bool) (string, []any) {
	eq := func(col string, val int) (string, []any) {
		if want {
			return fmt.Sprintf("%s.%s = %d", alias, col, val), nil
		}
		return fmt.Sprintf("%s.%s != %d", alias, col, val), nil
	}

	switch kw {
	case "$seen":
		return eq("unread", 0)
	case "$flagged":
		return eq("starred", 1)
	case "$draft":
		return eq("is_draft", 1)
	case "$answered":
		return eq("is_replied", 1)
	case "$forwarded":
		return eq("is_forwarded", 1)
	default:
		if want {
			return fmt.Sprintf("EXISTS (SELECT 1 FROM email_keywords ek WHERE ek.email_id = %s.id AND ek.keyword = ?)", alias), []any{kw}
		}
		return fmt.Sprintf("NOT EXISTS (SELECT 1 FROM email_keywords ek WHERE ek.email_id = %s.id AND ek.keyword = ?)", alias), []any{kw}
	}
}

func parseUTCDate(raw json.RawMessage) (int64, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return 0, fmt.Errorf("invalidArguments: date must be RFC3339 string")
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t, err = time.Parse(time.RFC3339Nano, s)
		if err != nil {
			return 0, fmt.Errorf("invalidArguments: invalid UTCDate %q", s)
		}
	}
	return t.Unix(), nil
}

// buildFTSQuery builds a safe FTS5 MATCH expression for a user query string.
// Each whitespace-separated word is quoted as an FTS5 phrase so special chars (@, ., -, :)
// never cause FTS5 syntax errors.
func buildFTSQuery(column, query string) string {
	var terms []string
	for word := range strings.FieldsSeq(query) {
		cleaned := strings.ReplaceAll(word, `"`, `""`)
		if cleaned == "" {
			continue
		}
		term := `"` + cleaned + `"`
		if column != "" {
			term = column + ":" + term
		}
		terms = append(terms, term)
	}
	return strings.Join(terms, " AND ")
}
