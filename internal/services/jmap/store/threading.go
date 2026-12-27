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
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	// ThreadingProton uses Proton Mail's server-assigned ConversationID as JMAP threadId.
	ThreadingProton = "proton"
	// ThreadingReferences groups emails strictly by RFC 5322 Message-ID, In-Reply-To,
	// and References headers (never merging unrelated same-subject messages).
	ThreadingReferences = "references"
)

// NormalizeThreadingMode canonicalizes a configured threading mode string.
func NormalizeThreadingMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case ThreadingReferences:
		return ThreadingReferences
	default:
		return ThreadingProton
	}
}

// ThreadingMode returns the active threading mode for this store.
func (s *Store) ThreadingMode() string {
	return s.threadingMode
}

// ConfigureThreading sets the active threading mode and, when the mode changed (or reference
// threads have not been built yet), rebuilds thread assignments and rotates the store epoch
// so JMAP clients cleanly re-sync updated threadIds.
func (s *Store) ConfigureThreading(ctx context.Context, mode string) (rebuilt bool, err error) {
	mode = NormalizeThreadingMode(mode)

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	s.threadingMode = mode

	var prevMode string
	err = s.db.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = 'threading_mode'`).Scan(&prevMode)
	if errors.Is(err, sql.ErrNoRows) {
		prevMode = ThreadingProton
	} else if err != nil {
		return false, fmt.Errorf("read threading_mode meta: %w", err)
	}
	prevMode = NormalizeThreadingMode(prevMode)

	var emailCount int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM emails WHERE deleted = 0`).Scan(&emailCount); err != nil {
		return false, err
	}

	modeChanged := prevMode != mode
	needRefRebuild := false
	if mode == ThreadingReferences && emailCount > 0 {
		if modeChanged {
			needRefRebuild = true
		} else {
			// Rebuild if any active email still lacks an "r:" reference thread ID.
			var nonRef int
			if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM emails WHERE deleted = 0 AND thread_id NOT LIKE 'r:%'`).Scan(&nonRef); err == nil && nonRef > 0 {
				needRefRebuild = true
			}
		}
	}

	if !modeChanged && !needRefRebuild {
		// Ensure threading_mode is persisted on fresh DBs.
		_, _ = s.db.ExecContext(ctx,
			`INSERT INTO meta(key, value) VALUES('threading_mode', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			mode,
		)
		return false, nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("begin threading migration tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if mode == ThreadingReferences {
		if err := rebuildReferenceThreadsTx(ctx, tx); err != nil {
			return false, err
		}
	} else {
		if _, err := tx.ExecContext(ctx, `DELETE FROM email_thread_refs`); err != nil {
			return false, err
		}
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO meta(key, value) VALUES('threading_mode', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		mode,
	); err != nil {
		return false, err
	}

	// Rotate epoch whenever threading changed on a populated database so JMAP clients
	// receive cannotCalculateChanges and re-fetch updated threadIds cleanly.
	var newEpoch string
	if emailCount > 0 && (modeChanged || needRefRebuild) {
		var b [4]byte
		if _, err := rand.Read(b[:]); err != nil {
			return false, fmt.Errorf("generate new jmap epoch: %w", err)
		}
		newEpoch = hex.EncodeToString(b[:])
		if _, err := tx.ExecContext(ctx, `UPDATE meta SET value = ? WHERE key = 'epoch'`, newEpoch); err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM change_log`); err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM state_seq`); err != nil {
			return false, err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM meta WHERE key LIKE 'min_seq:%'`); err != nil {
			return false, err
		}
	}

	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("commit threading migration: %w", err)
	}
	if newEpoch != "" {
		s.epoch = newEpoch
	}
	return true, nil
}

func normalizeThreadMsgID(raw string) string {
	s := strings.TrimSpace(raw)
	for strings.HasPrefix(s, "<") || strings.HasSuffix(s, ">") {
		s = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, "<"), ">"))
	}
	s = strings.ToLower(s)
	if len(s) < 3 || !strings.Contains(s, "@") || strings.ContainsAny(s, " \t\r\n") {
		return ""
	}
	return s
}

func collectThreadMsgIDs(extID string, inReplyTo, refs []string) []string {
	out := make([]string, 0, 1+len(inReplyTo)+len(refs))
	add := func(raw string) {
		n := normalizeThreadMsgID(raw)
		if n != "" && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	add(extID)
	for _, id := range inReplyTo {
		add(id)
	}
	for _, id := range refs {
		add(id)
	}
	return out
}

func rebuildReferenceThreadsTx(ctx context.Context, tx *sql.Tx) error {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, thread_id, external_id, in_reply_to_json, references_json
		FROM emails
		WHERE deleted = 0
		ORDER BY received_at ASC, id ASC
	`)
	if err != nil {
		return fmt.Errorf("load emails for reference threading: %w", err)
	}

	type item struct {
		id         string
		prevThread string
		mids       []string
	}
	var items []item
	for rows.Next() {
		var (
			id, prevTID, extID, irtJSON, refsJSON string
		)
		if err := rows.Scan(&id, &prevTID, &extID, &irtJSON, &refsJSON); err != nil {
			_ = rows.Close()
			return err
		}
		var irt, refs []string
		if irtJSON != "" && irtJSON != "[]" && irtJSON != "null" {
			_ = json.Unmarshal([]byte(irtJSON), &irt)
		}
		if refsJSON != "" && refsJSON != "[]" && refsJSON != "null" {
			_ = json.Unmarshal([]byte(refsJSON), &refs)
		}
		items = append(items, item{
			id:         id,
			prevThread: prevTID,
			mids:       collectThreadMsgIDs(extID, irt, refs),
		})
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	n := len(items)
	parent := make([]int, n)
	for i := range n {
		parent[i] = i
	}
	find := func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra == rb {
			return
		}
		// Keep the oldest email (lowest index) as the component root for deterministic thread IDs.
		if ra < rb {
			parent[rb] = ra
		} else {
			parent[ra] = rb
		}
	}

	seen := make(map[string]int, n*2)
	for i, it := range items {
		for _, mid := range it.mids {
			if prev, ok := seen[mid]; ok {
				union(prev, i)
			} else {
				seen[mid] = i
			}
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM email_thread_refs`); err != nil {
		return err
	}

	updStmt, err := tx.PrepareContext(ctx, `UPDATE emails SET thread_id = ? WHERE id = ?`)
	if err != nil {
		return err
	}
	defer func() { _ = updStmt.Close() }()

	refStmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO email_thread_refs(msg_id, thread_id, email_id) VALUES(?, ?, ?)`)
	if err != nil {
		return err
	}
	defer func() { _ = refStmt.Close() }()

	for i, it := range items {
		root := find(i)
		tid := "r:" + items[root].id
		if it.prevThread != tid {
			if _, err := updStmt.ExecContext(ctx, tid, it.id); err != nil {
				return err
			}
		}
		for _, mid := range it.mids {
			if _, err := refStmt.ExecContext(ctx, mid, tid, it.id); err != nil {
				return err
			}
		}
	}
	return nil
}

// resolveReferenceThreadTx computes and persists the RFC reference-based thread_id for emailID,
// merging previously separate threads if emailID bridges them via In-Reply-To/References.
func (s *Store) resolveReferenceThreadTx(
	ctx context.Context,
	tx *sql.Tx,
	emailID string,
	currentThreadID string,
	extID string,
	inReplyTo []string,
	refs []string,
) (string, map[string]string, error) {
	mids := collectThreadMsgIDs(extID, inReplyTo, refs)
	matched := make([]string, 0, 2)

	if len(mids) > 0 {
		placeholders := make([]string, len(mids))
		args := make([]any, len(mids)+1)
		for i, mid := range mids {
			placeholders[i] = "?"
			args[i] = mid
		}
		args[len(mids)] = emailID

		rows, err := tx.QueryContext(ctx,
			`SELECT DISTINCT thread_id FROM email_thread_refs WHERE msg_id IN (`+strings.Join(placeholders, ",")+`) AND email_id != ?`,
			args...,
		)
		if err != nil {
			return "", nil, err
		}
		for rows.Next() {
			var tid string
			if err := rows.Scan(&tid); err != nil {
				_ = rows.Close()
				return "", nil, err
			}
			if tid != "" && !slices.Contains(matched, tid) {
				matched = append(matched, tid)
			}
		}
		_ = rows.Close()
		if err := rows.Err(); err != nil {
			return "", nil, err
		}
	}

	// Include currentThreadID as a merge candidate if other active emails share it.
	if strings.HasPrefix(currentThreadID, "r:") && !slices.Contains(matched, currentThreadID) {
		var others int
		if err := tx.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM emails WHERE deleted = 0 AND thread_id = ? AND id != ?`,
			currentThreadID, emailID,
		).Scan(&others); err != nil {
			return "", nil, err
		}
		if others > 0 {
			matched = append(matched, currentThreadID)
		}
	}

	changedTypes := make(map[string]string)
	var winner string

	switch len(matched) {
	case 0:
		if strings.HasPrefix(currentThreadID, "r:") {
			winner = currentThreadID
		} else {
			winner = "r:" + emailID
		}
	case 1:
		winner = matched[0]
	default:
		// Pick the thread containing the oldest active email for determinism.
		placeholders := make([]string, len(matched))
		args := make([]any, len(matched))
		for i, tid := range matched {
			placeholders[i] = "?"
			args[i] = tid
		}
		if err := tx.QueryRowContext(ctx,
			`SELECT thread_id FROM emails WHERE deleted = 0 AND thread_id IN (`+strings.Join(placeholders, ",")+`) ORDER BY received_at ASC, id ASC LIMIT 1`,
			args...,
		).Scan(&winner); err != nil {
			slices.Sort(matched)
			winner = matched[0]
		}

		// Merge all other matched threads into winner.
		for _, loser := range matched {
			if loser == winner {
				continue
			}
			rows, err := tx.QueryContext(ctx,
				`SELECT id FROM emails WHERE deleted = 0 AND thread_id = ? AND id != ?`,
				loser, emailID,
			)
			if err != nil {
				return "", nil, err
			}
			var movedIDs []string
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					_ = rows.Close()
					return "", nil, err
				}
				movedIDs = append(movedIDs, id)
			}
			_ = rows.Close()
			if err := rows.Err(); err != nil {
				return "", nil, err
			}

			if _, err := tx.ExecContext(ctx, `UPDATE emails SET thread_id = ? WHERE thread_id = ? AND deleted = 0`, winner, loser); err != nil {
				return "", nil, err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE email_thread_refs SET thread_id = ? WHERE thread_id = ?`, winner, loser); err != nil {
				return "", nil, err
			}

			for _, mid := range movedIDs {
				seq, err := s.recordChangeTx(ctx, tx, "Email", mid, "updated")
				if err != nil {
					return "", nil, err
				}
				changedTypes["Email"] = s.FormatState(seq)

				mbRows, err := tx.QueryContext(ctx, `SELECT mailbox_id FROM email_mailboxes WHERE email_id = ?`, mid)
				if err != nil {
					return "", nil, err
				}
				var mboxIDs []string
				for mbRows.Next() {
					var mboxID string
					if err := mbRows.Scan(&mboxID); err != nil {
						_ = mbRows.Close()
						return "", nil, err
					}
					mboxIDs = append(mboxIDs, mboxID)
				}
				_ = mbRows.Close()
				if err := mbRows.Err(); err != nil {
					return "", nil, err
				}
				for _, mboxID := range mboxIDs {
					mbSeq, err := s.recordChangeTx(ctx, tx, "Mailbox", mboxID, "updated")
					if err != nil {
						return "", nil, err
					}
					changedTypes["Mailbox"] = s.FormatState(mbSeq)
				}
			}
			tDelSeq, err := s.recordChangeTx(ctx, tx, "Thread", loser, "destroyed")
			if err != nil {
				return "", nil, err
			}
			changedTypes["Thread"] = s.FormatState(tDelSeq)
		}
		tUpdSeq, err := s.recordChangeTx(ctx, tx, "Thread", winner, "updated")
		if err != nil {
			return "", nil, err
		}
		changedTypes["Thread"] = s.FormatState(tUpdSeq)
	}

	// Update email_thread_refs entries for this email.
	if _, err := tx.ExecContext(ctx, `DELETE FROM email_thread_refs WHERE email_id = ?`, emailID); err != nil {
		return "", nil, err
	}
	for _, mid := range mids {
		if _, err := tx.ExecContext(ctx,
			`INSERT OR IGNORE INTO email_thread_refs(msg_id, thread_id, email_id) VALUES(?, ?, ?)`,
			mid, winner, emailID,
		); err != nil {
			return "", nil, err
		}
	}

	return winner, changedTypes, nil
}
