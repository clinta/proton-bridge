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
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// resolveResultReferences resolves RFC 8620 §3.7 "#arg" back-references in rawArgs
// against previous responses in the same API request.
func resolveResultReferences(rawArgs json.RawMessage, prev []Invocation) (json.RawMessage, *MethodError) {
	var args map[string]json.RawMessage
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return nil, newMethodError("invalidArguments", "arguments must be a JSON object")
	}

	modified := false
	for k, v := range args {
		targetKey, isRef := strings.CutPrefix(k, "#")
		if !isRef {
			continue
		}
		if _, exists := args[targetKey]; exists {
			return nil, newMethodError("invalidArguments", fmt.Sprintf("both %q and %q specified", targetKey, k))
		}

		var ref ResultReference
		if err := json.Unmarshal(v, &ref); err != nil || ref.ResultOf == "" || ref.Name == "" || ref.Path == "" {
			return nil, newMethodError("invalidResultReference", fmt.Sprintf("malformed result reference for %q", k))
		}

		val, mErr := evaluateResultReference(ref, prev)
		if mErr != nil {
			return nil, mErr
		}

		encoded, err := json.Marshal(val)
		if err != nil {
			return nil, newMethodError("serverFail", err.Error())
		}

		delete(args, k)
		args[targetKey] = encoded
		modified = true
	}

	if !modified {
		return rawArgs, nil
	}

	out, err := json.Marshal(args)
	if err != nil {
		return nil, newMethodError("serverFail", err.Error())
	}
	return out, nil
}

func evaluateResultReference(ref ResultReference, prev []Invocation) (any, *MethodError) {
	var matched *Invocation
	for i := range prev {
		if prev[i].CallID == ref.ResultOf && prev[i].Name == ref.Name {
			matched = &prev[i]
			break
		}
	}
	if matched == nil {
		return nil, newMethodError("invalidResultReference", fmt.Sprintf("no previous response for callId=%q name=%q", ref.ResultOf, ref.Name))
	}

	var root any
	if err := json.Unmarshal(matched.Args, &root); err != nil {
		return nil, newMethodError("invalidResultReference", "failed to decode referenced response")
	}

	if !strings.HasPrefix(ref.Path, "/") {
		return nil, newMethodError("invalidResultReference", "path must start with '/'")
	}

	tokens := strings.Split(ref.Path[1:], "/")
	for i, tok := range tokens {
		tok = strings.ReplaceAll(tok, "~1", "/")
		tok = strings.ReplaceAll(tok, "~0", "~")
		tokens[i] = tok
	}

	val, ok := evalPointer(root, tokens)
	if !ok {
		return nil, newMethodError("invalidResultReference", fmt.Sprintf("path %q did not resolve", ref.Path))
	}
	return val, nil
}

// evalPointer implements RFC 6901 JSON Pointer plus RFC 8620 §3.7 "*" array wildcard flattening.
func evalPointer(cur any, tokens []string) (any, bool) {
	if len(tokens) == 0 {
		return cur, true
	}

	tok := tokens[0]
	rest := tokens[1:]

	if tok == "*" {
		arr, ok := cur.([]any)
		if !ok {
			return nil, false
		}
		out := make([]any, 0, len(arr))
		for _, item := range arr {
			sub, ok := evalPointer(item, rest)
			if !ok {
				return nil, false
			}
			if subArr, isArr := sub.([]any); isArr {
				out = append(out, subArr...)
			} else {
				out = append(out, sub)
			}
		}
		return out, true
	}

	switch node := cur.(type) {
	case map[string]any:
		next, ok := node[tok]
		if !ok {
			return nil, false
		}
		return evalPointer(next, rest)
	case []any:
		idx, err := strconv.Atoi(tok)
		if err != nil || idx < 0 || idx >= len(node) {
			return nil, false
		}
		return evalPointer(node[idx], rest)
	default:
		return nil, false
	}
}

// resolveCreationID resolves a "#<clientId>" string using createdIDs, or returns s unchanged.
func resolveCreationID(s string, createdIDs map[string]string) string {
	if cid, ok := strings.CutPrefix(s, "#"); ok {
		if resolved, found := createdIDs[cid]; found {
			return resolved
		}
	}
	return s
}
