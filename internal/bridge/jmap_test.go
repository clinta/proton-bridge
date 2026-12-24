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

package bridge_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/ProtonMail/go-proton-api"
	"github.com/ProtonMail/go-proton-api/server"
	"github.com/ProtonMail/proton-bridge/v3/internal/bridge"
	"github.com/stretchr/testify/require"
)

func TestBridge_JMAPEndToEnd(t *testing.T) {
	t.Setenv("PROTON_BRIDGE_JMAP_LISTEN", "127.0.0.1:0")

	withEnv(t, func(ctx context.Context, s *server.Server, netCtl *proton.NetCtl, locator bridge.Locator, storeKey []byte) {
		withBridge(ctx, t, s.GetHostURL(), netCtl, locator, storeKey, func(b *bridge.Bridge, _ *bridge.Mocks) {
			jmapAddr := b.GetJMAPAddr()
			require.NotEmpty(t, jmapAddr)

			userID, err := b.LoginFull(ctx, username, password, nil, nil)
			require.NoError(t, err)

			info, err := b.GetUserInfo(userID)
			require.NoError(t, err)
			require.NotEmpty(t, info.Addresses)

			client := &http.Client{Timeout: 5 * time.Second}
			baseURL := "http://" + jmapAddr

			// 1. Health check works unauthenticated.
			resp, err := client.Get(baseURL + "/healthz")
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)
			_ = resp.Body.Close()

			// 2. Session discovery via /.well-known/jmap with Bridge Basic credentials.
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/.well-known/jmap", nil)
			require.NoError(t, err)
			req.SetBasicAuth(info.Addresses[0], string(info.BridgePass))
			resp, err = client.Do(req)
			require.NoError(t, err)
			require.Equal(t, http.StatusOK, resp.StatusCode)

			var sess struct {
				Username        string            `json:"username"`
				APIURL          string            `json:"apiUrl"`
				PrimaryAccounts map[string]string `json:"primaryAccounts"`
			}
			require.NoError(t, json.NewDecoder(resp.Body).Decode(&sess))
			_ = resp.Body.Close()

			require.Equal(t, info.Addresses[0], sess.Username)
			require.Equal(t, userID, sess.PrimaryAccounts["urn:ietf:params:jmap:mail"])
			require.Equal(t, baseURL+"/jmap/api", sess.APIURL)

			// 3. Wait for initial Mailbox metadata sync to expose Inbox via Mailbox/get.
			require.Eventually(t, func() bool {
				payload, _ := json.Marshal(map[string]any{
					"using": []string{
						"urn:ietf:params:jmap:core",
						"urn:ietf:params:jmap:mail",
						"urn:ietf:params:jmap:submission",
					},
					"methodCalls": [][]any{
						{"Mailbox/get", map[string]any{"accountId": userID}, "m0"},
						{"Identity/get", map[string]any{"accountId": userID}, "i0"},
					},
				})
				apiReq, err := http.NewRequestWithContext(ctx, http.MethodPost, sess.APIURL, bytes.NewReader(payload))
				if err != nil {
					return false
				}
				apiReq.Header.Set("Content-Type", "application/json")
				apiReq.SetBasicAuth(info.Addresses[0], string(info.BridgePass))

				apiResp, err := client.Do(apiReq)
				if err != nil || apiResp.StatusCode != http.StatusOK {
					return false
				}
				defer func() { _ = apiResp.Body.Close() }()

				var out struct {
					MethodResponses [][]json.RawMessage `json:"methodResponses"`
				}
				if err := json.NewDecoder(apiResp.Body).Decode(&out); err != nil || len(out.MethodResponses) != 2 {
					return false
				}
				var mboxResp struct {
					List []struct {
						ID   string `json:"id"`
						Role string `json:"role"`
					} `json:"list"`
				}
				if err := json.Unmarshal(out.MethodResponses[0][1], &mboxResp); err != nil {
					return false
				}
				var idResp struct {
					List []struct {
						Email string `json:"email"`
					} `json:"list"`
				}
				if err := json.Unmarshal(out.MethodResponses[1][1], &idResp); err != nil {
					return false
				}
				hasInbox := false
				for _, mb := range mboxResp.List {
					if mb.Role == "inbox" {
						hasInbox = true
						break
					}
				}
				return hasInbox && len(idResp.List) > 0 && idResp.List[0].Email == info.Addresses[0]
			}, 10*time.Second, 100*time.Millisecond)
		})
	})
}
