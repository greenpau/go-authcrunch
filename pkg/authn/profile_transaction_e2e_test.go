// Copyright 2026 Paul Greenberg greenpau@outlook.com
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package authn_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch/internal/tests"
	"github.com/greenpau/go-authcrunch/pkg/authn"
	"github.com/greenpau/go-authcrunch/pkg/authn/enums/operator"
	"github.com/greenpau/go-authcrunch/pkg/identity"
	"github.com/greenpau/go-authcrunch/pkg/ids"
	"github.com/greenpau/go-authcrunch/pkg/requests"
)

func portalAPIRequest(t *testing.T, f *documentsE2E, token, method, path string, body any, want int) map[string]any {
	t.Helper()
	var data []byte
	if body != nil {
		var err error
		data, err = json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	req, err := http.NewRequestWithContext(t.Context(), method, f.server.URL+strings.TrimSuffix(f.base, "/")+path, bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", f.server.URL)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := f.client.Do(req)
	if err != nil {
		t.Fatal("portal request failed", err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != want {
		t.Fatalf("%s %s HTTP %d want %d", method, path, res.StatusCode, want)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("missing no-store")
	}
	var out map[string]any
	if json.Unmarshal(raw, &out) != nil {
		t.Fatal("invalid portal response", path)
	}
	openAPIJourneyResponse(t, f.server.URL+strings.TrimSuffix(f.base, "/"), req.URL, method, res.StatusCode, res.Header, raw)
	return out
}

type delayedProfileStore struct {
	ids.IdentityStore
	entered, resume chan struct{}
}

func (s *delayedProfileStore) GetCapabilities() identity.StoreCapabilities {
	return s.IdentityStore.(identity.StoreCapabilityProvider).GetCapabilities()
}
func (s *delayedProfileStore) WithRefreshIdentity(ctx context.Context, proof requests.AuthenticationEvidence, apply func(identity.RefreshIdentity) error) error {
	return s.IdentityStore.(interface {
		WithRefreshIdentity(context.Context, requests.AuthenticationEvidence, func(identity.RefreshIdentity) error) error
	}).WithRefreshIdentity(ctx, proof, apply)
}
func (s *delayedProfileStore) RequestWithIdentity(op operator.Type, r *requests.Request) error {
	if op == operator.ChangePassword {
		close(s.entered)
		select {
		case <-s.resume:
		case <-r.Upstream.Request.Context().Done():
			return r.Upstream.Request.Context().Err()
		}
	}
	return s.IdentityStore.(ids.IdentityRequestStore).RequestWithIdentity(op, r)
}

func TestE2EProfileRechecksSessionAtTransaction(t *testing.T) {
	f := newDocumentsE2E(t, "/auth", true, func(c *authn.PortalConfig) { c.API.ProfileEnabled = true })
	s := &delayedProfileStore{IdentityStore: f.store, entered: make(chan struct{}), resume: make(chan struct{})}
	f.mu.Lock()
	f.portal.Close()
	f.store = s
	f.portal = f.newPortal()
	f.mu.Unlock()
	client := *f.client
	var err error
	client.Jar, err = cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	browser := &oidcE2EFixture{server: f.server, client: &client, issuer: f.server.URL + f.base}
	webAuthnEnrollmentLogin(t, browser, "alice", tests.TestPwd1)
	token := loginIdentityCookie(browser, "AUTHP_ACCESS_TOKEN")
	body, err := json.Marshal(map[string]string{"kind": "update_user_password", "old_password": tests.TestPwd1, "new_password": "Must-not-change-after-switch!"})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", browser.issuer+"/api/profile", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	var response *http.Response
	var requestErr error
	done := make(chan struct{})
	go func() { response, requestErr = f.client.Do(req); close(done) }()
	var release sync.Once
	defer func() {
		release.Do(func() { close(s.resume) })
		cancel()
		<-done
		if response != nil {
			response.Body.Close()
		}
	}()
	select {
	case <-s.entered:
	case <-ctx.Done():
		t.Fatal("profile mutation never reached transaction boundary")
	}
	oidcE2EStatus(t, browser.request(t, "GET", "/login?fresh=1", nil, nil), 200)
	webAuthnEnrollmentLogin(t, browser, "bob", tests.TestPwd2)
	release.Do(func() { close(s.resume) })
	<-done
	if requestErr != nil || response == nil {
		t.Fatal("delayed profile request failed", requestErr)
	}
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replaced request HTTP %d", response.StatusCode)
	}
	fresh := f.login(t, "alice") // Original password still works.
	portalAPIRequest(t, f, fresh, "POST", "/api/profile", map[string]string{"kind": "fetch_user_info"}, 200)
}
