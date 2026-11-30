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

package authn

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/greenpau/go-authcrunch/pkg/idp"
	"github.com/greenpau/go-authcrunch/pkg/requests"
	"go.uber.org/zap"
)

func TestE2EProviderLoginCookieSnapshot(t *testing.T) {
	const (
		path     = "/auth/provider/upstream"
		redirect = "https://issuer.example.test/login"
	)
	for _, tc := range []struct {
		name     string
		value    string
		maxAge   int
		sameSite http.SameSite
	}{
		{name: "binding", value: "fixture-state", maxAge: 90, sameSite: http.SameSiteLaxMode},
		{name: "deletion", maxAge: -1, sameSite: http.SameSiteStrictMode},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cookie := &http.Cookie{
				Name: "state", Value: tc.value, Path: path, MaxAge: tc.maxAge,
				Secure: true, HttpOnly: true, SameSite: tc.sameSite,
			}
			provider := &hookLoginProvider{result: &idp.HTTPLoginResult{RedirectURL: redirect, Cookie: cookie}}
			portal, err := NewPortal(PortalParameters{
				Config:            &PortalConfig{Name: "hook", IdentityProviders: []string{"upstream"}},
				Logger:            zap.NewNop(),
				IdentityProviders: []idp.IdentityProvider{provider},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer portal.Close()

			// Reuse of the provider's own cookie during name lookup must not
			// change the binding or deletion cookie the portal is about to send.
			provider.onCookieName = func() {
				cookie.Secure = false
				cookie.Path = "/"
			}
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if err := portal.ServeHTTPAt(r.Context(), w, r, requests.NewRequest(), "/auth"); err != nil {
					t.Errorf("provider login: %v", err)
				}
			}))
			defer server.Close()
			client := server.Client()
			client.Timeout = 5 * time.Second
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 {
				t.Fatal("provider redirect did not use verified TLS")
			}
			if res.StatusCode != http.StatusFound || res.Header.Get("Location") != redirect {
				t.Fatalf("provider redirect status = %d, location = %q", res.StatusCode, res.Header.Get("Location"))
			}
			var got *http.Cookie
			for _, cookie := range res.Cookies() {
				if cookie.Name == "state" {
					if got != nil {
						t.Fatal("multiple provider cookies")
					}
					got = cookie
				}
			}
			if got == nil {
				t.Fatal("missing provider cookie")
			}
			if got.Value != tc.value || got.Path != path || got.Domain != "" ||
				!got.Secure || !got.HttpOnly || got.SameSite != tc.sameSite || got.MaxAge != tc.maxAge {
				t.Errorf("provider cookie attributes changed: Secure=%t HttpOnly=%t Path=%q", got.Secure, got.HttpOnly, got.Path)
			}
		})
	}
}
