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

package portalpath_test

import (
	"strings"
	"testing"

	"github.com/greenpau/go-authcrunch/pkg/authn"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
	documentsparser "github.com/greenpau/go-authcrunch/pkg/authn/documents/parser"
	refreshparser "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh/parser"
	"github.com/greenpau/go-authcrunch/pkg/httpserver"
	"github.com/greenpau/go-authcrunch/pkg/oidc"
	cfgutil "github.com/greenpau/go-authcrunch/pkg/util/cfg"
)

func testOIDCMount(mount string) *oidc.Config {
	return &oidc.Config{Enabled: true, Issuer: "https://auth.example.test" + strings.TrimSuffix(mount, "/"), Realms: []string{"local"}, SigningKeyFiles: []string{"not-opened.pem"}, Clients: []*oidc.ClientConfig{{ClientID: "client", ClientSecret: strings.Repeat("s", 32), RedirectURIs: []string{"https://client.example.test/callback"}}}}
}

func TestPortalMountConsumers(t *testing.T) {
	cases := append(mountCases(t), mountCase{"/équipe", true}, mountCase{"/neutral;parameter", true})
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			refresh := &authn.TokenRefreshConfig{Enabled: true, PublicOrigin: "https://auth.example.test", BasePath: tc.path, Realms: []string{"local"}}
			consumers := map[string]func() error{
				"standalone HTTP": func() error {
					return (&httpserver.Config{InsecureHTTP: true, Portals: []httpserver.PortalRoute{{Name: "portal", Path: tc.path}}}).Validate()
				},
				"documents typed": func() error {
					return (&documents.Config{Store: "vault", PublicOrigin: "https://auth.example.test", BasePath: tc.path, Realms: []string{"local"}}).Validate()
				},
				"documents parser": func() error {
					_, err := documentsparser.NewDocumentsAPIConfigFromDirectives([]string{"enable documents api", cfgutil.EncodeArgs([]string{"documents", "api", "store", "vault"}), "documents api public origin https://auth.example.test", "documents api realms local", cfgutil.EncodeArgs([]string{"documents", "api", "base", "path", tc.path})})
					return err
				},
				"refresh typed": refresh.Validate,
				"refresh parser": func() error {
					_, err := refreshparser.NewTokenRefreshConfigFromDirectives([]string{"public origin https://auth.example.test", "realms local", cfgutil.EncodeArgs([]string{"base", "path", tc.path})})
					return err
				},
				"portal OP setter": func() error { return (&authn.PortalConfig{}).ConfigureOIDCProvider(testOIDCMount(tc.path)) },
				"portal OP typed": func() error {
					return (&authn.PortalConfig{Name: "portal", OIDCProvider: testOIDCMount(tc.path)}).Validate()
				},
			}
			for name, validate := range consumers {
				t.Run(name, func(t *testing.T) {
					rejected := tc.reserved
					if err := validate(); (err != nil) != rejected {
						t.Fatalf("rejected=%t, validation error=%v", rejected, err)
					}
				})
			}
		})
	}

}

func TestPortalMountConsumerBoundaries(t *testing.T) {
	if err := (&authn.TokenRefreshConfig{BasePath: "/login", PublicOrigin: "invalid"}).Validate(); err != nil {
		t.Fatal("disabled refresh changed ignored configuration behavior")
	}
	if err := (&authn.PortalConfig{}).ConfigureOIDCProvider(&oidc.Config{Issuer: "invalid"}); err != nil {
		t.Fatal("disabled OP changed ignored configuration behavior")
	}
	standalone := testOIDCMount("/login-service")
	if err := standalone.Validate(); err != nil {
		t.Fatal("portal policy leaked into standalone OP")
	}
	c := &authn.TokenRefreshConfig{Enabled: true, PublicOrigin: "https://auth.example.test", Realms: []string{"local"}, BasePath: "/neutral;parameter"}
	if c.Validate() == nil {
		t.Fatal("refresh accepted a path that changes browser cookie scope")
	}
}
