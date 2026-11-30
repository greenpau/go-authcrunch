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

package authcrunch

import (
	"context"
	"testing"

	"github.com/greenpau/go-authcrunch/pkg/authn"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

func TestDocumentsFactoriesSelectOnlyEnabledPortals(t *testing.T) {
	portal := func(name, store string, enabled bool) *authn.PortalConfig {
		return &authn.PortalConfig{Name: name, API: &authn.APIConfig{DocumentsEnabled: enabled}, Documents: &documents.Config{Store: store}}
	}
	factory := func(context.Context, documents.Config, string) (documents.Backend, error) {
		t.Fatal("factory selection opened storage")
		return nil, nil
	}
	config := &Config{AuthenticationPortals: []*authn.PortalConfig{
		portal("disabled", "missing", false), portal("configured", "vault", true),
	}}
	if selected, err := prepareDocumentsFactories(config, nil); selected != nil || err == nil {
		t.Fatal("missing factory resolved")
	}
	factories := map[string]documents.Factory{"vault": factory, "unused": factory}
	selected, err := prepareDocumentsFactories(config, factories)
	if err != nil || len(selected) != 1 || selected["vault"] == nil {
		t.Fatal("selection did not retain just the enabled factory", err)
	}
	config.AuthenticationPortals = append(config.AuthenticationPortals, portal("other", "vault", true))
	if selected, err := prepareDocumentsFactories(config, factories); selected != nil || err == nil {
		t.Fatal("two enabled portals selected the same vault")
	}
}
