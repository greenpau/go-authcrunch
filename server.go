// Copyright 2022 Paul Greenberg greenpau@outlook.com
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
	"encoding/json"
	stderrors "errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/greenpau/go-authcrunch/pkg/authn"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
	tokenrefresh "github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"
	"github.com/greenpau/go-authcrunch/pkg/authproxy"
	"github.com/greenpau/go-authcrunch/pkg/authz"
	"github.com/greenpau/go-authcrunch/pkg/errors"
	"github.com/greenpau/go-authcrunch/pkg/idp"
	"github.com/greenpau/go-authcrunch/pkg/idp/oauth"
	"github.com/greenpau/go-authcrunch/pkg/ids"
	"github.com/greenpau/go-authcrunch/pkg/kms"
	"github.com/greenpau/go-authcrunch/pkg/logging"
	"github.com/greenpau/go-authcrunch/pkg/registry"
	"github.com/greenpau/go-authcrunch/pkg/sso"
	"github.com/greenpau/go-authcrunch/pkg/state"
	"go.uber.org/zap"
)

type refMap struct {
	portals           map[string]*authn.Portal
	gatekeepers       map[string]*authz.Gatekeeper
	identityStores    map[string]ids.IdentityStore
	identityProviders map[string]idp.IdentityProvider
	ssoProviders      map[string]sso.SingleSignOnProvider
	userRegistries    map[string]registry.Provider
}

// Server represents AAA SF server.
type Server struct {
	state             *state.Store
	closeOnce         sync.Once
	closed            atomic.Bool
	closeErr          error
	owned             []func() error
	config            *Config
	portals           []*authn.Portal
	gatekeepers       []*authz.Gatekeeper
	identityStores    []ids.IdentityStore
	identityProviders []idp.IdentityProvider
	ssoProviders      []sso.SingleSignOnProvider
	userRegistries    []registry.Provider
	nameRefs          refMap
	logger            *zap.Logger
}

func newRefMap() refMap {
	return refMap{
		portals:           make(map[string]*authn.Portal),
		gatekeepers:       make(map[string]*authz.Gatekeeper),
		identityStores:    make(map[string]ids.IdentityStore),
		identityProviders: make(map[string]idp.IdentityProvider),
		ssoProviders:      make(map[string]sso.SingleSignOnProvider),
		userRegistries:    make(map[string]registry.Provider),
	}
}

// ServerOptions contains runtime dependencies excluded from declarative JSON.
// The host owns injected dependencies and closes them after all runtimes drain.
// Supply fresh bindings after decoding configuration; NewServer never falls
// back to memory for a configured but missing OAuth store.
type ServerOptions struct {
	// DocumentsFactories open fresh, portal-owned backends for named Documents
	// stores. Every enabled Documents portal requires its own named factory.
	DocumentsFactories map[string]documents.Factory `json:"-" xml:"-" yaml:"-"`
	// RefreshStores are borrowed managed handles for exactly the declared stores.
	// Their activated views remain borrowed and are never closed by the root.
	RefreshStores map[string]tokenrefresh.ManagedStore `json:"-" xml:"-" yaml:"-"`
	// AccessSigners are borrowed runtimes for exactly the declared descriptors.
	AccessSigners map[string]kms.AccessSigner `json:"-" xml:"-" yaml:"-"`
	// IdentityProviders binds Config.ExternalIdentityProviders. Handles retain
	// their optional capabilities. The root never configures, installs persistent
	// state in or closes these providers. Attachment wiring is preserved unless
	// explicitly requested through IdentityProviderAttachmentStores.
	IdentityProviders map[string]idp.IdentityProvider `json:"-" xml:"-" yaml:"-"`

	// IdentityProviderAttachmentStores opts named borrowed providers into binding
	// to named root-owned local stores before publication. Each provider must have
	// a fresh, unbound explicit attachment naming that store. The host must include
	// the attachment in its normalized descriptor and dispose the provider after
	// any failed construction: a later failure does not undo an installed binding.
	// The root never takes ownership of the provider or replaces an existing bind.
	IdentityProviderAttachmentStores map[string]string `json:"-" xml:"-" yaml:"-"`

	// UserRegistries binds Config.ExternalUserRegistries. Providers must already
	// be ready; the root never activates, rebinds or closes borrowed registries.
	UserRegistries map[string]registry.Provider `json:"-" xml:"-" yaml:"-"`
	// IdentityStores binds the exact names declared in Config.ExternalIdentityStores.
	// Handles must already be configured; the root never configures or closes them.
	IdentityStores   map[string]ids.IdentityStore `json:"-" xml:"-" yaml:"-"`
	OAuthLoginStores map[string]oauth.LoginStore  `json:"-" xml:"-" yaml:"-"`
}

// NewServer constructs a runtime and owns its providers, stores, registries,
// portals, and gatekeepers. On failure it disposes completed and partially
// configured components in reverse construction order. Supply a fresh config
// graph for each runtime; do not mutate it while the runtime is in use.
func NewServer(config *Config, logger *zap.Logger) (*Server, error) {
	return NewServerWithOptions(config, logger, ServerOptions{})
}

// NewServerWithOptions constructs a runtime with host-owned dependencies.
// Its component lifecycle and validation match NewServer. It does not close
// injected dependencies on failure or shutdown, including when shared by peers.
func NewServerWithOptions(config *Config, logger *zap.Logger, options ServerOptions) (_ *Server, err error) {
	if logger == nil {
		return nil, fmt.Errorf("server logger is nil")
	}
	var authenticators []authproxy.Authenticator
	if err := config.Validate(); err != nil {
		return nil, err
	}
	selectedDocuments, err := prepareDocumentsFactories(config, options.DocumentsFactories)
	if err != nil {
		return nil, err
	}
	refreshStores, err := prepareExternalRefreshStores(config, options.RefreshStores)
	if err != nil {
		return nil, err
	}
	accessSigners, err := prepareExternalAccessSigners(config, options.AccessSigners)
	if err != nil {
		return nil, err
	}
	if err := validateExternalIdentityStoreBindings(config, options.IdentityStores); err != nil {
		return nil, err
	}
	attachmentBindings, err := validateExternalIdentityProviderBindings(config, options.IdentityProviders, options.IdentityProviderAttachmentStores)
	if err != nil {
		return nil, err
	}
	if err := validateExternalUserRegistryBindings(config, options.UserRegistries); err != nil {
		return nil, err
	}
	filter, err := logging.NewFilter(config.Logging)
	if err != nil {
		return nil, err
	}
	logger, err = filter.WrapLogger(logger)
	if err != nil {
		return nil, err
	}

	srv := &Server{
		config:   config,
		logger:   logger,
		nameRefs: newRefMap(),
	}
	defer func() {
		if err != nil {
			err = stderrors.Join(err, srv.Close())
		}
	}()

	if config.State != nil {
		srv.state, err = state.Open(config.State)
		if err != nil {
			return nil, err
		}
		srv.own(srv.state)
		for _, cfg := range config.AuthenticationPortals {
			if err := cfg.Validate(); err != nil {
				return nil, err
			}
			cfg.CryptoKeyStoreConfig.SetStateStore(srv.state)
		}
		for _, cfg := range config.AuthorizationPolicies {
			if err := cfg.Validate(); err != nil {
				return nil, err
			}
			cfg.CryptoKeyStoreConfig.SetStateStore(srv.state)
		}
	}

	for _, cfg := range config.IdentityProviders {
		provider, err := idp.NewIdentityProviderWithLoginStores(cfg, logger, options.OAuthLoginStores)
		if err != nil {
			return nil, errors.ErrNewServer.WithArgs("failed initializing identity provider", err)
		}
		srv.own(provider)
		if _, exists := srv.nameRefs.identityProviders[provider.GetName()]; exists {
			return nil, errors.ErrNewServer.WithArgs("duplicate identity provider name", provider.GetName())
		}
		if err := provider.Configure(); err != nil {
			return nil, errors.ErrNewServer.WithArgs("failed configuring identity provider", err)
		}
		srv.nameRefs.identityProviders[provider.GetName()] = provider
		srv.identityProviders = append(srv.identityProviders, provider)
	}

	for _, cfg := range config.IdentityStores {
		store, err := ids.NewIdentityStore(cfg, logger)
		if err != nil {
			return nil, errors.ErrNewServer.WithArgs("failed initializing identity store", err)
		}
		srv.own(store)
		if _, exists := srv.nameRefs.identityStores[store.GetName()]; exists {
			return nil, errors.ErrNewServer.WithArgs("duplicate identity store name", store.GetName())
		}
		if err := store.Configure(); err != nil {
			return nil, errors.ErrNewServer.WithArgs("failed configuring identity store", err)
		}
		if srv.state != nil {
			if persistent, ok := store.(interface{ ConfigurePersistentState(*state.Store) error }); ok {
				if err := persistent.ConfigurePersistentState(srv.state); err != nil {
					return nil, err
				}
			}
		}
		srv.nameRefs.identityStores[store.GetName()] = store
		srv.identityStores = append(srv.identityStores, store)
	}

	// External handles are borrowed. In particular, do not attach root state to
	// them: backend proof epochs and storage ownership belong to their host.
	for _, descriptor := range config.ExternalIdentityStores {
		store := options.IdentityStores[descriptor.Name]
		srv.nameRefs.identityStores[descriptor.Name] = store
		srv.identityStores = append(srv.identityStores, store)
	}

	for _, provider := range srv.identityProviders {
		if err := ids.BindIdentityAttachment(provider, srv.identityStores); err != nil {
			return nil, err
		}
	}
	for _, store := range srv.identityStores {
		if _, borrowed := options.IdentityStores[store.GetName()]; borrowed {
			continue
		}
		if err := ids.BindIdentityAttachment(store, srv.identityStores); err != nil {
			return nil, err
		}
	}

	if err := srv.bindExternalIdentityProviderAttachments(attachmentBindings); err != nil {
		return nil, err
	}
	// Borrow the original dynamic provider after all requested attachment wiring.
	// No wrapper or private fallback is installed, and provider ownership remains
	// with the host even when this root installed its explicit local binding.
	for _, descriptor := range config.ExternalIdentityProviders {
		provider := options.IdentityProviders[descriptor.Name]
		srv.nameRefs.identityProviders[descriptor.Name] = provider
		srv.identityProviders = append(srv.identityProviders, provider)
	}

	for _, cfg := range config.SingleSignOnProviders {
		provider, err := sso.NewSingleSignOnProvider(cfg, logger)
		if err != nil {
			return nil, errors.ErrNewServer.WithArgs("failed initializing sso provider", err)
		}
		srv.own(provider)
		if _, exists := srv.nameRefs.ssoProviders[provider.GetName()]; exists {
			return nil, errors.ErrNewServer.WithArgs("duplicate sso provider name", provider.GetName())
		}
		if err := provider.Configure(); err != nil {
			return nil, errors.ErrNewServer.WithArgs("failed configuring sso provider", err)
		}
		srv.nameRefs.ssoProviders[provider.GetName()] = provider
		srv.ssoProviders = append(srv.ssoProviders, provider)
	}

	for _, cfg := range config.UserRegistration.LocalProviders {
		userRegistry, err := cfg.NewRuntime(srv.logger)
		if err != nil {
			return nil, errors.ErrNewServer.WithArgs("failed configuring user registry", err)
		}
		srv.own(userRegistry)
		if _, exists := srv.nameRefs.userRegistries[userRegistry.GetName()]; exists {
			return nil, errors.ErrNewServer.WithArgs("duplicate user registry name", userRegistry.GetName())
		}
		srv.nameRefs.userRegistries[userRegistry.GetName()] = userRegistry
		srv.userRegistries = append(srv.userRegistries, userRegistry)
	}

	for _, descriptor := range config.ExternalUserRegistries {
		provider := options.UserRegistries[descriptor.Name]
		srv.nameRefs.userRegistries[descriptor.Name] = provider
		srv.userRegistries = append(srv.userRegistries, provider)
	}

	for _, cfg := range config.AuthenticationPortals {
		params := authn.PortalParameters{
			AccessSigner:             accessSigners[cfg.AccessSigner],
			IdentityAttachmentsBound: true,
			Config:                   cfg,
			Logger:                   logger,
			IdentityStores:           srv.identityStores,
			IdentityProviders:        srv.identityProviders,
			SingleSignOnProviders:    srv.ssoProviders,
		}
		if cfg.API != nil && cfg.API.DocumentsEnabled && cfg.Documents != nil {
			params.DocumentsFactory = selectedDocuments[cfg.Documents.Store]
		}

		if cfg.RefreshTokens != nil {
			params.RefreshStore = refreshStores[cfg.RefreshTokens.Store]
		}
		portal, err := authn.NewPortal(params)
		if err != nil {
			return nil, err
		}

		srv.own(portal)
		for _, name := range cfg.UserRegistries {
			if err := portal.AddUserRegistry(srv.nameRefs.userRegistries[name]); err != nil {
				return nil, errors.ErrNewServer.WithArgs("failed adding registry to portal", err)
			}
		}
		if _, exists := srv.nameRefs.portals[cfg.Name]; exists {
			return nil, errors.ErrNewServer.WithArgs("duplicate authentication portal name", cfg.Name)
		}

		srv.nameRefs.portals[cfg.Name] = portal
		srv.portals = append(srv.portals, portal)
		authenticators = append(authenticators, portal)
	}

	for _, cfg := range config.AuthorizationPolicies {
		if cfg.OAuth == nil && len(cfg.AccessTokenCookieNames) == 0 {
			// Authorization policy has no cookie names configured.
			// The following code discovers the applicable cookie names from the portals.
			for _, portal := range srv.portals {
				portalAccessTokenCookieName := portal.GetAccessTokenCookieName()
				if portalAccessTokenCookieName == "" {
					continue
				}
				if slices.Contains(cfg.AccessTokenCookieNames, portalAccessTokenCookieName) {
					continue
				}
				cfg.AccessTokenCookieNames = append(cfg.AccessTokenCookieNames, portalAccessTokenCookieName)
			}
		}

		gatekeeper, err := authz.NewGatekeeperWithIdentityProviders(cfg, srv.identityProviders, logger)
		if err != nil {
			return nil, err
		}

		srv.own(gatekeeper)
		if _, exists := srv.nameRefs.gatekeepers[cfg.Name]; exists {
			return nil, errors.ErrNewServer.WithArgs("duplicate authorization policy name", cfg.Name)
		}
		srv.nameRefs.gatekeepers[cfg.Name] = gatekeeper
		srv.gatekeepers = append(srv.gatekeepers, gatekeeper)
	}

	for _, gatekeeper := range srv.gatekeepers {
		if err := gatekeeper.AddAuthenticators(authenticators); err != nil {
			return nil, err
		}
		if err := gatekeeper.AddRemoteAuthenticators(); err != nil {
			return nil, err
		}
		if err := gatekeeper.HasAuthProxies(); err != nil {
			return nil, err
		}
	}

	if srv.state != nil {
		binding, err := srv.persistentStateBinding(config)
		if err != nil {
			return nil, err
		}
		for _, portal := range srv.portals {
			if err := portal.ConfigurePersistentState(srv.state, binding); err != nil {
				return nil, err
			}
		}
		for _, gatekeeper := range srv.gatekeepers {
			if err := gatekeeper.ConfigurePersistentState(srv.state, binding); err != nil {
				return nil, err
			}
		}
	}
	return srv, nil
}

func prepareDocumentsFactories(config *Config, factories map[string]documents.Factory) (map[string]documents.Factory, error) {
	selected := make(map[string]documents.Factory)
	for _, portal := range config.AuthenticationPortals {
		if portal.API == nil || !portal.API.DocumentsEnabled || portal.Documents == nil || portal.Documents.Store == "" {
			continue
		}
		name := portal.Documents.Store
		if factories[name] == nil {
			return nil, fmt.Errorf("portal %q requires its selected documents store", portal.Name)
		}
		if selected[name] != nil {
			return nil, fmt.Errorf("documents store is selected by more than one portal")
		}
		selected[name] = factories[name]
	}
	return selected, nil
}

// GetConfig returns Server configuration.
func (srv *Server) GetConfig() map[string]interface{} {
	var m map[string]interface{}
	b, _ := json.Marshal(srv.config)
	json.Unmarshal(b, &m)
	return m
}

// GetPortalByName returns an instance of authn.Portal based on its name.
func (srv *Server) GetPortalByName(s string) (*authn.Portal, error) {
	if srv.closed.Load() {
		return nil, ErrServerClosed
	}
	if portal, exists := srv.nameRefs.portals[s]; exists {
		return portal, nil
	}
	return nil, fmt.Errorf("portal not found")
}

// GetGatekeeperByName returns an instance of authz.Gatekeeper based on its name.
func (srv *Server) GetGatekeeperByName(s string) (*authz.Gatekeeper, error) {
	if srv.closed.Load() {
		return nil, ErrServerClosed
	}
	if gatekeeper, exists := srv.nameRefs.gatekeepers[s]; exists {
		return gatekeeper, nil
	}
	return nil, fmt.Errorf("gatekeeper not found")
}

// ErrServerClosed reports an attempted runtime lookup after disposal started.
var ErrServerClosed = stderrors.New("authcrunch server is closed")

// own records one construction, not every reference to a shared component.
// Optional close methods preserve the existing dispatcher interfaces.
func (srv *Server) own(component any) {
	switch c := component.(type) {
	case interface{ Close() error }:
		srv.owned = append(srv.owned, c.Close)
	case interface{ Close() }:
		srv.owned = append(srv.owned, func() error { c.Close(); return nil })
	}
}

// Close disposes owned components in reverse construction order and joins any
// disposal errors. Repeated or concurrent calls wait for and return the same
// result. Shared upstream providers are closed once, after their portals.
//
// The host must remove this runtime from routing and drain its requests before
// Close. It owns HTTP listeners and request draining. Lookups fail once disposal
// starts; retained portal/gatekeeper pointers reject new requests after Close.
// Persistent databases, client registrations, and key files are not deleted.
func (srv *Server) Close() error {
	if srv == nil {
		return nil
	}
	srv.closeOnce.Do(func() {
		srv.closed.Store(true)
		for _, dispose := range slices.Backward(srv.owned) {
			srv.closeErr = stderrors.Join(srv.closeErr, dispose())
		}
	})
	return srv.closeErr
}
