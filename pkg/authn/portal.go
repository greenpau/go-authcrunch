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

package authn

import (
	"context"
	"fmt"
	"os"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/greenpau/go-authcrunch/pkg/acl"
	"github.com/greenpau/go-authcrunch/pkg/authn/cache"
	"github.com/greenpau/go-authcrunch/pkg/authn/cookie"
	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
	"github.com/greenpau/go-authcrunch/pkg/authn/icons"
	"github.com/greenpau/go-authcrunch/pkg/authn/token_refresh"
	"github.com/greenpau/go-authcrunch/pkg/authn/transformer"
	"github.com/greenpau/go-authcrunch/pkg/authn/ui"
	"github.com/greenpau/go-authcrunch/pkg/authz/options"
	"github.com/greenpau/go-authcrunch/pkg/authz/validator"
	"github.com/greenpau/go-authcrunch/pkg/errors"
	"github.com/greenpau/go-authcrunch/pkg/idp"
	"github.com/greenpau/go-authcrunch/pkg/ids"
	"github.com/greenpau/go-authcrunch/pkg/kms"
	"github.com/greenpau/go-authcrunch/pkg/oidc"
	"github.com/greenpau/go-authcrunch/pkg/registry"
	"github.com/greenpau/go-authcrunch/pkg/sso"
	"github.com/greenpau/go-authcrunch/pkg/state"
	"github.com/greenpau/go-authcrunch/pkg/translate"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

const (
	defaultPortalACLAction = "allow stop"
)

// Portal is an authentication portal.
type Portal struct {
	accountConnections  accountConnectionStore
	documents           documents.Backend
	documentsConfig     *documents.Config
	state               *state.Store
	closeOnce           sync.Once
	closed              atomic.Bool
	oidc                oidc.OpenIDProvider
	refresh             *tokenrefresh.Manager
	refreshStore        *tokenrefresh.MemoryStore
	refreshBinding      *tokenrefresh.ExternalStoreBinding
	refreshState        atomic.Uint32
	refreshConfigureMu  sync.Mutex
	id                  string
	config              *PortalConfig
	userRegistries      map[string]registry.Provider
	validator           *validator.TokenValidator
	accessSigner        *kms.AccessSignerBinding
	accessJWKS          []byte
	keystore            *kms.CryptoKeyStore
	identityStores      []ids.IdentityStore
	identityProviders   []idp.IdentityProvider
	externalAttachments sync.Map
	ssoProviders        []sso.SingleSignOnProvider
	cookie              *cookie.Factory
	transformer         *transformer.Factory
	ui                  *ui.Factory
	startedAt           time.Time
	sessions            *cache.SessionCache
	sandboxes           *cache.SandboxCache
	passwordAttempts    *passwordAttemptLimiter
	loginOptions        map[string]interface{}
	baseURL             string
	logger              *zap.Logger

	webAuthnEnrollments *webAuthnEnrollmentStore
	crossDevice         *crossDeviceStore
}

// PortalParameters are input parameters for NewPortal.
type PortalParameters struct {
	// DocumentsFactory opens a fresh, portal-owned backend for the selected
	// named Documents store. Leave it nil when Documents is disabled.
	DocumentsFactory documents.Factory `json:"-" xml:"-" yaml:"-"`
	// RefreshStore is borrowed. Selected portals remain pending until successful
	// ConfigurePersistentState before publication; no memory fallback is created.
	RefreshStore *tokenrefresh.ExternalStoreBinding `json:"-" xml:"-" yaml:"-"`
	AccessSigner *kms.AccessSignerBinding           `json:"-" xml:"-" yaml:"-"`
	// IdentityAttachmentsBound means the caller has completed attachment wiring
	// for every supplied store and provider. Skip automatic binding so borrowed
	// handles retain their caller-owned state. Standalone callers may omit it.
	IdentityAttachmentsBound bool `json:"-" xml:"-" yaml:"-"`

	Config                *PortalConfig              `json:"config,omitempty" xml:"config,omitempty" yaml:"config,omitempty"`
	Logger                *zap.Logger                `json:"logger,omitempty" xml:"logger,omitempty" yaml:"logger,omitempty"`
	IdentityStores        []ids.IdentityStore        `json:"identity_stores,omitempty" xml:"identity_stores,omitempty" yaml:"identity_stores,omitempty"`
	IdentityProviders     []idp.IdentityProvider     `json:"identity_providers,omitempty" xml:"identity_providers,omitempty" yaml:"identity_providers,omitempty"`
	SingleSignOnProviders []sso.SingleSignOnProvider `json:"sso_providers,omitempty" xml:"sso_providers,omitempty" yaml:"sso_providers,omitempty"`
}

// NewPortal returns an instance of Portal.
func NewPortal(params PortalParameters) (*Portal, error) {
	if params.Logger == nil {
		return nil, errors.ErrNewPortalLoggerNil
	}
	if params.Config == nil {
		return nil, errors.ErrNewPortalConfigNil
	}

	if err := params.Config.Validate(); err != nil {
		return nil, errors.ErrNewPortal.WithArgs(err)
	}
	if (params.Config.API != nil && params.Config.API.DocumentsEnabled) != (params.DocumentsFactory != nil) {
		return nil, fmt.Errorf("selected documents store requires its runtime factory")
	}
	var accessSigner *kms.AccessSignerBinding
	if (params.Config.AccessSigner != "") != (params.AccessSigner != nil) {
		return nil, fmt.Errorf("selected access signer requires its runtime binding")
	}
	if params.AccessSigner != nil {
		var err error
		accessSigner, err = params.AccessSigner.Prepare()
		if err != nil {
			return nil, err
		}
	}
	var refreshBinding *tokenrefresh.ExternalStoreBinding
	selectedRefresh := params.Config.RefreshTokens != nil && params.Config.RefreshTokens.Store != ""
	if selectedRefresh != (params.RefreshStore != nil) {
		return nil, fmt.Errorf("selected refresh store requires its runtime binding")
	}
	if params.RefreshStore != nil {
		var err error
		refreshBinding, err = params.RefreshStore.Prepare(context.Background())
		if err != nil {
			return nil, err
		}
		c := params.Config.RefreshTokens
		descriptor := refreshBinding.Config
		if c.Store != descriptor.Name || c.MaxSessions != descriptor.MaxSessions || c.MaxRotations != descriptor.MaxRotations {
			return nil, fmt.Errorf("portal refresh store does not match declaration")
		}
	}
	p := &Portal{
		accessSigner:   accessSigner,
		refreshBinding: refreshBinding,
		id:             uuid.New().String(),
		config:         params.Config,
		logger:         params.Logger,
	}

	if refreshBinding != nil {
		p.refreshState.Store(managedRefreshPending)
	}
	for _, storeName := range params.Config.IdentityStores {
		var storeFound bool
		for _, store := range params.IdentityStores {
			if store.GetName() == storeName {
				if !store.Configured() {
					return nil, errors.ErrNewPortal.WithArgs(
						fmt.Errorf("identity store %q not configured", storeName),
					)
				}
				p.identityStores = append(p.identityStores, store)
				storeFound = true
				break
			}
		}
		if !storeFound {
			return nil, errors.ErrNewPortal.WithArgs(
				fmt.Errorf("identity store %q not found", storeName),
			)
		}
	}

	for _, providerName := range params.Config.IdentityProviders {
		var providerFound bool
		for _, provider := range params.IdentityProviders {
			if provider.GetName() == providerName {
				if !provider.Configured() {
					return nil, errors.ErrNewPortal.WithArgs(
						fmt.Errorf("identity provider %q not configured", providerName),
					)
				}
				p.identityProviders = append(p.identityProviders, provider)
				providerFound = true
				break
			}
		}
		if !providerFound {
			return nil, errors.ErrNewPortal.WithArgs(
				fmt.Errorf("identity provider %q not found", providerName),
			)
		}
	}

	for _, providerName := range params.Config.SingleSignOnProviders {
		var providerFound bool
		for _, provider := range params.SingleSignOnProviders {
			if provider.GetName() == providerName {
				if !provider.Configured() {
					return nil, errors.ErrNewPortal.WithArgs(
						fmt.Errorf("sso provider %q not configured", providerName),
					)
				}
				p.ssoProviders = append(p.ssoProviders, provider)
				providerFound = true
				break
			}
		}
		if !providerFound {
			return nil, errors.ErrNewPortal.WithArgs(
				fmt.Errorf("sso provider %q not found", providerName),
			)
		}
	}

	if len(p.identityStores) < 1 && len(p.identityProviders) < 1 {
		return nil, errors.ErrNewPortal.WithArgs(errors.ErrPortalConfigBackendsNotFound)
	}

	if !params.IdentityAttachmentsBound {
		for _, provider := range p.identityProviders {
			if err := ids.BindIdentityAttachment(provider, params.IdentityStores); err != nil {
				return nil, err
			}
		}
		for _, store := range p.identityStores {
			if err := ids.BindIdentityAttachment(store, params.IdentityStores); err != nil {
				return nil, err
			}
		}
	}

	if err := p.configure(params.DocumentsFactory); err != nil {
		p.Close()
		return nil, err
	}
	return p, nil
}

// Close releases portal-owned cache workers and volatile refresh/OIDC state.
// It does not close shared identity providers, stores, or user registries.
// Drain requests before disposal. Further HTTP and BasicAuth requests fail
// closed. Repeated or concurrent Close calls wait for the same disposal.
func (p *Portal) Close() {
	if p == nil {
		return
	}
	p.closeOnce.Do(func() {
		p.closed.Store(true)
		p.refreshConfigureMu.Lock()
		defer p.refreshConfigureMu.Unlock()
		p.accountConnections.mu.Lock()
		clear(p.accountConnections.pending)
		p.accountConnections.mu.Unlock()
		if p.oidc != nil {
			p.oidc.Close()
		}
		if p.documents != nil {
			_ = p.documents.Close()
		}
		if p.sessions != nil {
			p.sessions.Stop()
		}
		if p.sandboxes != nil {
			p.sandboxes.Stop()
		}
		if p.passwordAttempts != nil {
			p.passwordAttempts.close()
		}
		if p.webAuthnEnrollments != nil {
			p.webAuthnEnrollments.close()
		}
		if p.crossDevice != nil {
			p.crossDevice.close()
		}
		if p.refreshStore != nil {
			p.refreshStore.Close()
		}
		p.validator.Close()
	})
}

// GetName returns the configuration name of the Portal.
func (p *Portal) GetName() string {
	return p.config.Name
}

func (p *Portal) configure(documentsFactory documents.Factory) error {
	if err := p.configureEssentials(); err != nil {
		return err
	}
	if err := p.configureCryptoKeyStore(); err != nil {
		return err
	}
	if err := p.configureLoginOptions(); err != nil {
		return err
	}
	if err := p.configureUserInterface(); err != nil {
		return err
	}
	if err := p.configureUserTransformer(); err != nil {
		return err
	}
	if err := p.configureAccessSigner(); err != nil {
		return err
	}
	if err := p.configureRefresh(); err != nil {
		return err
	}
	if err := p.configureOIDC(); err != nil {
		return err
	}
	if err := p.configureDocuments(documentsFactory); err != nil {
		return err
	}

	if len(p.config.TrustedLogoutRedirectURIConfigs) > 0 {
		p.logger.Debug(
			"Logout redirect URI configuration",
			zap.Any("trusted_logout_redirect_uri_configs", p.config.TrustedLogoutRedirectURIConfigs),
		)
	} else {
		p.logger.Debug("Logout redirect URI configuration not present")
	}

	if len(p.config.TrustedLoginRedirectURIConfigs) > 0 {
		p.logger.Debug(
			"Login redirect URI configuration",
			zap.Any("trusted_login_redirect_uri_configs", p.config.TrustedLoginRedirectURIConfigs),
		)
	} else {
		p.logger.Debug("Login redirect URI configuration not present")
	}

	return nil
}

func (p *Portal) configureEssentials() error {
	p.logger.Debug(
		"Configuring caching",
		zap.String("portal_name", p.config.Name),
		zap.String("portal_id", p.id),
	)

	p.sessions = cache.NewSessionCache()
	p.sessions.Run()
	p.sandboxes = cache.NewSandboxCache()
	p.sandboxes.Run()
	p.passwordAttempts = newPasswordAttemptLimiter(time.Now, passwordAttemptLimiterCapacity)
	p.webAuthnEnrollments = newWebAuthnEnrollmentStore(time.Now, webAuthnEnrollmentCapacity)
	if p.config.CrossDeviceLogin != nil && p.config.CrossDeviceLogin.Enabled {
		p.crossDevice = newCrossDeviceStore(time.Now)
	}

	// A token refresh directive is an explicit override of the shared cookie
	// setting. Resolve it before factory defaults and collision checks so every
	// consumer uses the same effective name, including legacy cookie cleanup.
	if p.config.CookieConfig == nil {
		p.config.CookieConfig = cookie.NewConfig()
	}
	if refresh := p.config.RefreshTokens; refresh != nil && refresh.Enabled && refresh.CookieName != "" {
		p.config.CookieConfig.RefreshTokenCookieName = refresh.CookieName
	}
	c, err := cookie.NewFactory(p.config.CookieConfig)
	if err != nil {
		return err
	}
	p.cookie = c

	p.logger.Debug(
		"Configured cookie parameters",
		zap.String("portal_name", p.config.Name),
		zap.Any("cookie_config", p.config.CookieConfig),
		zap.String("cookie_name_prefix", p.cookie.CookieNamePrefix),
		zap.String("session_id_cookie_name", p.cookie.SessionIDCookieName),
		zap.String("sandbox_id_cookie_name", p.cookie.SandboxIDCookieName),
		zap.String("referer_cookie_name", p.cookie.RefererCookieName),
		zap.String("identity_token_cookie_name", p.cookie.IdentityTokenCookieName),
		zap.String("access_token_cookie_name", p.cookie.AccessTokenCookieName),
		zap.String("refresh_token_cookie_name", p.cookie.RefreshTokenCookieName),
	)

	p.logger.Debug(
		"Configuring default portal user roles",
		zap.String("portal_name", p.config.Name),
		zap.Any("portal_admin_roles", p.config.PortalAdminRoles),
		zap.Any("portal_user_roles", p.config.PortalUserRoles),
		zap.Any("portal_guest_roles", p.config.PortalGuestRoles),
		zap.Any("portal_admin_role_patterns", p.config.PortalAdminRolePatterns),
		zap.Any("portal_user_role_patterns", p.config.PortalUserRolePatterns),
		zap.Any("portal_guest_role_patterns", p.config.PortalGuestRolePatterns),
	)

	return nil
}

func (p *Portal) configureCryptoKeyStore() error {
	if len(p.config.AccessListConfigs) == 0 {
		defaultACLConfig := []*acl.RuleConfiguration{}

		// Configure ACL by role names
		for roleName := range p.config.PortalAdminRoles {
			aclConfig := &acl.RuleConfiguration{
				Comment:    "admin role name match",
				Conditions: []string{"match role " + roleName},
				Action:     defaultPortalACLAction,
			}
			defaultACLConfig = append(defaultACLConfig, aclConfig)
		}
		for roleName := range p.config.PortalUserRoles {
			aclConfig := &acl.RuleConfiguration{
				Comment:    "user role name match",
				Conditions: []string{"match role " + roleName},
				Action:     defaultPortalACLAction,
			}
			defaultACLConfig = append(defaultACLConfig, aclConfig)
		}
		for roleName := range p.config.PortalGuestRoles {
			aclConfig := &acl.RuleConfiguration{
				Comment:    "guest role name match",
				Conditions: []string{"match role " + roleName},
				Action:     defaultPortalACLAction,
			}
			defaultACLConfig = append(defaultACLConfig, aclConfig)
		}

		// Configure ACL by role patterns
		for _, roleNameRegex := range p.config.adminRolePatterns {
			aclConfig := &acl.RuleConfiguration{
				Comment:    "admin role name pattern match",
				Conditions: []string{"regex match role " + roleNameRegex.String()},
				Action:     defaultPortalACLAction,
			}
			defaultACLConfig = append(defaultACLConfig, aclConfig)
		}
		for _, roleNameRegex := range p.config.userRolePatterns {
			aclConfig := &acl.RuleConfiguration{
				Comment:    "user role name pattern match",
				Conditions: []string{"regex match role " + roleNameRegex.String()},
				Action:     defaultPortalACLAction,
			}
			defaultACLConfig = append(defaultACLConfig, aclConfig)
		}
		for _, roleNameRegex := range p.config.guestRolePatterns {
			aclConfig := &acl.RuleConfiguration{
				Comment:    "guest role name pattern match",
				Conditions: []string{"regex match role " + roleNameRegex.String()},
				Action:     defaultPortalACLAction,
			}
			defaultACLConfig = append(defaultACLConfig, aclConfig)
		}

		p.config.AccessListConfigs = defaultACLConfig
	}

	p.logger.Debug(
		"Configuring authentication ACL",
		zap.String("portal_name", p.config.Name),
		zap.String("portal_id", p.id),
		zap.Any("access_list_configs", p.config.AccessListConfigs),
	)

	if p.config.TokenValidatorOptions == nil {
		p.config.TokenValidatorOptions = options.NewTokenValidatorOptions()
	}
	p.config.TokenValidatorOptions.ValidateBearerHeader = true
	p.config.TokenValidatorOptions.AuthorizationCookieNames = []string{p.config.CookieConfig.AccessTokenCookieName}
	p.config.TokenValidatorOptions.AuthorizationHeaderNames = []string{
		strings.ToLower(p.config.CookieConfig.AccessTokenCookieName),
	}
	p.config.TokenValidatorOptions.AuthorizationQueryParamNames = []string{
		strings.ToLower(p.config.CookieConfig.AccessTokenCookieName),
	}

	// The below line is disabled because path match is not part of the ACL.
	// p.config.TokenValidatorOptions.ValidateMethodPath = true

	accessList := acl.NewAccessList()
	accessList.SetLogger(p.logger)
	ctx := context.Background()
	if err := accessList.AddRules(ctx, p.config.AccessListConfigs); err != nil {
		return errors.ErrCryptoKeyStoreConfig.WithArgs(p.config.Name, err)
	}

	ks, err := kms.NewCryptoKeyStore(p.config.CryptoKeyStoreConfig, p.logger)
	if err != nil {
		return errors.ErrCryptoKeyStoreConfig.WithArgs(p.config.Name, err)
	}
	p.keystore = ks

	// Load token configuration into key managers, extract token verification
	// keys and add them to token validator.

	if err := p.keystore.HasVerifyKeys(); err != nil {
		return errors.ErrCryptoKeyStoreConfig.WithArgs(p.config.Name, err)
	}

	tokenValidator, err := validator.NewTokenValidator(p.keystore.GetConfig(), p.logger)
	if err != nil {
		return errors.ErrCryptoKeyStoreConfig.WithArgs(p.config.Name, err)
	}
	p.validator = tokenValidator

	if err := p.validator.Configure(ctx, accessList, p.config.TokenValidatorOptions); err != nil {
		return errors.ErrCryptoKeyStoreConfig.WithArgs(p.config.Name, err)
	}

	if p.config.TokenGrantorOptions == nil {
		p.config.TokenGrantorOptions = options.NewTokenGrantorOptions()
	}

	if p.config.TokenGrantorOptions.AccessTokenCookieName == "" && p.config.CookieConfig != nil {
		p.config.TokenGrantorOptions.AccessTokenCookieName = p.config.CookieConfig.AccessTokenCookieName
	}

	p.logger.Debug(
		"Configured validator and grantor",
		zap.String("portal_name", p.config.Name),
		zap.String("portal_id", p.id),
		zap.Any("token_validator_options", p.config.TokenValidatorOptions),
		zap.Any("token_grantor_options", p.config.TokenGrantorOptions),
		zap.Any("auth_cookies", p.validator.GetAuthCookies()),
		zap.Any("portal_access_list_rules", accessList.GetRules()),
	)
	return nil
}

func (p *Portal) configureLoginOptions() error {
	p.loginOptions = make(map[string]interface{})
	p.loginOptions["form_required"] = "no"
	p.loginOptions["realm_dropdown_required"] = "no"
	p.loginOptions["authenticators_required"] = "no"
	p.loginOptions["identity_required"] = "no"

	if err := p.configureIdentityStoreLogin(); err != nil {
		return err
	}

	if err := p.configureIdentityProviderLogin(); err != nil {
		return err
	}

	if err := p.configureLoginIcons(); err != nil {
		return err
	}

	p.logger.Debug(
		"Provisioned login options",
		zap.String("portal_name", p.config.Name),
		zap.String("portal_id", p.id),
		zap.Any("options", p.loginOptions),
		zap.Int("identity_store_count", len(p.config.IdentityStores)),
		zap.Int("identity_provider_count", len(p.config.IdentityProviders)),
	)

	return nil
}

func (p *Portal) configureLoginIcons() error {
	var entries []*icons.LoginIcon
	// An HTTP login provider owns its query and accepts none on the first
	// request, so its link cannot carry the tab's own destination.
	httpLogin := make(map[*icons.LoginIcon]bool)

	for _, store := range p.identityStores {
		source := store.GetLoginIcon()
		if source == nil {
			return fmt.Errorf("identity store login icon missing")
		}
		icon := *source
		icon.SetRealm(store.GetRealm())
		icon.RegistrationEnabled = p.userRegistries[store.GetName()] != nil
		if store.GetKind() == "local" || store.GetKind() == "ldap" {
			icon.UsernameRecoveryEnabled = false
		}
		entries = append(entries, &icon)
	}

	for _, provider := range p.identityProviders {
		icon := provider.GetLoginIcon()
		if _, ok := provider.(idp.HTTPLoginProvider); ok {
			if icon == nil {
				return fmt.Errorf("HTTP login provider icon missing")
			}
			copyIcon := *icon
			icon = &copyIcon
			icon.SetRealm(provider.GetRealm())
			icon.SetEndpoint(path.Join("provider", provider.GetRealm()))
			httpLogin[icon] = true
		}
		entries = append(entries, icon)
	}

	sort.Slice(entries[:], func(i, j int) bool {
		return entries[i].Priority > entries[j].Priority
	})

	var iconConfigs []map[string]string

	for i, icon := range entries {
		iconConfig := icon.GetConfig()
		if iconConfig["endpoint"] != "" && !httpLogin[icon] {
			iconConfig["login_return_url_enabled"] = "yes"
		}
		iconConfigs = append(iconConfigs, iconConfig)
		if i == 0 {
			p.loginOptions["default_realm"] = iconConfig["realm"]
		}
	}

	p.loginOptions["authenticators"] = iconConfigs

	if len(iconConfigs) == 1 {
		p.loginOptions["hide_contact_support_link"] = "yes"
		p.loginOptions["hide_forgot_username_link"] = "yes"
		p.loginOptions["hide_register_link"] = "yes"
		p.loginOptions["hide_links"] = "yes"
		for _, iconConfig := range iconConfigs {
			if v, exists := iconConfig["contact_support_enabled"]; exists && v == "yes" {
				p.loginOptions["hide_contact_support_link"] = "no"
				p.loginOptions["hide_links"] = "no"
			}
			if v, exists := iconConfig["registration_enabled"]; exists && v == "yes" {
				p.loginOptions["hide_register_link"] = "no"
				p.loginOptions["hide_links"] = "no"
			}
			if v, exists := iconConfig["username_recovery_enabled"]; exists && v == "yes" {
				p.loginOptions["hide_forgot_username_link"] = "no"
				p.loginOptions["hide_links"] = "no"
			}
		}
	}

	return nil
}

func (p *Portal) configureIdentityStoreLogin() error {
	if len(p.config.IdentityStores) < 1 {
		return nil
	}

	p.logger.Debug(
		"Configuring identity store login options",
		zap.String("portal_name", p.config.Name),
		zap.String("portal_id", p.id),
		zap.Int("identity_store_count", len(p.config.IdentityStores)),
	)

	var stores []map[string]string

	for _, store := range p.identityStores {
		cfg := make(map[string]string)
		cfg["realm"] = store.GetRealm()
		cfg["default"] = "no"
		switch store.GetKind() {
		case "local":
			cfg["label"] = strings.ToTitle(store.GetRealm())
			cfg["default"] = "yes"
		case "ldap":
			cfg["label"] = strings.ToUpper(store.GetRealm())
		default:
			cfg["label"] = strings.ToTitle(store.GetRealm())
		}
		stores = append(stores, cfg)
	}

	if len(stores) > 0 {
		p.loginOptions["form_required"] = "yes"
		p.loginOptions["identity_required"] = "yes"
		p.loginOptions["realms"] = stores
	}

	if len(stores) > 1 {
		p.loginOptions["realm_dropdown_required"] = "yes"
		p.loginOptions["authenticators_required"] = "yes"
	}

	return nil
}

func (p *Portal) configureIdentityProviderLogin() error {
	if len(p.config.IdentityProviders) < 1 {
		return nil
	}

	p.logger.Debug(
		"Configuring identity provider login options",
		zap.String("portal_name", p.config.Name),
		zap.String("portal_id", p.id),
		zap.Int("identity_provider_count", len(p.config.IdentityProviders)),
	)

	for _, provider := range p.identityProviders {
		if err := p.cookie.ValidateIdentityTokenCookieName(provider.GetIdentityTokenCookieName()); err != nil {
			return fmt.Errorf("identity provider cookie: %w", err)
		}
		if login, ok := provider.(idp.HTTPLoginProvider); ok {
			if err := p.cookie.ValidateProviderLoginCookieName(login.GetLoginCookieName(), path.Join("/provider", provider.GetRealm())); err != nil {
				return err
			}
			for _, candidate := range p.identityProviders {
				if login.GetLoginCookieName() != "" && strings.EqualFold(candidate.GetIdentityTokenCookieName(), login.GetLoginCookieName()) {
					return fmt.Errorf("provider login cookie conflicts with identity cookie")
				}
			}
			if !validProviderRealm(provider.GetRealm()) || p.getIdentityStoreByRealm(provider.GetRealm()) != nil {
				return fmt.Errorf("invalid HTTP login provider realm")
			}
			count := 0
			for _, candidate := range p.identityProviders {
				if candidate.GetRealm() == provider.GetRealm() {
					count++
				}
			}
			if count != 1 {
				return fmt.Errorf("duplicate HTTP login provider realm")
			}
			continue
		}
		icon := provider.GetLoginIcon()
		icon.SetRealm(provider.GetRealm())
		switch provider.GetKind() {
		case "oauth":
			icon.SetEndpoint(path.Join(provider.GetKind()+"2", provider.GetRealm()))
		default:
			icon.SetEndpoint(path.Join(provider.GetKind(), provider.GetRealm()))
		}
	}

	p.loginOptions["authenticators_required"] = "yes"

	return nil
}

func (p *Portal) configureUserInterface() error {
	p.logger.Debug(
		"Configuring user interface",
		zap.String("portal_name", p.config.Name),
		zap.String("portal_id", p.id),
	)

	p.ui = ui.NewFactory()
	if p.config.UI.Language == "" {
		p.config.UI.Language = "en"
	}

	if !translate.IsSupportedLanguage(p.config.UI.Language) {
		return errors.ErrUserInterfaceLanguageNotFound.WithArgs(p.config.Name, p.config.UI.Language)
	}

	p.ui.Language = translate.NormalizeLanguage(p.config.UI.Language)
	p.ui.LogoDescription = translate.Translate("authentication_portal_title", p.ui.Language, nil)
	if p.config.UI.Title == "" {
		p.ui.Title = translate.Translate("sign_in", p.ui.Language, nil)
	} else {
		p.ui.Title = p.config.UI.Title
	}

	if p.config.UI.CustomCSSPath != "" {
		p.ui.CustomCSSPath = p.config.UI.CustomCSSPath
		if err := ui.StaticAssets.AddAsset("assets/css/custom.css", "text/css", p.config.UI.CustomCSSPath); err != nil {
			return errors.ErrStaticAssetAddFailed.WithArgs("assets/css/custom.css", "text/css", p.config.UI.CustomCSSPath, p.config.Name, err)
		}
	}

	if p.config.UI.CustomJsPath != "" {
		p.ui.CustomJsPath = p.config.UI.CustomJsPath
		if err := ui.StaticAssets.AddAsset("assets/js/custom.js", "application/javascript", p.config.UI.CustomJsPath); err != nil {
			return errors.ErrStaticAssetAddFailed.WithArgs("assets/js/custom.js", "application/javascript", p.config.UI.CustomJsPath, p.config.Name, err)
		}
	}

	if p.config.UI.CustomHTMLHeaderPath != "" {
		b, err := os.ReadFile(p.config.UI.CustomHTMLHeaderPath)
		if err != nil {
			return errors.ErrCustomHTMLHeaderNotReadable.WithArgs(p.config.UI.CustomHTMLHeaderPath, p.config.Name, err)
		}
		for _, k := range ui.PageTemplates.GetAssetPaths() {
			asset, err := ui.PageTemplates.GetAsset(k)
			if err != nil {
				return errors.ErrCustomHTMLHeaderNotReadable.WithArgs(p.config.UI.CustomHTMLHeaderPath, p.config.Name, err)
			}
			headIndex := strings.Index(asset.Content, "<meta name=\"description\"")
			if headIndex < 1 {
				continue
			}
			asset.Content = asset.Content[:headIndex] + string(b) + asset.Content[headIndex:]
		}
	}

	for _, staticAsset := range p.config.UI.StaticAssets {
		if err := ui.StaticAssets.AddAsset(staticAsset.Path, staticAsset.ContentType, staticAsset.FsPath); err != nil {
			return errors.ErrStaticAssetAddFailed.WithArgs(staticAsset.Path, staticAsset.ContentType, staticAsset.FsPath, p.config.Name, err)
		}
	}

	if p.config.UI.LogoURL != "" {
		p.ui.LogoURL = p.config.UI.LogoURL
		p.ui.LogoDescription = p.config.UI.LogoDescription
	} else {
		p.ui.LogoURL = path.Join(p.ui.LogoURL)
	}

	if p.config.UI.MetaTitle != "" {
		p.ui.MetaTitle = p.config.UI.MetaTitle
	} else {
		p.ui.MetaTitle = translate.Translate("authentication_portal_title", p.ui.Language, nil)
	}

	if p.config.UI.MetaAuthor != "" {
		p.ui.MetaAuthor = p.config.UI.MetaAuthor
	} else {
		p.ui.MetaAuthor = "Paul Greenberg github.com/greenpau"
	}

	if p.config.UI.MetaDescription != "" {
		p.ui.MetaDescription = p.config.UI.MetaDescription
	} else {
		p.ui.MetaDescription = translate.Translate("portal_description", p.ui.Language, nil)
	}

	if len(p.config.UI.PrivateLinks) > 0 {
		p.ui.PrivateLinks = p.config.UI.PrivateLinks
	}

	if len(p.config.UI.Realms) > 0 {
		p.ui.Realms = p.config.UI.Realms
	}

	if p.config.UI.Theme == "" {
		p.config.UI.Theme = "basic"
	}
	if _, exists := ui.Themes[p.config.UI.Theme]; !exists {
		return errors.ErrUserInterfaceThemeNotFound.WithArgs(p.config.Name, p.config.UI.Theme)
	}

	// User Interface Templates
	for _, k := range ui.PageTemplates.GetAssetPaths() {
		tmplNameParts := strings.SplitN(k, "/", 2)
		tmplTheme := tmplNameParts[0]
		tmplName := tmplNameParts[1]
		if tmplTheme != p.config.UI.Theme {
			continue
		}
		if _, exists := p.config.UI.Templates[tmplName]; !exists {
			p.logger.Debug(
				"Configuring default authentication user interface templates",
				zap.String("portal_name", p.config.Name),
				zap.String("template_theme", tmplTheme),
				zap.String("template_name", tmplName),
			)
			if err := p.ui.AddBuiltinTemplate(k); err != nil {
				return errors.ErrUserInterfaceBuiltinTemplateAddFailed.WithArgs(p.config.Name, tmplName, tmplTheme, err)
			}
			p.ui.Templates[tmplName] = p.ui.Templates[k]
		}
	}

	for tmplName, tmplPath := range p.config.UI.Templates {
		p.logger.Debug(
			"Configuring non-default authentication user interface templates",
			zap.String("portal_name", p.config.Name),
			zap.String("portal_id", p.id),
			zap.String("template_name", tmplName),
			zap.String("template_path", tmplPath),
		)
		if err := p.ui.AddTemplate(tmplName, tmplPath); err != nil {
			return errors.ErrUserInterfaceCustomTemplateAddFailed.WithArgs(p.config.Name, tmplName, tmplPath, err)
		}
	}

	p.logger.Debug(
		"Configured user interface",
		zap.String("portal_name", p.config.Name),
		zap.String("portal_id", p.id),
		zap.String("title", p.ui.Title),
		zap.String("logo_url", p.ui.LogoURL),
		zap.String("logo_description", p.ui.LogoDescription),
		zap.Any("action_endpoint", p.ui.ActionEndpoint),
		zap.Any("private_links", p.ui.PrivateLinks),
		zap.Any("realms", p.ui.Realms),
		zap.String("theme", p.config.UI.Theme),
		zap.String("language", translate.GetLanguageCode(p.ui.Language)),
	)

	return nil
}

func (p *Portal) configureUserTransformer() error {
	if len(p.config.UserTransformerConfigs) == 0 {
		return nil
	}

	p.logger.Debug(
		"Configuring user transforms",
		zap.String("portal_name", p.config.Name),
		zap.String("portal_id", p.id),
	)

	tr, err := transformer.NewFactory(p.config.UserTransformerConfigs)
	if err != nil {
		return err
	}
	p.transformer = tr

	p.logger.Debug(
		"Configured user transforms",
		zap.String("portal_name", p.config.Name),
		zap.String("portal_id", p.id),
		zap.Any("transforms", p.config.UserTransformerConfigs),
	)
	return nil
}

// AddUserRegistry attaches a selected, ready registry before the portal serves
// requests. The caller retains its lifecycle. External providers are immutable;
// the legacy local provider may acquire its omitted realm during this setup.
func (p *Portal) AddUserRegistry(userRegistry registry.Provider) error {
	if userRegistry == nil {
		return fmt.Errorf("user registry is nil")
	}
	if !slices.Contains(p.config.UserRegistries, userRegistry.GetName()) {
		return fmt.Errorf("user registry is not selected by auth portal")
	}
	storeName := userRegistry.GetIdentityStoreName()
	realm, found := p.GetIdentityStoreNames()[storeName]
	if !found {
		return fmt.Errorf("user registry identity store is not selected by auth portal")
	}
	if _, exists := p.userRegistries[storeName]; exists {
		return fmt.Errorf("auth portal has multiple user registries supporting the same identity store")
	}
	if local, ok := userRegistry.(*registry.LocalUserRegistryProvider); ok && local.RealmName == "" {
		local.SetRealmName(realm)
	}
	if userRegistry.GetRealmName() != realm {
		return fmt.Errorf("user registry realm does not match identity store")
	}
	if p.userRegistries == nil {
		p.userRegistries = make(map[string]registry.Provider)
	}
	p.userRegistries[storeName] = userRegistry
	if err := p.configureLoginIcons(); err != nil {
		delete(p.userRegistries, storeName)
		return err
	}
	p.logger.Debug("Configured user registration",
		zap.String("portal_name", p.config.Name),
		zap.String("portal_id", p.id),
		zap.Any("user_registry", userRegistry.AsMap()))
	return nil
}

// GetIdentityStoreNames returns a list of existing identity stores.
func (p *Portal) GetIdentityStoreNames() map[string]string {
	var m map[string]string
	for _, store := range p.identityStores {
		if m == nil {
			m = make(map[string]string)
		}
		m[store.GetName()] = store.GetRealm()
	}
	return m
}

// GetUserRegistryByRealmName returns UserRegistry by realm name.
func (p *Portal) GetUserRegistryByRealmName(realmName string) registry.Provider {
	if p.userRegistries == nil {
		return nil
	}

	for _, userRegistry := range p.userRegistries {
		identityStoreName := userRegistry.GetIdentityStoreName()
		for _, identityStore := range p.identityStores {
			if identityStore.GetName() != identityStoreName {
				continue
			}
			if identityStore.GetRealm() != realmName {
				continue
			}
			return userRegistry
		}
	}

	return nil
}

// GetAccessTokenCookieName returns the name of access_token cookie issued by the Portal.
func (p *Portal) GetAccessTokenCookieName() string {
	if p.config.TokenGrantorOptions == nil {
		return ""
	}
	return p.config.TokenGrantorOptions.AccessTokenCookieName
}
