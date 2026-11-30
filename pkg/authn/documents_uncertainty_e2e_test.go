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
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/greenpau/go-authcrunch/pkg/identity"
	"github.com/greenpau/go-authcrunch/pkg/ids"
	"github.com/greenpau/go-authcrunch/pkg/requests"
	"github.com/greenpau/go-authcrunch/pkg/storage"
)

type uncertainDocumentsIdentity struct {
	ids.IdentityStore
	afterCommit, unavailable atomic.Bool
}

func (s *uncertainDocumentsIdentity) WithRefreshIdentity(ctx context.Context, proof requests.AuthenticationEvidence, apply func(identity.RefreshIdentity) error) error {
	if s.unavailable.Load() {
		return storage.ErrUnavailable
	}
	current := s.IdentityStore.(interface {
		WithRefreshIdentity(context.Context, requests.AuthenticationEvidence, func(identity.RefreshIdentity) error) error
	})
	if err := current.WithRefreshIdentity(ctx, proof, apply); err != nil {
		return err
	}
	if s.afterCommit.Load() {
		return errors.Join(storage.ErrCommitUncertain, identity.ErrRefreshIdentityDenied)
	}
	return nil
}

func TestE2EDocumentsOuterCommitUncertainty(t *testing.T) {
	f := newDocumentsE2E(t, "/auth", true)
	identity := &uncertainDocumentsIdentity{IdentityStore: f.store}
	f.mu.Lock()
	f.portal.Close()
	f.store = identity
	f.portal = f.newPortal()
	f.mu.Unlock()

	token := f.login(t, "alice")
	key := f.enroll(t, token)
	file := f.ready(t, token, key)
	identity.afterCommit.Store(true)
	result := documentsDecode[map[string]any](t, f.message(t, token, "file.delete", map[string]any{"id": file.ID}, http.StatusServiceUnavailable))
	if result["success"] != nil || result["code"] != "commit_uncertain" {
		t.Fatal("uncertain mutation reported success or changed its HTTP classification")
	}

	identity.afterCommit.Store(false)
	f.message(t, token, "file.fetch", map[string]any{"id": file.ID}, http.StatusNotFound)
	f.message(t, token, "key.fetch", nil, http.StatusOK)
	identity.unavailable.Store(true)
	result = documentsDecode[map[string]any](t, f.message(t, token, "bootstrap", nil, http.StatusServiceUnavailable))
	if result["code"] != "storage_unavailable" {
		t.Fatal("identity-store outage changed its HTTP classification")
	}
}
