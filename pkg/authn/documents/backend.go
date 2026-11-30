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

package documents

import (
	"context"

	"github.com/greenpau/go-authcrunch/pkg/storage"
)

// ErrUnavailable indicates that the operation could not establish its result.
var ErrUnavailable error = backendError{"documents storage unavailable", storage.ErrUnavailable}

// ErrCommitUncertain indicates that a mutation may already have committed.
// Reconcile through authenticated reads before retrying a non-idempotent write.
var ErrCommitUncertain error = backendError{"documents transaction outcome uncertain", storage.ErrCommitUncertain}

type backendError struct {
	message string
	kind    error
}

func (e backendError) Error() string { return e.message }
func (e backendError) Unwrap() error { return e.kind }

// Backend persists encrypted File Vault records in one bound portal. Callers
// authenticate and transactionally revalidate the caller before binding its
// identity and invoking an operation. Backends preserve immutable ownership,
// quotas, share visibility, and atomic state transitions across callers.
// PortalID is stable across opens. Close is called after requests drain.
type Backend interface {
	PortalID() string
	BindIdentity(ctx context.Context, userID, backend, realm string) error
	RegisterKey(ctx context.Context, userID string, key Key) error
	GetKey(ctx context.Context, requester, userID string) (Key, error)
	ResetKey(ctx context.Context, userID, expectedKeyID string) error
	Allocate(ctx context.Context, userID string, size int64, chunks int) (File, error)
	GetFile(ctx context.Context, userID, id string) (File, error)
	ListFiles(ctx context.Context, userID, after string) (Page, error)
	PutManifest(ctx context.Context, userID, id string, manifest Manifest) error
	PutChunk(ctx context.Context, userID, id string, number int, ciphertext []byte) error
	GetChunk(ctx context.Context, userID, id string, number int) ([]byte, error)
	Commit(ctx context.Context, userID, id string) error
	Share(ctx context.Context, userID, id, recipient string, envelope Envelope) error
	Recipients(ctx context.Context, userID, id string) ([]string, error)
	Revoke(ctx context.Context, userID, id, recipient string) error
	Delete(ctx context.Context, userID, id string) error
	Close() error
}

// Factory opens a fresh portal-owned handle for the normalized File Vault
// configuration and portal name. It must reject an incompatible existing
// binding and leave a failed construction without a published handle.
type Factory func(ctx context.Context, config Config, portalName string) (Backend, error)
