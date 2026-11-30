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

// Package documentsfixture supplies storage for the File Vault TLS tests.
package documentsfixture

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

// documentsFixtureState retains the test vault across portal recreation. The
// Storage plugins qualify their own durable storage and transactions.
type documentsFixtureState struct {
	mu       sync.Mutex
	id       string
	bindings map[string][2]string
	keys     map[string]documents.Key
	files    map[string]*documentsFixtureFile
}

type documentsFixtureFile struct {
	file   documents.File
	chunks map[int][]byte
	shares map[string]documents.Envelope
}

type documentsFixtureStore struct {
	state  *documentsFixtureState
	limits documents.Config
}

// New creates a shared test backend for portal replacements.
// The second function returns the bytes retained for ciphertext verification.
func New() (documents.Factory, func() []byte) {
	state := &documentsFixtureState{
		id: documentsFixtureID(), bindings: make(map[string][2]string),
		keys: make(map[string]documents.Key), files: make(map[string]*documentsFixtureFile),
	}
	return state.open, state.retainedCiphertext
}

func documentsFixtureID() string {
	var raw [32]byte
	_, _ = rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func (s *documentsFixtureState) open(_ context.Context, limits documents.Config, _ string) (documents.Backend, error) {
	return &documentsFixtureStore{state: s, limits: limits}, nil
}

func (s *documentsFixtureState) retainedCiphertext() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	var raw []byte
	for _, file := range s.files {
		metadata, _ := base64.RawURLEncoding.DecodeString(file.file.Metadata)
		raw = append(raw, metadata...)
		for _, chunk := range file.chunks {
			raw = append(raw, chunk...)
		}
	}
	return raw
}

func (s *documentsFixtureStore) PortalID() string { return s.state.id }
func (s *documentsFixtureStore) Close() error     { return nil }

func (s *documentsFixtureStore) BindIdentity(_ context.Context, userID, backend, realm string) error {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	want := [2]string{backend, realm}
	if current, exists := s.state.bindings[userID]; exists {
		if current != want {
			return documents.ErrIdentityConflict
		}
		return nil
	}
	if len(s.state.bindings) >= s.limits.MaxKeys {
		return documents.ErrQuota
	}
	s.state.bindings[userID] = want
	return nil
}

func (s *documentsFixtureStore) RegisterKey(_ context.Context, userID string, key documents.Key) error {
	if err := documents.ValidateKey(userID, key); err != nil {
		return err
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if current, exists := s.state.keys[userID]; exists {
		if current.KeyID != key.KeyID || current.PublicKey != key.PublicKey || *current.Vault != *key.Vault {
			return documents.ErrConflict
		}
		return nil
	}
	vault := *key.Vault
	key.Vault = &vault
	s.state.keys[userID] = key
	return nil
}

func (s *documentsFixtureStore) GetKey(_ context.Context, requester, userID string) (documents.Key, error) {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	key, exists := s.state.keys[userID]
	if !exists {
		return documents.Key{}, documents.ErrNotFound
	}
	if requester == userID {
		vault := *key.Vault
		key.Vault = &vault
	} else {
		key.Vault = nil
	}
	return key, nil
}

func (s *documentsFixtureStore) ResetKey(_ context.Context, userID, expectedKeyID string) error {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	key, exists := s.state.keys[userID]
	if !exists {
		return nil
	}
	if key.KeyID != expectedKeyID {
		return documents.ErrConflict
	}
	delete(s.state.keys, userID)
	for id, file := range s.state.files {
		if file.file.Owner == userID {
			delete(s.state.files, id)
		} else {
			delete(file.shares, userID)
		}
	}
	return nil
}

func (s *documentsFixtureStore) Allocate(_ context.Context, userID string, size int64, chunks int) (documents.File, error) {
	const chunkSize = documents.ChunkSize + 16
	if size < 16 || size > s.limits.MaxFileBytes || chunks < 1 || chunks > 4096 ||
		size > int64(chunks)*chunkSize || size-int64(chunks-1)*chunkSize < 16 ||
		(chunks > 1 && size-int64(chunks-1)*chunkSize == 16) {
		return documents.File{}, documents.ErrInvalid
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if _, exists := s.state.keys[userID]; !exists {
		return documents.File{}, documents.ErrNotFound
	}
	now := time.Now().Unix()
	var owned int
	var ownedBytes, totalBytes int64
	for id, record := range s.state.files {
		file := record.file
		if file.State == "uploading" && file.ExpiresAt <= now {
			delete(s.state.files, id)
			continue
		}
		totalBytes += file.Size
		if file.Owner == userID {
			owned++
			ownedBytes += file.Size
		}
	}
	if owned >= s.limits.MaxUserFiles || len(s.state.files) >= s.limits.MaxTotalFiles ||
		ownedBytes+size > s.limits.MaxUserBytes || totalBytes+size > s.limits.MaxTotalBytes {
		return documents.File{}, documents.ErrQuota
	}
	file := documents.File{
		ID: documentsFixtureID(), Owner: userID, Size: size, Chunks: chunks,
		State: "uploading", CreatedAt: now, ExpiresAt: now + s.limits.UploadTTLSeconds,
	}
	s.state.files[file.ID] = &documentsFixtureFile{
		file: file, chunks: make(map[int][]byte), shares: make(map[string]documents.Envelope),
	}
	return file, nil
}

// fileFor runs under the fixture lock and detaches the requesting user's envelope.
func (s *documentsFixtureStore) fileFor(userID, id string, ownerOnly bool) (*documentsFixtureFile, documents.File, error) {
	record := s.state.files[id]
	if record == nil || (record.file.State == "uploading" && record.file.ExpiresAt <= time.Now().Unix()) {
		return nil, documents.File{}, documents.ErrNotFound
	}
	file := record.file
	if file.Owner == userID {
		if file.Envelope != nil {
			envelope := *file.Envelope
			file.Envelope = &envelope
		}
		return record, file, nil
	}
	envelope, shared := record.shares[userID]
	if ownerOnly || !shared {
		return nil, documents.File{}, documents.ErrNotFound
	}
	file.Envelope = &envelope
	return record, file, nil
}

func (s *documentsFixtureStore) GetFile(_ context.Context, userID, id string) (documents.File, error) {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	_, file, err := s.fileFor(userID, id, false)
	return file, err
}

func (s *documentsFixtureStore) ListFiles(_ context.Context, userID, after string) (documents.Page, error) {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	page := documents.Page{Files: []documents.File{}}
	for _, id := range slices.Sorted(maps.Keys(s.state.files)) {
		if id <= after {
			continue
		}
		_, file, err := s.fileFor(userID, id, false)
		if err != nil {
			continue
		}
		if len(page.Files) == 100 {
			page.Next = page.Files[99].ID
			break
		}
		file.Envelope, file.Metadata = nil, ""
		page.Files = append(page.Files, file)
	}
	return page, nil
}

func (s *documentsFixtureStore) PutManifest(_ context.Context, userID, id string, manifest documents.Manifest) error {
	if err := documents.ValidateManifest(manifest); err != nil {
		return err
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	record, file, err := s.fileFor(userID, id, true)
	if err != nil {
		return err
	}
	if file.Envelope != nil {
		if *file.Envelope == manifest.Envelope && file.Metadata == manifest.Metadata {
			return nil
		}
		return documents.ErrConflict
	}
	if file.State != "uploading" || s.state.keys[userID].KeyID != manifest.Envelope.KeyID {
		return documents.ErrConflict
	}
	record.file.Metadata, record.file.Envelope = manifest.Metadata, &manifest.Envelope
	return nil
}

func (s *documentsFixtureStore) PutChunk(_ context.Context, userID, id string, number int, ciphertext []byte) error {
	const chunkSize = documents.ChunkSize + 16
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	record, file, err := s.fileFor(userID, id, true)
	if err != nil {
		return err
	}
	if number < 0 || number >= file.Chunks {
		return documents.ErrInvalid
	}
	want := int64(chunkSize)
	if number == file.Chunks-1 {
		want = file.Size - int64(number)*chunkSize
	}
	if int64(len(ciphertext)) != want {
		return documents.ErrInvalid
	}
	if previous, exists := record.chunks[number]; exists {
		if bytes.Equal(previous, ciphertext) {
			return nil
		}
		return documents.ErrConflict
	}
	if file.State != "uploading" {
		return documents.ErrConflict
	}
	record.chunks[number] = bytes.Clone(ciphertext)
	return nil
}

func (s *documentsFixtureStore) GetChunk(_ context.Context, userID, id string, number int) ([]byte, error) {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	record, file, err := s.fileFor(userID, id, false)
	if err != nil {
		return nil, err
	}
	if file.State != "ready" || record.chunks[number] == nil {
		return nil, documents.ErrNotFound
	}
	return bytes.Clone(record.chunks[number]), nil
}

func (s *documentsFixtureStore) Commit(_ context.Context, userID, id string) error {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	record, file, err := s.fileFor(userID, id, true)
	if err != nil {
		return err
	}
	if file.Envelope == nil || len(record.chunks) != file.Chunks {
		return documents.ErrConflict
	}
	record.file.State, record.file.ExpiresAt = "ready", 0
	return nil
}

func (s *documentsFixtureStore) Share(_ context.Context, userID, id, recipient string, envelope documents.Envelope) error {
	if !documents.ValidUserID(recipient) || recipient == userID || documents.ValidateEnvelope(envelope) != nil {
		return documents.ErrInvalid
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	record, file, err := s.fileFor(userID, id, true)
	if err != nil {
		return err
	}
	if file.State != "ready" || s.state.keys[recipient].KeyID != envelope.KeyID {
		return documents.ErrConflict
	}
	if prior, exists := record.shares[recipient]; exists {
		if prior == envelope {
			return nil
		}
		return documents.ErrConflict
	}
	if len(record.shares) >= s.limits.MaxRecipients {
		return documents.ErrQuota
	}
	record.shares[recipient] = envelope
	return nil
}

func (s *documentsFixtureStore) Recipients(_ context.Context, userID, id string) ([]string, error) {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	record, _, err := s.fileFor(userID, id, true)
	if err != nil {
		return nil, err
	}
	return append([]string{}, slices.Sorted(maps.Keys(record.shares))...), nil
}

func (s *documentsFixtureStore) Revoke(_ context.Context, userID, id, recipient string) error {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	record, _, err := s.fileFor(userID, id, true)
	if err != nil {
		return err
	}
	delete(record.shares, recipient)
	return nil
}

func (s *documentsFixtureStore) Delete(_ context.Context, userID, id string) error {
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if _, _, err := s.fileFor(userID, id, true); err != nil {
		return err
	}
	delete(s.state.files, id)
	return nil
}
