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

package documents_test

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"testing"

	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
)

// The checked-in vector was emitted by the portable Web Crypto module. This
// independent Go consumer verifies its vault, key agreement, KDF, AAD and tags.
func TestProtocolWebCryptoInteroperability(t *testing.T) {
	raw, err := os.ReadFile("testdata/protocol.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Bootstrap struct {
			Portal string `json:"portal_id"`
			UserID string `json:"user_id"`
		}
		Registration          documents.Key
		Recovery              string `json:"recoveryKey"`
		File                  documents.File
		Plaintext, Ciphertext string
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	if err := documents.ValidateKey(v.Bootstrap.UserID, v.Registration); err != nil {
		t.Fatal("wire registration did not pass shared validation", err)
	}
	manifest := documents.Manifest{Metadata: v.File.Metadata, Envelope: *v.File.Envelope}
	if err := documents.ValidateManifest(manifest); err != nil {
		t.Fatal("wire manifest did not pass shared validation", err)
	}
	decode := func(s string) []byte {
		b, err := base64.RawURLEncoding.Strict().DecodeString(s)
		if err != nil {
			t.Fatal("vector encoding")
		}
		return b
	}
	ctx := func(parts ...string) []byte {
		b, _ := json.Marshal(append([]string{documents.Protocol}, parts...))
		return b
	}
	open := func(material, salt, info, nonce, ciphertext []byte) []byte {
		key, err := hkdf.Key(sha256.New, material, salt, string(info), 32)
		if err != nil {
			t.Fatal(err)
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		result, err := aead.Open(nil, nonce, ciphertext, info)
		if err != nil {
			t.Fatal("independent vector authentication failed")
		}
		return result
	}
	vault := v.Registration.Vault
	scalar := open(decode(v.Recovery), decode(vault.Salt), ctx("vault", v.Bootstrap.Portal, v.Bootstrap.UserID, v.Registration.KeyID), decode(vault.Nonce), decode(vault.Ciphertext))
	private, err := ecdh.P256().NewPrivateKey(scalar)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(private.PublicKey().Bytes(), decode(v.Registration.PublicKey)) {
		t.Fatal("vault private/public mismatch")
	}
	ephemeral, err := ecdh.P256().NewPublicKey(decode(v.File.Envelope.EphemeralKey))
	if err != nil {
		t.Fatal(err)
	}
	shared, err := private.ECDH(ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	fileCtx := func(purpose string, extra ...string) []byte {
		return ctx(append([]string{purpose, v.Bootstrap.Portal, v.File.Owner, v.File.ID, strconv.FormatInt(v.File.Size, 10), strconv.Itoa(v.File.Chunks)}, extra...)...)
	}
	salt := sha256.Sum256([]byte(documents.Protocol))
	nonce := make([]byte, 12)
	key := open(shared, salt[:], fileCtx("envelope", v.Bootstrap.UserID, v.Registration.KeyID, v.File.Envelope.EphemeralKey), nonce, decode(v.File.Envelope.Ciphertext))
	plain := open(key, salt[:], fileCtx("chunk", "0"), nonce, decode(v.Ciphertext))
	if !bytes.Equal(plain, decode(v.Plaintext)) {
		t.Fatal("independent plaintext mismatch")
	}
	metadata := open(key, salt[:], fileCtx("metadata"), nonce, decode(v.File.Metadata))
	var name struct{ Name string }
	if json.Unmarshal(metadata, &name) != nil || name.Name != "private-report.txt" {
		t.Fatal("metadata interoperability failed")
	}
}

func TestDocumentsCanonicalProtocolValidation(t *testing.T) {
	const owner = "00000000-0000-0000-0000-000000000001"
	const other = "00000000-0000-0000-0000-000000000002"
	encoded := func(size int) string { return base64.RawURLEncoding.EncodeToString(make([]byte, size)) }
	private, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := private.PublicKey().Bytes()
	fingerprint := sha256.Sum256(public)
	key := documents.Key{
		UserID: owner, KeyID: base64.RawURLEncoding.EncodeToString(fingerprint[:]), PublicKey: base64.RawURLEncoding.EncodeToString(public),
		Vault: &documents.Vault{Salt: encoded(32), Nonce: encoded(12), Ciphertext: encoded(48)},
	}
	require := func(t *testing.T, got, want error) {
		t.Helper()
		if !errors.Is(got, want) {
			t.Fatalf("error %v, want %v", got, want)
		}
	}
	envelope := documents.Envelope{KeyID: key.KeyID, EphemeralKey: key.PublicKey, Ciphertext: encoded(48)}
	require(t, documents.ValidateKey(owner, key), nil)
	require(t, documents.ValidateEnvelope(envelope), nil)
	for name, update := range map[string]func(*documents.Key){
		"identity":    func(key *documents.Key) { key.UserID = other },
		"vault":       func(key *documents.Key) { key.Vault = nil },
		"fingerprint": func(key *documents.Key) { key.KeyID = encoded(32) },
		"point shape": func(key *documents.Key) { key.PublicKey = encoded(64) },
		"point curve": func(key *documents.Key) { key.PublicKey = encoded(65) },
		"salt":        func(key *documents.Key) { key.Vault.Salt = encoded(31) },
		"nonce":       func(key *documents.Key) { key.Vault.Nonce = "invalid+base64" },
		"ciphertext":  func(key *documents.Key) { key.Vault.Ciphertext += "=" },
	} {
		t.Run(name, func(t *testing.T) {
			invalid := key
			vault := *key.Vault
			invalid.Vault = &vault
			update(&invalid)
			require(t, documents.ValidateKey(owner, invalid), documents.ErrInvalid)
		})
	}
	for _, invalid := range []documents.Envelope{
		{KeyID: "bad", EphemeralKey: envelope.EphemeralKey, Ciphertext: envelope.Ciphertext},
		{KeyID: envelope.KeyID, EphemeralKey: encoded(65), Ciphertext: envelope.Ciphertext},
		{KeyID: envelope.KeyID, EphemeralKey: envelope.EphemeralKey, Ciphertext: encoded(47)},
	} {
		require(t, documents.ValidateEnvelope(invalid), documents.ErrInvalid)
	}
	for _, size := range []int{16, 32768} {
		require(t, documents.ValidateManifest(documents.Manifest{Metadata: encoded(size), Envelope: envelope}), nil)
	}
	for _, invalid := range []documents.Manifest{
		{Metadata: encoded(15), Envelope: envelope},
		{Metadata: encoded(32769), Envelope: envelope},
		{Metadata: encoded(16), Envelope: documents.Envelope{}},
	} {
		require(t, documents.ValidateManifest(invalid), documents.ErrInvalid)
	}
}
