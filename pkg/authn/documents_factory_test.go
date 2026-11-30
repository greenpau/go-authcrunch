package authn

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/greenpau/go-authcrunch/pkg/authn/documents"
	"github.com/greenpau/go-authcrunch/pkg/identity"
	"github.com/greenpau/go-authcrunch/pkg/storage"
)

type documentsFactoryHandle struct {
	documents.Backend
	id     string
	closed bool
}

func (h *documentsFactoryHandle) PortalID() string { return h.id }
func (h *documentsFactoryHandle) Close() error {
	h.closed = true
	return nil
}

func TestDocumentsFactoryOwnershipAndConfigSnapshot(t *testing.T) {
	config := documents.Config{Store: "vault", Realms: []string{"local"}}
	handle := &documentsFactoryHandle{id: strings.Repeat("A", 43)}
	store, err := openDocuments(func(_ context.Context, cfg documents.Config, name string) (documents.Backend, error) {
		if name != "portal" || cfg.Store != config.Store || cfg.Realms[0] != "local" {
			t.Fatal("factory received mismatched portal configuration")
		}
		cfg.Realms[0] = "changed"
		return handle, nil
	}, config, "portal")
	if err != nil || store != handle || handle.closed || config.Realms[0] != "local" {
		t.Fatalf("factory did not preserve the live runtime: %v", err)
	}
	portal := &Portal{documents: store}
	portal.Close()
	if !handle.closed {
		t.Fatal("portal did not close its factory-created store")
	}
	for _, tc := range []struct {
		name   string
		handle *documentsFactoryHandle
		err    error
	}{
		{name: "missing instance"},
		{name: "invalid portal id", handle: &documentsFactoryHandle{}},
		{name: "partial construction", handle: &documentsFactoryHandle{id: handle.id}, err: documents.ErrUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store, err := openDocuments(func(context.Context, documents.Config, string) (documents.Backend, error) {
				return tc.handle, tc.err
			}, config, "portal")
			if store != nil || err == nil || (tc.handle != nil && !tc.handle.closed) {
				t.Fatalf("factory failure leaked a handle: store=%v err=%v", store, err)
			}
		})
	}
}

func TestDocumentsPortableStorageErrors(t *testing.T) {
	if !errors.Is(documents.ErrUnavailable, storage.ErrUnavailable) ||
		!errors.Is(documents.ErrCommitUncertain, storage.ErrCommitUncertain) {
		t.Fatal("vault errors cannot cross identity storage boundaries")
	}
	if status := documentsStatus(documents.ErrUnavailable); status != http.StatusServiceUnavailable {
		t.Fatalf("portable availability error received HTTP %d", status)
	}
	err := errors.Join(identity.ErrRefreshIdentityDenied, documents.ErrCommitUncertain)
	if status := documentsStatus(err); status != http.StatusServiceUnavailable || !documentsCommitUncertain(err) {
		t.Fatalf("outer denial masked uncertain mutation: HTTP %d", status)
	}
	if status := documentsStatus(errors.Join(storage.ErrUnavailable, identity.ErrRefreshIdentityDenied)); status != http.StatusServiceUnavailable {
		t.Fatalf("outer identity storage failure received HTTP %d", status)
	}
}
