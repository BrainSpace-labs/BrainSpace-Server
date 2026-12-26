package server

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestTheOwnerDeletesASharedSpace(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		used := func() (n int64) {
			var me struct{ UsedBytes int64 }
			if err := json.Unmarshal(p.ada.expect(200, "GET", "/me", nil), &me); err != nil {
				t.Fatal(err)
			}
			return me.UsedBytes
		}
		p.ada.expect(200, "POST", "/docs/user/updates", []byte("mine"))
		p.ada.expect(200, "POST", "/docs/d-11111111/updates", []byte("a deck"))
		p.ada.expect(204, "PUT", "/docs/"+space+"/media/"+strings.Repeat("a", 64), []byte("an image"))
		p.ada.makeLink(linkID(1), "write", nil, nil)
		p.bob.join(200, linkID(1), keyID)
		p.ada.expect(202, "PUT", "/docs/"+space+"/members/carol?invite=1", []byte(`{"role":"read","keys":[]}`))

		held := used()
		p.bob.expect(403, "DELETE", "/docs/"+space, nil)
		p.dave.expect(404, "DELETE", "/docs/"+space, nil)
		p.ada.expect(403, "DELETE", "/docs/user", nil)
		p.ada.expect(403, "DELETE", "/docs/d-11111111", nil)
		if p.bob.roleIn(space) != "write" {
			t.Fatal("a refused deletion changed something")
		}

		member, owner, invited := listenTo(t, p.bob), listenTo(t, p.ada), listenTo(t, p.carol)
		p.ada.expect(204, "DELETE", "/docs/"+space, nil)
		member("event: doc\ndata: " + space)
		owner("event: doc\ndata: " + space)
		invited("event: invitations")

		if got := held - used(); got != int64(len("first")+len("an image")+len(sealedKeys)) {
			t.Fatalf("the owner's storage went down by %d", got)
		}
		if left, _ := filepath.Glob(filepath.Join(p.f.cfg.DataDir, "media", "*", "*")); len(left) != 0 {
			t.Fatalf("images left: %v", left)
		}
		if left, err := p.f.store.MediaCleanups(context.Background()); err != nil || len(left) != 0 {
			t.Fatalf("cleanups left: %v %v", left, err)
		}
		for _, s := range []*session{p.ada, p.bob} {
			s.expect(404, "GET", "/docs/"+space+"/updates", nil)
			if s.roleIn(space) != "" {
				t.Fatal("the space is still listed")
			}
		}
		if got := string(p.carol.expect(200, "GET", "/invitations", nil)); strings.Contains(got, space) {
			t.Fatalf("carol is still invited: %s", got)
		}
		p.dave.join(404, linkID(1), keyID)
		p.ada.expect(404, "DELETE", "/docs/"+space, nil)
		for _, s := range []*session{p.ada, p.bob} {
			s.expect(404, "POST", "/docs/"+space+"/updates", []byte("written offline"))
			s.expect(404, "PUT", "/docs/"+space+"/media/"+strings.Repeat("a", 64), []byte("an image"))
			s.expect(404, "PUT", "/docs/"+space+"/keys/"+keyID, ownKey(map[*session]string{p.ada: "ada", p.bob: "bob"}[s]))
			if s.roleIn(space) != "" {
				t.Fatal("a late upload brought the space back")
			}
		}
		audit, err := p.f.store.Exec(context.Background(), "UPDATE audit SET level = level WHERE event = ?", "shared space deleted")
		if err != nil || audit != 1 {
			t.Fatalf("audit entries: %v %v", audit, err)
		}
	})
}

func TestALateUploadDoesNotBringASpaceBack(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		ctx := context.Background()
		late := func(s *session, want int, doc string) {
			t.Helper()
			s.expect(want, "POST", "/docs/"+doc+"/updates", []byte("written offline"))
		}
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", shareBody("write", keyID))
		p.ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
		p.ada.expect(204, "DELETE", "/docs/"+space+"/members/bob", nil)
		p.ada.expect(204, "DELETE", "/docs/"+deck+"/members/bob", nil)
		late(p.bob, 404, space)
		late(p.bob, 200, deck)

		p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", shareBody("write", keyID))
		late(p.bob, 200, space)
		p.ada.makeLink(linkID(1), "write", nil, nil)

		ada, err := p.f.store.UserByName(ctx, "ada")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DeleteAccount(ctx, p.f.store, p.f.cfg.DataDir, ada.ID); err != nil {
			t.Fatal(err)
		}
		late(p.bob, 404, space)
		late(p.carol, 200, space)
		p.carol.expect(409, "PUT", "/docs/"+space+"/links/"+linkID(1), linkBody("write", goodProof, nil, nil))
	})
}

func TestDeletingASpaceDuringUploads(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		for n := range 20 {
			doc := fmt.Sprintf("s-%08x-2222-4333-8444-555555555555", n)
			p.ada.expect(200, "POST", "/docs/"+doc+"/updates", []byte("first"))
			var wg sync.WaitGroup
			for image := range 6 {
				wg.Go(func() {
					if status, _, _ := p.ada.call("PUT", fmt.Sprintf("/docs/%s/media/%064x", doc, image), []byte("an image")); status != 204 && status != 404 {
						t.Errorf("an upload while the space is deleted: %d", status)
					}
				})
			}
			wg.Go(func() {
				if status, _, _ := p.ada.call("PUT", "/docs/"+doc+"/snapshot?upto=1", []byte("a snapshot")); status != 204 && status != 404 {
					t.Errorf("a snapshot while the space is deleted: %d", status)
				}
			})
			wg.Go(func() { p.ada.expect(204, "DELETE", "/docs/"+doc, nil) })
			wg.Wait()
		}
	})
}
