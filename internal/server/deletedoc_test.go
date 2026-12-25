package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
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
		audit, err := p.f.store.Exec(context.Background(), "UPDATE audit SET level = level WHERE event = ?", "shared space deleted")
		if err != nil || audit != 1 {
			t.Fatalf("audit entries: %v %v", audit, err)
		}
	})
}
