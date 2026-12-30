package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

func wrappedFor(names ...string) []byte {
	body := map[string]string{}
	for _, name := range names {
		body[name] = base64.StdEncoding.EncodeToString([]byte("the key wrapped for " + name))
	}
	raw, _ := json.Marshal(body)
	return raw
}

func (s *session) expectKeyOutdated(method, path string, body []byte, key string) {
	s.f.t.Helper()
	status, data, _ := s.call(method, path, body, "X-Key", key)
	if status != 409 || !strings.Contains(string(data), `"code":"key-outdated"`) {
		s.f.t.Fatalf("%s %s under the key %s: %d %s, want 409 with the code key-outdated", method, path, key, status, data)
	}
}

func (s *session) mediaIDs(doc string, ids ...string) []string {
	s.f.t.Helper()
	query, _ := json.Marshal(ids)
	var out []string
	if err := json.Unmarshal(s.expect(200, "POST", "/docs/"+doc+"/media/query", query), &out); err != nil {
		s.f.t.Fatal(err)
	}
	return out
}

func (s *session) usedBytes() int64 {
	s.f.t.Helper()
	var me struct{ UsedBytes int64 }
	if err := json.Unmarshal(s.expect(200, "GET", "/me", nil), &me); err != nil {
		s.f.t.Fatal(err)
	}
	return me.UsedBytes
}

func TestKeyFenceWrites(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		writes := []struct {
			name   string
			want   int
			member bool
			do     func(s *session, key string, n int) (int, []byte)
		}{
			{
				name: "updates", want: 200, member: true,
				do: func(s *session, key string, n int) (int, []byte) {
					status, data, _ := s.call("POST", "/docs/"+space+"/updates", []byte(fmt.Sprintf("update %d", n)), "X-Key", key)
					return status, data
				},
			},
			{
				name: "snapshot", want: 204, member: false,
				do: func(s *session, key string, n int) (int, []byte) {
					status, data, _ := s.call("PUT", "/docs/"+space+"/snapshot?upto=1", []byte(fmt.Sprintf("snapshot %d", n)), "X-Key", key)
					return status, data
				},
			},
			{
				name: "media", want: 204, member: true,
				do: func(s *session, key string, n int) (int, []byte) {
					status, data, _ := s.call("PUT", fmt.Sprintf("/docs/%s/media/%064x", space, n), []byte(fmt.Sprintf("image %d", n)), "X-Key", key)
					return status, data
				},
			},
		}
		for _, w := range writes {
			t.Run(w.name, func(t *testing.T) {
				p := spaceOwners(t, database, nil)
				p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", shareBody("write", keyID))

				if status, data := w.do(p.ada, keyID, 1); status != w.want {
					t.Fatalf("the owner's write under the current key: %d %s", status, data)
				}
				if w.member {
					if status, data := w.do(p.bob, keyID, 2); status != w.want {
						t.Fatalf("a member's write under the current key: %d %s", status, data)
					}
				}

				p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+newKeyID, wrappedFor("ada", "bob"))

				if status, data := w.do(p.ada, newKeyID, 3); status != w.want {
					t.Fatalf("the owner's write under the new key: %d %s", status, data)
				}
				if w.member {
					if status, data := w.do(p.bob, newKeyID, 4); status != w.want {
						t.Fatalf("a member's write under the new key: %d %s", status, data)
					}
				}

				images := make([]string, 0, 8)
				for n := 1; n <= 8; n++ {
					images = append(images, fmt.Sprintf("%064x", n))
				}
				updatesBefore := p.ada.updates(space, 0)
				mediaBefore := p.ada.mediaIDs(space, images...)
				usedBefore := p.ada.usedBytes()

				who := []*session{p.ada}
				if w.member {
					who = append(who, p.bob)
				}
				for i, s := range who {
					status, data := w.do(s, keyID, 5+i)
					if status != 409 || !strings.Contains(string(data), `"code":"key-outdated"`) {
						t.Fatalf("the write under the outdated key: %d %s, want 409 key-outdated", status, data)
					}
				}
				if status, data := w.do(p.ada, "cccccccccccccccc", 7); status != 409 || !strings.Contains(string(data), `"code":"key-outdated"`) {
					t.Fatalf("the write under a key never uploaded: %d %s, want 409 key-outdated", status, data)
				}

				if got := p.ada.updates(space, 0); !maps.Equal(got, updatesBefore) {
					t.Fatalf("a refused write changed the updates: %v, was %v", got, updatesBefore)
				}
				if got := p.ada.mediaIDs(space, images...); !slices.Equal(got, mediaBefore) {
					t.Fatalf("a refused write changed the images: %v, was %v", got, mediaBefore)
				}
				if got := p.ada.usedBytes(); got != usedBefore {
					t.Fatalf("a refused write changed the used bytes: %d, was %d", got, usedBefore)
				}
			})
		}
	})
}

func TestKeyFenceRekey(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", shareBody("write", keyID))
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/carol", shareBody("write", keyID))
		oldImage, newImage := fmt.Sprintf("%064x", 1), fmt.Sprintf("%064x", 2)
		p.ada.expect(204, "PUT", "/docs/"+space+"/media/"+oldImage, []byte("the image"), "X-Key", keyID)

		p.ada.expect(204, "DELETE", "/docs/"+space+"/members/bob", nil)
		p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+newKeyID, wrappedFor("ada", "carol"))

		p.ada.expect(204, "PUT", "/docs/"+space+"/media/"+newImage, []byte("the image"), "X-Key", newKeyID)
		p.ada.expect(204, "PUT", "/docs/"+space+"/snapshot?upto=1", []byte("the snapshot"), "X-Key", newKeyID)
		p.ada.expect(204, "DELETE", "/docs/"+space+"/media/"+oldImage, nil)

		p.carol.expect(200, "POST", "/docs/"+space+"/updates", []byte("carol under the new key"), "X-Key", newKeyID)
		p.carol.expectKeyOutdated("POST", "/docs/"+space+"/updates", []byte("carol under the old key"), keyID)

		p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+newKeyID, wrappedFor("ada", "carol"))
		p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+keyID, wrappedFor("ada", "carol"))
		p.carol.expect(200, "POST", "/docs/"+space+"/updates", []byte("carol again under the new key"), "X-Key", newKeyID)
		p.carol.expectKeyOutdated("POST", "/docs/"+space+"/updates", []byte("carol again under the old key"), keyID)
	})
}

// Without a sleep between the uploads: a new key wins even within the same millisecond.
func TestKeyFenceManyKeysInQuickSuccession(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		ids := make([]string, 0, 20)
		for n := 20; n > 10; n-- {
			ids = append(ids, fmt.Sprintf("%016x", n))
		}
		for _, n := range []int{7, 2, 9, 4, 1, 10, 5, 8, 3, 6} {
			ids = append(ids, fmt.Sprintf("%016x", n))
		}
		refused := []string{keyID}
		for _, id := range ids {
			p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+id, ownKey("ada"))
			p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("under "+id), "X-Key", id)
			for _, old := range refused {
				p.ada.expectKeyOutdated("POST", "/docs/"+space+"/updates", []byte("under "+old), old)
			}
			refused = append(refused, id)
		}

		for _, n := range []int{32, 30, 34, 31, 33} {
			id := fmt.Sprintf("%016x", n)
			p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+id, ownKey("ada"))
			refused = append(refused, id)
		}
		last := refused[len(refused)-1]
		p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("under the last key"), "X-Key", last)
		for _, old := range refused[:len(refused)-1] {
			p.ada.expectKeyOutdated("POST", "/docs/"+space+"/updates", []byte("under "+old), old)
		}
	})
}

func TestKeyFenceAWriterOwnKey(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", shareBody("write", keyID))
		const bobKey = "dddddddddddddddd"
		p.bob.expect(204, "PUT", "/docs/"+space+"/keys/"+bobKey, ownKey("bob"))

		p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("ada under the document's key"), "X-Key", keyID)
		p.bob.expect(200, "POST", "/docs/"+space+"/updates", []byte("bob under the document's key"), "X-Key", keyID)
		p.bob.expectKeyOutdated("POST", "/docs/"+space+"/updates", []byte("bob under his own key"), bobKey)
		p.ada.expectKeyOutdated("POST", "/docs/"+space+"/updates", []byte("ada under bob's key"), bobKey)
	})
}

func TestKeyFenceNoHeaderBadHeaderAndKeylessDoc(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		image := func(n int) string { return fmt.Sprintf("%064x", n) }

		p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("without a key"))
		p.ada.expect(204, "PUT", "/docs/"+space+"/media/"+image(1), []byte("image"))
		p.ada.expect(204, "PUT", "/docs/"+space+"/snapshot?upto=1", []byte("snapshot"))
		p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+newKeyID, ownKey("ada"))
		p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("without a key after the rekey"))
		p.ada.expect(204, "PUT", "/docs/"+space+"/media/"+image(2), []byte("image"))
		p.ada.expect(204, "PUT", "/docs/"+space+"/snapshot?upto=3", []byte("snapshot"))

		for _, bad := range []string{"short", "not-a-key", "ABCDEF12", "1234567g", strings.Repeat("a", 65)} {
			for _, w := range []struct{ method, path string }{
				{"POST", "/docs/" + space + "/updates"},
				{"PUT", "/docs/" + space + "/snapshot?upto=3"},
				{"PUT", "/docs/" + space + "/media/" + image(3)},
			} {
				status, data, _ := p.ada.call(w.method, w.path, []byte("x"), "X-Key", bad)
				if status != 400 {
					t.Errorf("%s %s with X-Key %q: %d %s, want 400", w.method, w.path, bad, status, data)
				}
			}
		}

		p.ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("under any key"), "X-Key", keyID)
		p.ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("under another key"), "X-Key", "cccccccccccccccc")
		p.ada.expect(204, "PUT", "/docs/"+deck+"/media/"+image(9), []byte("image"), "X-Key", newKeyID)
		p.ada.expect(204, "PUT", "/docs/"+deck+"/snapshot?upto=2", []byte("snapshot"), "X-Key", "dddddddddddddddd")
		p.ada.expect(400, "POST", "/docs/"+deck+"/updates", []byte("x"), "X-Key", "short")
	})
}

func TestKeyFenceAStoredImageUploadedAgain(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", shareBody("write", keyID))
		image, bobsImage := fmt.Sprintf("%064x", 1), fmt.Sprintf("%064x", 2)
		p.ada.expect(204, "PUT", "/docs/"+space+"/media/"+image, []byte("image bytes"), "X-Key", keyID)
		p.ada.expect(204, "PUT", "/docs/"+space+"/media/"+image, []byte("image bytes"), "X-Key", keyID)
		p.bob.expect(204, "PUT", "/docs/"+space+"/media/"+bobsImage, []byte("bob's image"), "X-Key", keyID)

		p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+newKeyID, wrappedFor("ada", "bob"))
		p.ada.expectKeyOutdated("PUT", "/docs/"+space+"/media/"+image, []byte("image bytes"), keyID)
		p.bob.expectKeyOutdated("PUT", "/docs/"+space+"/media/"+bobsImage, []byte("bob's image"), keyID)

		if got := string(p.ada.expect(200, "GET", "/docs/"+space+"/media/"+image, nil)); got != "image bytes" {
			t.Fatalf("the image after the refused upload: %q", got)
		}
		p.ada.expect(204, "PUT", "/docs/"+space+"/media/"+image, []byte("other bytes"), "X-Key", newKeyID)
		if got := string(p.ada.expect(200, "GET", "/docs/"+space+"/media/"+image, nil)); got != "image bytes" {
			t.Fatalf("the image after the re-upload under the current key: %q", got)
		}
	})
}

func TestKeyFenceConcurrentWritesAndRekey(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		type answer struct {
			body   string
			status int
			data   []byte
		}
		const writers = 8
		answers := make(chan answer, writers)
		keyStatus := make(chan int, 1)
		var wg sync.WaitGroup
		for i := range writers {
			wg.Go(func() {
				body := fmt.Sprintf("concurrent update %d", i)
				status, data, _ := p.ada.call("POST", "/docs/"+space+"/updates", []byte(body), "X-Key", keyID)
				answers <- answer{body, status, data}
			})
		}
		wg.Go(func() {
			status, _, _ := p.ada.call("PUT", "/docs/"+space+"/keys/"+newKeyID, ownKey("ada"))
			keyStatus <- status
		})
		wg.Wait()
		close(answers)
		if status := <-keyStatus; status != 204 {
			t.Fatalf("the key upload: %d", status)
		}

		want := map[string]int{"first": 1}
		for a := range answers {
			switch a.status {
			case 200:
				want[a.body]++
			case 409:
				if !strings.Contains(string(a.data), `"code":"key-outdated"`) {
					t.Errorf("a refused write answers %s", a.data)
				}
			default:
				t.Errorf("a concurrent write: %d %s", a.status, a.data)
			}
		}

		for i := range 4 {
			body := fmt.Sprintf("later update %d", i)
			status, data, _ := p.ada.call("POST", "/docs/"+space+"/updates", []byte(body), "X-Key", keyID)
			if status != 409 || !strings.Contains(string(data), `"code":"key-outdated"`) {
				t.Fatalf("a write under the old key after the rekey: %d %s", status, data)
			}
		}
		p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("under the new key"), "X-Key", newKeyID)
		want["under the new key"]++

		updates := p.ada.updates(space, 0)
		have := map[string]int{}
		for _, body := range updates {
			have[body]++
		}
		if !maps.Equal(have, want) {
			t.Fatalf("the document holds %v, the writes answered with 200 were %v", have, want)
		}
		for seq := int64(1); seq <= int64(len(updates)); seq++ {
			if _, ok := updates[seq]; !ok {
				t.Errorf("the update number %d is missing, a refusal used it up", seq)
			}
		}
	})
}

func TestKeyFenceInfoListsTheFeature(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		f := start(t, database, nil)
		if info := string(mustGet(t, f.server.URL+"/api/v1/info")); !strings.Contains(info, `"key-fence"`) {
			t.Fatalf("info does not list the feature key-fence: %s", info)
		}
	})
}

// The handlers check the key before they read the body. A rekey may finish after that, so the store checks again.
func TestKeyFenceHoldsInTheStore(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		ctx := context.Background()
		ada, err := p.f.store.UserByName(ctx, "ada")
		if err != nil {
			t.Fatal(err)
		}
		doc, err := p.f.store.Doc(ctx, ada.ID, space)
		if err != nil {
			t.Fatal(err)
		}
		p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+newKeyID, ownKey("ada"))
		used, image := p.ada.usedBytes(), strings.Repeat("a", 64)

		if _, err := p.f.store.AddUpdate(ctx, doc, keyID, []byte("late"), 0); !errors.Is(err, store.ErrKeyOutdated) {
			t.Errorf("an update: %v", err)
		}
		if err := p.f.store.Snapshot(ctx, doc, keyID, 1, []byte("late"), 0); !errors.Is(err, store.ErrKeyOutdated) {
			t.Errorf("a snapshot: %v", err)
		}
		if added, err := p.f.store.AddMedia(ctx, doc, keyID, image, 4, 0); added || !errors.Is(err, store.ErrKeyOutdated) {
			t.Errorf("an image: %v %v", added, err)
		}
		if got := p.ada.updates(space, 0); !maps.Equal(got, map[int64]string{1: "first"}) {
			t.Errorf("the updates after the refusals: %v", got)
		}
		if got := p.ada.mediaIDs(space, image); len(got) != 0 || p.ada.usedBytes() != used {
			t.Errorf("the refusals stored something: images %v, %d bytes used, was %d", got, p.ada.usedBytes(), used)
		}
	})
}

func (s *session) firstKey(doc string) string {
	s.f.t.Helper()
	var keys []wireKey
	if err := json.Unmarshal(s.expect(200, "GET", "/docs/"+doc+"/keys", nil), &keys); err != nil || len(keys) == 0 {
		s.f.t.Fatalf("the keys: %v %v", keys, err)
	}
	return keys[0].ID
}

func (p people) transferToBob() {
	p.ada.expect(202, "POST", "/docs/"+space+"/owner", []byte(`{"name":"bob"}`))
	p.bob.expect(204, "POST", "/invitations/ada/"+space+"/accept", nil)
}

func TestKeyFenceStaysWhenTheOwnerChanges(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		const bobKey = "dddddddddddddddd"
		updates := "/docs/" + space + "/updates"

		t.Run("to someone with a key of their own", func(t *testing.T) {
			p := spaceOwners(t, database, nil)
			p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", shareBody("write", keyID))
			p.bob.expect(204, "PUT", "/docs/"+space+"/keys/"+bobKey, ownKey("bob"))
			p.transferToBob()
			p.ada.expect(200, "POST", updates, []byte("ada"), "X-Key", keyID)
			p.bob.expect(200, "POST", updates, []byte("bob"), "X-Key", p.bob.firstKey(space))
			p.bob.expectKeyOutdated("POST", updates, []byte("bob"), bobKey)
		})
		t.Run("to someone without the current key", func(t *testing.T) {
			p := spaceOwners(t, database, nil)
			p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", shareBody("write", keyID))
			p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+newKeyID, ownKey("ada"))
			p.transferToBob()
			p.bob.expectKeyOutdated("POST", updates, []byte("bob"), keyID)
			p.ada.expect(200, "POST", updates, []byte("ada"), "X-Key", newKeyID)
			p.bob.expect(204, "PUT", "/docs/"+space+"/keys/cccccccccccccccc", wrappedFor("ada", "bob"))
			p.bob.expect(200, "POST", updates, []byte("bob"), "X-Key", "cccccccccccccccc")
			p.ada.expectKeyOutdated("POST", updates, []byte("ada"), newKeyID)
		})
		t.Run("to someone who stores an old key later", func(t *testing.T) {
			p := spaceOwners(t, database, nil)
			p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+newKeyID, ownKey("ada"))
			p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", shareBody("write", newKeyID))
			p.transferToBob()
			p.bob.expect(204, "PUT", "/docs/"+space+"/keys/"+keyID, ownKey("bob"))
			p.bob.expectKeyOutdated("POST", updates, []byte("bob"), keyID)
			p.bob.expect(200, "POST", updates, []byte("bob"), "X-Key", newKeyID)
		})
	})
}

func TestKeyFenceTakesAKeySharedBeforeTheOwnersCopy(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		ctx := context.Background()
		// as if the clock went back since the first key was stored
		if _, err := p.f.store.Exec(ctx, "UPDATE doc_keys SET created_at = created_at + 3600000"); err != nil {
			t.Fatal(err)
		}
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", shareBody("write", newKeyID))
		p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("not the owner's yet"), "X-Key", keyID)
		p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+newKeyID, ownKey("ada"))
		p.bob.expect(200, "POST", "/docs/"+space+"/updates", []byte("bob"), "X-Key", newKeyID)
		p.ada.expectKeyOutdated("POST", "/docs/"+space+"/updates", []byte("ada"), keyID)
		if got := p.ada.firstKey(space); got != newKeyID {
			t.Errorf("the key to write with: %s", got)
		}
	})
}

func TestKeyFenceListsTheCurrentKeyFirst(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", shareBody("write", keyID))
		p.bob.expect(204, "PUT", "/docs/"+space+"/keys/dddddddddddddddd", ownKey("bob"))
		if got := p.bob.firstKey(space); got != keyID {
			t.Errorf("the key to write with: %s", got)
		}
	})
}

func TestKeyFenceMakesNoDocumentForABadHeader(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := collaborators(t, database, nil)
		p.ada.expect(400, "POST", "/docs/"+space+"/updates", []byte("x"), "X-Key", "short")
		p.ada.expect(400, "PUT", "/docs/"+space+"/media/"+strings.Repeat("a", 64), []byte("x"), "X-Key", "short")
		p.ada.expect(404, "GET", "/docs/"+space+"/keys", nil)
	})
}
