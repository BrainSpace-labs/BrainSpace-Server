package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"brainspace-server/internal/config"
	"brainspace-server/internal/repository"
)

const (
	space     = "s-11111111-2222-4333-8444-555555555555"
	newKeyID  = "bbbbbbbbbbbbbbbb"
	goodProof = "the-proof-derived-from-the-secret-of-the-link"
)

func linkID(n int) string { return fmt.Sprintf("%032x", n) }

var sealedKeys = []byte("a nonce, the sealed keys and a tag")

func linkBody(role, proof string, expiresAt *time.Time, uses *int64) []byte {
	body, _ := json.Marshal(map[string]any{"role": role, "proofHash": hashToken(proof), "data": base64.StdEncoding.EncodeToString(sealedKeys),
		"expiresAt": expiresAt, "uses": uses})
	return body
}

func joinBody(proof string, keyIDs ...string) []byte {
	keys := []wireKey{}
	for _, id := range keyIDs {
		keys = append(keys, wireKey{ID: id, Wrapped: base64.StdEncoding.EncodeToString([]byte("wrapped " + id))})
	}
	body, _ := json.Marshal(map[string]any{"proof": proof, "keys": keys})
	return body
}

func uses(n int64) *int64 { return &n }

func ownKey(name string) []byte { return []byte(`{"` + name + `":"a2V5"}`) }

// spaceOwners are the collaborators, where ada also owns a shared space with a key and an update.
func spaceOwners(t *testing.T, database string, change func(*config.Config)) people {
	p := collaborators(t, database, change)
	p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("first"))
	p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+keyID, ownKey("ada"))
	return p
}

func (s *session) makeLink(id, role string, expiresAt *time.Time, uses *int64) {
	s.f.t.Helper()
	s.expect(201, "PUT", "/docs/"+space+"/links/"+id, linkBody(role, goodProof, expiresAt, uses))
}

func (s *session) links() []wireLink {
	s.f.t.Helper()
	var out []wireLink
	if err := json.Unmarshal(s.expect(200, "GET", "/docs/"+space+"/links", nil), &out); err != nil {
		s.f.t.Fatal(err)
	}
	return out
}

func (s *session) join(want int, id string, keyIDs ...string) string {
	s.f.t.Helper()
	return string(s.expect(want, "POST", "/links/"+id+"/join", joinBody(goodProof, keyIDs...)))
}

func (s *session) roleIn(doc string) string {
	s.f.t.Helper()
	var docs []struct{ ID, Role string }
	if err := json.Unmarshal(s.expect(200, "GET", "/docs", nil), &docs); err != nil {
		s.f.t.Fatal(err)
	}
	for _, d := range docs {
		if d.ID == doc {
			return d.Role
		}
	}
	return ""
}

func eachDatabase(t *testing.T, test func(t *testing.T, database string)) {
	for name, database := range databases(t) {
		t.Run(name, func(t *testing.T) { test(t, database) })
	}
}

func TestJoiningThroughAShareLink(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		expires := time.Now().Add(time.Hour).Truncate(time.Millisecond).UTC()
		p.ada.makeLink(linkID(1), "write", &expires, uses(2))
		p.ada.expect(409, "PUT", "/docs/"+space+"/links/"+linkID(1), linkBody("read", goodProof, nil, nil))
		if got := p.ada.links(); len(got) != 1 || got[0].ID != linkID(1) || got[0].Role != "write" || !got[0].ExpiresAt.Equal(expires) || *got[0].UsesLeft != 2 || time.Since(got[0].CreatedAt) > time.Minute {
			t.Fatalf("the links: %+v", got)
		}

		var opened struct {
			Doc, Owner, Role, Data string
			ExpiresAt              *time.Time
			Member                 bool
		}
		if err := json.Unmarshal(p.bob.expect(200, "GET", "/links/"+linkID(1), nil, "X-Link-Proof", goodProof), &opened); err != nil {
			t.Fatal(err)
		}
		if opened.Doc != space || opened.Owner != "ada" || opened.Role != "write" || opened.Member || !opened.ExpiresAt.Equal(expires) ||
			opened.Data != base64.StdEncoding.EncodeToString(sealedKeys) {
			t.Fatalf("the opened link: %+v", opened)
		}
		p.bob.expect(404, "GET", "/docs/"+space+"/updates", nil)

		told := listenTo(t, p.ada)
		if got := p.bob.join(200, linkID(1), keyID, "cccccccccccccccc"); strings.TrimSpace(got) != `{"doc":"`+space+`","owner":"ada","role":"write"}` {
			t.Fatalf("joining: %s", got)
		}
		told("event: doc\ndata: " + space)

		if got := p.bob.updates(space, 0); got[1] != "first" {
			t.Fatalf("bob's updates: %v", got)
		}
		if got := string(p.bob.expect(200, "GET", "/docs/"+space+"/keys", nil)); !strings.Contains(got, keyID) || strings.Contains(got, "cccc") {
			t.Fatalf("bob's keys, without the one the document does not have: %s", got)
		}
		if got := *p.ada.links()[0].UsesLeft; got != 1 {
			t.Fatalf("uses left: %d", got)
		}

		// joining again keeps the role and uses nothing up
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", []byte(`{"role":"write","keys":[]}`))
		p.bob.join(200, linkID(1), keyID)
		p.ada.join(200, linkID(1), keyID)
		if got := *p.ada.links()[0].UsesLeft; got != 1 {
			t.Fatalf("uses left after members joined again: %d", got)
		}
		if got := p.ada.roleIn(space); got != "owner" {
			t.Fatalf("the owner's role after opening their own link: %s", got)
		}

		// the last use, after which only members still open the link
		p.carol.join(200, linkID(1), keyID)
		p.dave.join(404, linkID(1), keyID)
		p.dave.expect(404, "GET", "/links/"+linkID(1), nil, "X-Link-Proof", goodProof)
		p.carol.join(200, linkID(1), keyID)
	})
}

// listenTo opens the session's event stream; the function it returns waits for the text to come.
func listenTo(t *testing.T, s *session) func(want string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	req, _ := http.NewRequestWithContext(ctx, "GET", s.f.server.URL+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+s.access)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 1024)
	if _, err := res.Body.Read(buffer); err != nil {
		t.Fatal(err)
	}
	return func(want string) {
		t.Helper()
		defer cancel()
		defer res.Body.Close()
		got := ""
		for !strings.Contains(got, want) {
			n, err := res.Body.Read(buffer)
			if err != nil {
				t.Fatalf("no %q in the stream: %q", want, got)
			}
			got += string(buffer[:n])
		}
	}
}

func TestShareLinksThatDoNotWorkAnswerTheSame(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		ctx := context.Background()
		for n := 1; n <= 4; n++ {
			p.ada.makeLink(linkID(n), "read", nil, uses(1))
		}
		p.dave.join(200, linkID(2), keyID)
		p.ada.expect(204, "DELETE", "/docs/"+space+"/links/"+linkID(3), nil)
		p.ada.expect(404, "DELETE", "/docs/"+space+"/links/"+linkID(3), nil)
		if _, err := p.f.store.Exec(ctx, "UPDATE doc_links SET expires_at = ? WHERE id = ?", time.Now().Add(-time.Second).UnixMilli(), linkID(4)); err != nil {
			t.Fatal(err)
		}

		want := p.bob.join(404, linkID(99), keyID)
		check := func(name, id, proof string) {
			t.Helper()
			read := string(p.bob.expect(404, "GET", "/links/"+id, nil, "X-Link-Proof", proof))
			join := string(p.bob.expect(404, "POST", "/links/"+id+"/join", joinBody(proof, keyID)))
			if read != want || join != want {
				t.Fatalf("%s: %q and %q, want %q", name, read, join, want)
			}
		}
		check("a wrong proof", linkID(1), "another proof")
		check("no proof", linkID(1), "")
		check("the hash as the proof", linkID(1), hashToken(goodProof))
		check("a used up link", linkID(2), goodProof)
		check("a revoked link", linkID(3), goodProof)
		check("an expired link", linkID(4), goodProof)
		check("no link id", "nonsense", goodProof)

		p.ada.expect(204, "PUT", "/users/me/blocked/bob", nil)
		check("someone the owner blocked", linkID(1), goodProof)
		p.ada.expect(204, "DELETE", "/users/me/blocked/bob", nil)
		p.bob.expect(204, "PUT", "/users/me/blocked/ada", nil)
		check("someone who blocked the owner", linkID(1), goodProof)
		p.bob.expect(204, "DELETE", "/users/me/blocked/ada", nil)

		ada, _ := p.f.store.UserByName(ctx, "ada")
		if err := p.f.store.SetDisabled(ctx, ada.ID, true); err != nil {
			t.Fatal(err)
		}
		check("a link of a disabled owner", linkID(1), goodProof)
		if got := p.bob.roleIn(space); got != "" {
			t.Fatalf("bob is a member: %s", got)
		}
		if err := p.f.store.SetDisabled(ctx, ada.ID, false); err != nil {
			t.Fatal(err)
		}
		p.bob.join(200, linkID(1), keyID)
	})
}

func TestShareLinksThatDoNotWorkCount(t *testing.T) {
	p := spaceOwners(t, "", nil)
	p.f.srv.links = newLimiter(3, time.Hour)
	p.ada.makeLink(linkID(1), "read", nil, nil)
	for range 5 {
		p.bob.expect(200, "GET", "/links/"+linkID(1), nil, "X-Link-Proof", goodProof)
	}
	p.bob.join(404, linkID(2), keyID)
	p.bob.expect(404, "GET", "/links/"+linkID(1), nil, "X-Link-Proof", "wrong")
	p.bob.join(409, linkID(1))
	p.bob.join(404, linkID(2), keyID)
	status, _, header := p.bob.call("GET", "/links/"+linkID(1), nil, "X-Link-Proof", goodProof)
	if status != 429 || header.Get("Retry-After") == "" {
		t.Fatalf("after three wrong links: %d %v", status, header)
	}
	p.bob.join(429, linkID(1), keyID)
	p.carol.join(200, linkID(1), keyID)
}

func TestOnlyTheOwnerManagesShareLinks(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.makeLink(linkID(1), "read", nil, nil)
		p.ada.makeLink(linkID(2), "write", nil, nil)
		p.bob.join(200, linkID(1), keyID)
		p.carol.join(200, linkID(2), keyID)
		for _, member := range []*session{p.bob, p.carol} {
			member.expect(403, "GET", "/docs/"+space+"/links", nil)
			member.expect(403, "PUT", "/docs/"+space+"/links/"+linkID(3), linkBody("read", goodProof, nil, nil))
			member.expect(403, "DELETE", "/docs/"+space+"/links/"+linkID(1), nil)
		}
		p.dave.expect(404, "GET", "/docs/"+space+"/links", nil)
		p.dave.expect(404, "DELETE", "/docs/"+space+"/links/"+linkID(1), nil)
		p.dave.expect(404, "PUT", "/docs/"+space+"/links/"+linkID(3), linkBody("read", goodProof, nil, nil))
		p.ada.expect(200, "POST", "/docs/user/updates", []byte("progress"))
		p.ada.expect(403, "PUT", "/docs/user/links/"+linkID(3), linkBody("read", goodProof, nil, nil))

		// what the roles may do in a shared space
		image := strings.Repeat("ab", 32)
		p.bob.expect(403, "POST", "/docs/"+space+"/updates", []byte("x"))
		p.bob.expect(403, "PUT", "/docs/"+space+"/media/"+image, []byte("x"))
		p.carol.expect(200, "POST", "/docs/"+space+"/updates", []byte("second"))
		p.carol.expect(204, "PUT", "/docs/"+space+"/media/"+image, []byte("a file"))
		if got := string(p.bob.expect(200, "GET", "/docs/"+space+"/media/"+image, nil)); got != "a file" {
			t.Fatalf("a reader's file: %s", got)
		}
		p.carol.expect(403, "PUT", "/docs/"+space+"/snapshot?upto=2", []byte("x"))
		p.carol.expect(403, "DELETE", "/docs/"+space+"/members/bob", nil)
		p.carol.expect(403, "PUT", "/docs/"+space+"/members/dave", shareBody("read", keyID))
		p.ada.expect(204, "PUT", "/docs/"+space+"/snapshot?upto=2", []byte("both"))
		p.bob.expect(204, "POST", "/docs/"+space+"/presence", []byte("here"))
		if got := string(p.bob.expect(200, "GET", "/docs/"+space+"/members", nil)); !strings.Contains(got, `"carol"`) || !strings.Contains(got, `"ada"`) {
			t.Fatalf("a reader's members: %s", got)
		}
	})
}

func TestShareLinksAreChecked(t *testing.T) {
	p := spaceOwners(t, "", nil)
	valid := func() map[string]any {
		return map[string]any{"role": "read", "proofHash": hashToken(goodProof), "data": base64.StdEncoding.EncodeToString(sealedKeys), "expiresAt": nil, "uses": nil}
	}
	for field, values := range map[string][]any{
		"role":      {"owner", "", nil},
		"proofHash": {goodProof, "", strings.ToUpper(hashToken(goodProof))},
		"data":      {"", "not base64!", "c2hvcnQ=", base64.StdEncoding.EncodeToString(make([]byte, maxKeysBytes+1))},
		"expiresAt": {"yesterday", time.Now().Add(-time.Minute)},
		"uses":      {0, -1, 1.5, "2"},
	} {
		for _, value := range values {
			body := valid()
			body[field] = value
			raw, _ := json.Marshal(body)
			status, answer, _ := p.ada.call("PUT", "/docs/"+space+"/links/"+linkID(1), raw)
			if status != 400 {
				t.Errorf("%s %v: %d %s", field, value, status, answer)
			}
		}
	}
	p.ada.expect(400, "PUT", "/docs/"+space+"/links/short", linkBody("read", goodProof, nil, nil))
	p.ada.expect(400, "PUT", "/docs/"+space+"/links/"+linkID(1), []byte("[]"))
	p.ada.makeLink(linkID(1), "read", nil, nil)
	p.bob.expect(400, "POST", "/links/"+linkID(1)+"/join", []byte("nonsense"))
	p.bob.expect(400, "POST", "/links/"+linkID(1)+"/join", []byte(`{"proof":"`+goodProof+`","keys":[{"id":"`+keyID+`","wrapped":"!"}]}`))
	p.f.addUser("eve", "password of eve")
	p.f.signIn("eve", "password of eve").join(400, linkID(1), keyID)
	for _, path := range []string{"/links/" + linkID(1), "/docs/" + space + "/links"} {
		(&session{f: p.f, access: "none"}).expect(401, "GET", path, nil)
	}
}

func TestADocumentHasALimitedNumberOfShareLinks(t *testing.T) {
	p := spaceOwners(t, "", nil)
	for n := range 100 {
		p.ada.makeLink(linkID(n), "read", nil, uses(1))
	}
	p.ada.expect(400, "PUT", "/docs/"+space+"/links/"+linkID(100), linkBody("read", goodProof, nil, nil))
	p.bob.join(200, linkID(7), keyID)
	p.ada.makeLink(linkID(100), "read", nil, nil)
	for _, l := range p.ada.links() {
		if l.ID == linkID(7) {
			t.Fatal("the used up link did not make room")
		}
	}
}

func TestShareLinksCountForTheOwnersStorage(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		used := func() int64 {
			t.Helper()
			var account struct{ UsedBytes int64 }
			if err := json.Unmarshal(p.ada.expect(200, "GET", "/me", nil), &account); err != nil {
				t.Fatal(err)
			}
			return account.UsedBytes
		}
		before, link := used(), int64(len(sealedKeys))
		want := func(what string, links int64) {
			t.Helper()
			if got := used(); got != before+links*link {
				t.Fatalf("%s: %d bytes used, want %d", what, got, before+links*link)
			}
		}
		p.ada.makeLink(linkID(1), "read", nil, nil)
		p.ada.makeLink(linkID(2), "write", nil, nil)
		p.ada.makeLink(linkID(3), "write", nil, nil)
		want("three links", 3)
		p.ada.expect(409, "PUT", "/docs/"+space+"/links/"+linkID(1), linkBody("read", goodProof, nil, nil))
		want("a link that exists", 3)
		p.ada.expect(204, "DELETE", "/docs/"+space+"/links/"+linkID(3), nil)
		want("a revoked link", 2)
		p.bob.join(200, linkID(2), keyID)
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", shareBody("read", keyID))
		want("the links for editing", 1)
		p.ada.expect(204, "DELETE", "/docs/"+space+"/members/bob", nil)
		want("no links", 0)

		full := before + link
		if err := p.f.store.SetQuota(t.Context(), p.f.userID("ada"), &full); err != nil {
			t.Fatal(err)
		}
		p.ada.makeLink(linkID(4), "read", nil, nil)
		p.ada.expect(507, "PUT", "/docs/"+space+"/links/"+linkID(5), linkBody("read", goodProof, nil, nil))
		want("a link that does not fit", 1)
	})
}

func TestJoiningNeedsTheNewestKey(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.makeLink(linkID(1), "write", nil, uses(1))
		p.bob.join(409, linkID(1))
		time.Sleep(2 * time.Millisecond) // the keys' ages differ
		p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+newKeyID, ownKey("ada"))
		if got := p.ada.links(); len(got) != 0 {
			t.Fatalf("the links that lack the new key: %v", got)
		}
		p.bob.join(404, linkID(1), keyID)
		p.ada.makeLink(linkID(3), "write", nil, uses(1))
		p.bob.join(409, linkID(3), keyID)
		if got := *p.ada.links()[0].UsesLeft; got != 1 || p.bob.roleIn(space) != "" {
			t.Fatalf("a refused join: %d uses left, role %q", got, p.bob.roleIn(space))
		}
		// storing a key again changes nothing for the links
		p.ada.expect(204, "PUT", "/docs/"+space+"/keys/"+newKeyID, ownKey("ada"))
		p.bob.join(200, linkID(3), keyID, newKeyID)

		// a writer's own key is not the document's newest
		time.Sleep(2 * time.Millisecond)
		p.bob.expect(204, "PUT", "/docs/"+space+"/keys/dddddddddddddddd", ownKey("bob"))
		p.ada.makeLink(linkID(2), "read", nil, nil)
		p.carol.join(200, linkID(2), newKeyID)

		// a member who joins again gets a key they lack, and keeps the copies they have
		if got := string(p.carol.expect(200, "GET", "/docs/"+space+"/keys", nil)); strings.Contains(got, keyID) {
			t.Fatalf("carol's keys: %s", got)
		}
		p.carol.expect(200, "POST", "/links/"+linkID(2)+"/join", []byte(`{"proof":"`+goodProof+`","keys":[{"id":"`+keyID+`","wrapped":"b2xk"},{"id":"`+newKeyID+`","wrapped":"YnJva2Vu"}]}`))
		got := string(p.carol.expect(200, "GET", "/docs/"+space+"/keys", nil))
		if !strings.Contains(got, "b2xk") || strings.Contains(got, "YnJva2Vu") {
			t.Fatalf("carol's keys after joining again: %s", got)
		}
	})
}

func TestJoiningWithADocumentOfTheSameID(t *testing.T) {
	p := spaceOwners(t, "", nil)
	p.ada.makeLink(linkID(1), "read", nil, uses(1))
	p.bob.expect(200, "POST", "/docs/"+space+"/updates", []byte("bob's own"))
	p.bob.join(409, linkID(1), keyID)
	if got := p.bob.updates(space, 0); got[1] != "bob's own" || *p.ada.links()[0].UsesLeft != 1 {
		t.Fatalf("bob's own document: %v", got)
	}
}

func TestJoiningEndsAnInvitation(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, func(c *config.Config) { c.InvitationsRequired = true })
		p.ada.makeLink(linkID(1), "read", nil, nil)
		p.ada.expect(202, "PUT", "/docs/"+space+"/members/bob", shareBody("write", keyID))
		if got := p.bob.join(200, linkID(1), keyID); !strings.Contains(got, `"role":"write"`) {
			t.Fatalf("someone invited to write: %s", got)
		}
		if got := string(p.bob.expect(200, "GET", "/invitations", nil)); strings.TrimSpace(got) != "[]" {
			t.Fatalf("bob's invitations: %s", got)
		}
	})
}

func TestRemovingAMemberDeletesTheShareLinks(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.makeLink(linkID(1), "write", nil, nil)
		p.bob.join(200, linkID(1), keyID)
		p.carol.join(200, linkID(1), keyID)

		// someone who leaves takes no link away from the others
		p.carol.expect(204, "DELETE", "/docs/"+space+"/members/carol", nil)
		if got := p.ada.links(); len(got) != 1 {
			t.Fatalf("the links after carol left: %v", got)
		}

		p.ada.expect(204, "DELETE", "/docs/"+space+"/members/bob", nil)
		if got := p.ada.links(); len(got) != 0 {
			t.Fatalf("the links after bob was removed: %v", got)
		}
		p.bob.join(404, linkID(1), keyID)
		for _, path := range []string{"/updates", "/keys", "/members"} {
			p.bob.expect(404, "GET", "/docs/"+space+path, nil)
		}
		p.bob.expect(404, "POST", "/docs/"+space+"/presence", []byte("here"))
	})
}

func TestLosingWriteDeletesTheLinksThatGiveIt(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.makeLink(linkID(1), "write", nil, nil)
		p.ada.makeLink(linkID(2), "read", nil, nil)
		p.bob.join(200, linkID(1), keyID)
		p.carol.join(200, linkID(2), keyID)
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/carol", []byte(`{"role":"read"}`))
		if got := p.ada.links(); len(got) != 2 {
			t.Fatalf("the links after an unchanged role: %v", got)
		}
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob?invite=1", []byte(`{"role":"read"}`))
		if got := p.ada.links(); len(got) != 1 || got[0].ID != linkID(2) {
			t.Fatalf("the links after bob lost write: %v", got)
		}
		p.bob.expect(204, "DELETE", "/docs/"+space+"/members/bob", nil)
		p.bob.join(404, linkID(1), keyID)
	})
}

func TestConcurrentJoinsNeverExceedTheUses(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		people := []*session{p.bob, p.carol, p.dave}
		for _, name := range []string{"eve", "finn", "gwen", "hugo"} {
			p.f.addUser(name, "password of "+name)
			s := p.f.signIn(name, "password of "+name)
			s.expect(204, "PUT", "/keys", []byte(`{"publicKey":"`+name+`-public"}`))
			people = append(people, s)
		}
		p.ada.makeLink(linkID(1), "write", nil, uses(3))
		statuses := make(chan int, 2*len(people))
		var wg sync.WaitGroup
		for _, who := range append(people, people...) { // each from two devices at once
			wg.Go(func() {
				status, _, _ := who.call("POST", "/links/"+linkID(1)+"/join", joinBody(goodProof, keyID))
				statuses <- status
			})
		}
		wg.Wait()
		close(statuses)
		for status := range statuses {
			if status != 200 && status != 404 {
				t.Errorf("a join: %d", status)
			}
		}
		members := 0
		for _, who := range people {
			if who.roleIn(space) != "" {
				members++
			}
		}
		if got := *p.ada.links()[0].UsesLeft; members != 3 || got != 0 {
			t.Fatalf("%d joined through a link for 3, %d uses left", members, got)
		}
	})
}

func TestARemovalWinsOverAJoinAtTheSameTime(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		for n := range 15 {
			p.ada.makeLink(linkID(n), "write", nil, nil)
			p.bob.join(200, linkID(n), keyID)
			var wg sync.WaitGroup
			for range 3 {
				wg.Go(func() { p.bob.call("POST", "/links/"+linkID(n)+"/join", joinBody(goodProof, keyID)) })
			}
			wg.Go(func() { p.ada.expect(204, "DELETE", "/docs/"+space+"/members/bob", nil) })
			wg.Wait()
			if got := p.bob.roleIn(space); got != "" {
				t.Fatalf("bob is back after his removal: %s", got)
			}
		}
	})
}

func TestNobodyJoinsOnceALinkIsRevoked(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		for n := range 15 {
			p.ada.makeLink(linkID(n), "write", nil, nil)
			var before, after string
			var wg sync.WaitGroup
			wg.Go(func() { p.bob.call("POST", "/links/"+linkID(n)+"/join", joinBody(goodProof, keyID)) })
			wg.Go(func() {
				p.ada.expect(204, "DELETE", "/docs/"+space+"/links/"+linkID(n), nil)
				before = p.bob.roleIn(space)
			})
			wg.Wait()
			if after = p.bob.roleIn(space); after != before {
				t.Fatalf("bob became a member after the link was revoked: %q, then %q", before, after)
			}
			if after != "" {
				p.ada.expect(204, "DELETE", "/docs/"+space+"/members/bob", nil)
			}
		}
	})
}

func TestARemovedMemberHasNoOfferToOwnTheDocument(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		for n := range 15 {
			p.ada.makeLink(linkID(n), "write", nil, nil)
			p.bob.join(200, linkID(n), keyID)
			var wg sync.WaitGroup
			for range 3 {
				wg.Go(func() { p.ada.call("POST", "/docs/"+space+"/owner", []byte(`{"name":"bob"}`)) })
			}
			wg.Go(func() { p.ada.expect(204, "DELETE", "/docs/"+space+"/members/bob", nil) })
			wg.Wait()
			if got := string(p.bob.expect(200, "GET", "/invitations", nil)); strings.Contains(got, space) {
				t.Fatalf("a removed member can still take the space over: %s", got)
			}
		}
	})
}

func TestTheSecretsOfShareLinksAreNeitherStoredNorLogged(t *testing.T) {
	p := spaceOwners(t, "", nil)
	audit, log := &lockedBuffer{}, &lockedBuffer{}
	p.f.srv.auditLines = slog.New(slog.NewJSONHandler(audit, nil))
	p.f.srv.log = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	p.ada.makeLink(linkID(1), "write", nil, uses(4))
	p.bob.expect(200, "GET", "/links/"+linkID(1), nil, "X-Link-Proof", goodProof)
	p.bob.join(200, linkID(1), keyID)
	p.ada.expect(204, "DELETE", "/docs/"+space+"/links/"+linkID(1), nil)

	for _, event := range []string{"share link made", "joined through a share link", "share link revoked"} {
		if !strings.Contains(audit.String(), event) {
			t.Errorf("the audit log lacks %q: %s", event, audit.String())
		}
	}
	entries, err := p.f.store.Audit(context.Background(), time.Now().Add(-time.Hour), 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	texts := audit.String() + log.String() + fmt.Sprint(entries)
	files, _ := filepath.Glob(filepath.Join(p.f.cfg.DataDir, "*.db*"))
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		texts += string(data)
	}
	if len(files) == 0 || !strings.Contains(texts, hashToken(goodProof)) {
		t.Fatal("the database was not searched")
	}
	if strings.Contains(texts, goodProof) {
		t.Fatal("the proof is stored or logged")
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestTheJoinPage(t *testing.T) {
	get := func(f *fixture, path string) (*http.Response, string) {
		t.Helper()
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		res, err := client.Get(f.server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		return res, string(body)
	}
	p := spaceOwners(t, "", nil)
	p.ada.makeLink(linkID(1), "read", nil, nil)
	res, page := get(p.f, "/join/"+linkID(1))
	policy := res.Header.Get("Content-Security-Policy")
	if res.StatusCode != 200 || res.Header.Get("Referrer-Policy") != "no-referrer" || res.Header.Get("Cache-Control") != "no-store" ||
		policy != "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; form-action 'none'; base-uri 'none'" {
		t.Fatalf("the page: %d %v", res.StatusCode, res.Header)
	}
	if strings.Count(page, "<script") != 1 || !strings.Contains(page, `<script src="/assets/join.js`) || strings.Contains(page, "<form") || !strings.Contains(page, p.f.cfg.PublicURL) || !strings.Contains(page, "Ask whoever runs this server for an account") {
		t.Fatalf("the page:\n%s", page)
	}
	if opened, closed := strings.Count(page, "<div"), strings.Count(page, "</div>"); opened != closed {
		t.Fatalf("%d <div> and %d </div>", opened, closed)
	}
	if !strings.Contains(page, `href="`+repository.AppURL+`/releases/latest"`) {
		t.Error("the page does not link to the app's releases")
	}
	if res, script := get(p.f, "/assets/join.js"); res.StatusCode != 200 || res.Header.Get("Content-Type") != "text/javascript; charset=utf-8" || !strings.Contains(script, "brainspace://join?link=") {
		t.Fatalf("the script: %d %v", res.StatusCode, res.Header)
	}
	if res, _ := get(p.f, "/login"); strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src") {
		t.Fatal("the sign-in page may run scripts")
	}
	if _, unknown := get(p.f, "/join/"+linkID(2)); unknown != page {
		t.Fatal("the page tells whether a link exists")
	}
	if res, _ := get(p.f, "/join/short"); res.StatusCode != 404 {
		t.Fatalf("a link that is not complete: %d", res.StatusCode)
	}
	for registration, want := range map[config.Registration]string{
		config.RegistrationOpen:     "Create an account",
		config.RegistrationApproval: "administrator approves",
		config.RegistrationInvite:   "invite link",
	} {
		f := start(t, "", func(c *config.Config) { c.Auth.Local.Registration = registration })
		if _, page := get(f, "/join/"+linkID(1)); !strings.Contains(page, want) {
			t.Errorf("registration %s: the page lacks %q", registration, want)
		}
	}
}

// Apps from before shared spaces know d- documents only: what they do stays as it was, next to a shared space.
func TestAppsFromBeforeSharedSpaces(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.makeLink(linkID(1), "write", nil, nil)
		p.bob.join(200, linkID(1), keyID)
		p.ada.expect(204, "PUT", "/docs/"+deck+"/keys/"+keyID, ownKey("ada"))
		p.ada.expect(204, "PUT", "/docs/"+deck+"/members/bob", shareBody("write", keyID))
		p.bob.expect(200, "POST", "/docs/"+deck+"/updates", []byte("two"))
		if got := p.ada.updates(deck, 0); got[2] != "two" {
			t.Fatalf("the deck: %v", got)
		}
		// ending the sharing of a deck leaves the space and its links alone, and the other way round
		p.ada.expect(204, "DELETE", "/docs/"+deck+"/members/bob", nil)
		if p.bob.roleIn(space) != "write" || p.bob.roleIn(deck) != "" || len(p.ada.links()) != 1 {
			t.Fatal("the shared space changed with the deck")
		}
		// an old app that removes a member of a space, whose links it does not know, still revokes them
		p.ada.expect(204, "DELETE", "/docs/"+space+"/members/bob", nil)
		if len(p.ada.links()) != 0 {
			t.Fatal("the links outlive a removed member")
		}
		for _, id := range []string{"x-11111111-2222-4333-8444-555555555555", "s-", "s-short", "s-../../etc", "S-11111111-2222"} {
			status, _, _ := p.ada.call("GET", "/docs/"+strings.ReplaceAll(id, "/", "%2F")+"/updates", nil)
			if status != 400 {
				t.Errorf("the document id %q: %d", id, status)
			}
		}
	})
}

func TestASharedSpaceOutsideTheSyncAPI(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		image := strings.Repeat("cd", 32)
		p.ada.expect(204, "PUT", "/docs/"+space+"/media/"+image, []byte("a file"))
		p.ada.makeLink(linkID(1), "write", nil, nil)
		p.bob.join(200, linkID(1), keyID)
		p.carol.join(200, linkID(1), keyID)

		if got := string(p.ada.expect(200, "GET", "/account/storage", nil)); !strings.Contains(got, `{"id":"`+space+`","bytes":45}`) {
			t.Fatalf("the storage: %s", got)
		}
		export := string(p.ada.expect(200, "GET", "/account/export", nil))
		if !strings.Contains(export, "docs/"+space+"/links/"+linkID(1)) || !strings.Contains(export, "docs/"+space+"/media/"+image) {
			t.Fatal("the owner's download lacks the link or the file")
		}
		if strings.Contains(string(p.bob.expect(200, "GET", "/account/export", nil)), "/links/") {
			t.Fatal("a member's download has the owner's links")
		}

		// the account pages list it, let a member leave and the owner remove one, which deletes the links
		window, _ := p.f.accountWindow("carol", "password of carol")
		page := postDecksForm(t, p.f, window, "leave", "")
		if !strings.Contains(page, "You left") || p.carol.roleIn(space) != "" || len(p.ada.links()) != 1 {
			t.Fatalf("leaving on the account page:\n%s", page)
		}
		window, _ = p.f.accountWindow("ada", "password of ada")
		postDecksForm(t, p.f, window, "unshare", "bob")
		if p.bob.roleIn(space) != "" || len(p.ada.links()) != 0 {
			t.Fatal("removing on the account page left the member or the links")
		}

		// it can be handed over, without its links, and goes with its owner's account
		p.ada.makeLink(linkID(2), "write", nil, nil)
		p.bob.join(200, linkID(2), keyID)
		p.ada.expect(202, "POST", "/docs/"+space+"/owner", []byte(`{"name":"bob"}`))
		p.bob.expect(204, "POST", "/invitations/ada/"+space+"/accept", nil)
		p.ada.expect(403, "GET", "/docs/"+space+"/links", nil)
		if got := p.bob.links(); len(got) != 0 {
			t.Fatalf("the new owner's links: %v", got)
		}
		p.bob.makeLink(linkID(3), "write", nil, nil)
		p.carol.join(200, linkID(3), keyID)
		bob, _ := p.f.store.UserByName(context.Background(), "bob")
		if _, err := DeleteAccount(context.Background(), p.f.store, p.f.cfg.DataDir, bob.ID); err != nil {
			t.Fatal(err)
		}
		if p.carol.roleIn(space) != "" {
			t.Fatal("the space outlives its owner's account")
		}
		p.dave.join(404, linkID(3), keyID)
		if left, _ := filepath.Glob(filepath.Join(p.f.cfg.DataDir, "media", "*", "*")); len(left) != 0 {
			t.Fatalf("files left: %v", left)
		}
	})
}

// postDecksForm sends a form of /account/decks about the shared space.
func postDecksForm(t *testing.T, f *fixture, window *http.Client, action, name string) string {
	t.Helper()
	res, err := window.Get(f.server.URL + "/account/decks")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(page), space) || !strings.Contains(string(page), "shared space ·") {
		t.Fatalf("the page does not list the shared space:\n%s", page)
	}
	form := map[string][]string{"csrf": {formValue(string(page), "csrf")}, "doc": {space}, "name": {name}}
	res, err = window.PostForm(f.server.URL+"/account/decks/"+action, form)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	page, _ = io.ReadAll(res.Body)
	if res.StatusCode != 200 {
		t.Fatalf("%s: %d %s", action, res.StatusCode, page)
	}
	return string(page)
}

func TestTheIDOfALinkIsNeverUsedAgain(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.bob.expect(200, "POST", "/docs/"+space+"/updates", []byte("of bob"))
		p.bob.expect(204, "PUT", "/docs/"+space+"/keys/"+keyID, ownKey("bob"))
		again := func(s *session, n int) {
			t.Helper()
			s.expect(409, "PUT", "/docs/"+space+"/links/"+linkID(n), linkBody("write", goodProof, nil, nil))
			p.carol.join(404, linkID(n), keyID)
		}
		p.ada.makeLink(linkID(1), "write", nil, nil)
		p.ada.expect(204, "DELETE", "/docs/"+space+"/links/"+linkID(1), nil)
		again(p.bob, 1)
		again(p.ada, 1)

		p.ada.makeLink(linkID(2), "write", nil, nil)
		p.dave.join(200, linkID(2), keyID)
		p.ada.expect(204, "DELETE", "/docs/"+space+"/members/dave", nil)
		again(p.bob, 2)

		p.ada.makeLink(linkID(3), "write", nil, nil)
		p.ada.expect(204, "DELETE", "/docs/"+space, nil)
		again(p.bob, 3)
		if got := p.bob.links(); len(got) != 0 {
			t.Fatalf("a refused link is listed: %v", got)
		}
	})
}
