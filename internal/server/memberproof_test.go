package server

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func (s *session) proofs() map[string]string {
	s.f.t.Helper()
	var members []struct{ Name, State, Proof string }
	if err := json.Unmarshal(s.expect(200, "GET", "/docs/"+space+"/members", nil), &members); err != nil {
		s.f.t.Fatal(err)
	}
	out := map[string]string{}
	for _, m := range members {
		if m.Proof != "" {
			out[m.Name+" "+m.State] = m.Proof
		}
	}
	return out
}

func joinWithProof(memberProof string) []byte {
	body, _ := json.Marshal(map[string]any{"proof": goodProof, "memberProof": memberProof,
		"keys": []wireKey{{ID: keyID, Wrapped: base64.StdEncoding.EncodeToString([]byte("wrapped"))}}})
	return body
}

func TestMembersCarryAProof(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.makeLink(linkID(1), "write", nil, nil)
		first, second := strings.Repeat("a", 43), strings.Repeat("b", 43)
		p.bob.expect(400, "POST", "/links/"+linkID(1)+"/join", joinWithProof("too short"))
		p.bob.expect(400, "POST", "/links/"+linkID(1)+"/join", joinWithProof(strings.Repeat("a", 129)))
		p.bob.expect(200, "POST", "/links/"+linkID(1)+"/join", joinWithProof(first))
		p.carol.join(200, linkID(1), keyID)
		if got := p.ada.proofs(); len(got) != 1 || got["bob member"] != first {
			t.Fatalf("the proofs after joining: %v", got)
		}
		if got := p.bob.proofs(); len(got) != 0 {
			t.Fatalf("a member sees proofs: %v", got)
		}

		p.bob.join(200, linkID(1), keyID)
		if got := p.ada.proofs()["bob member"]; got != first {
			t.Fatalf("joining again without a proof changed it to %q", got)
		}
		p.bob.expect(200, "POST", "/links/"+linkID(1)+"/join", joinWithProof(second))
		if got := p.ada.proofs()["bob member"]; got != second {
			t.Fatalf("joining again with a proof left %q", got)
		}

		proof := []byte(`{"proof":"` + first + `"}`)
		p.bob.expect(403, "PUT", "/docs/"+space+"/members/bob/proof", proof)
		p.ada.expect(404, "PUT", "/docs/"+space+"/members/dave/proof", proof)
		p.ada.expect(400, "PUT", "/docs/"+space+"/members/carol/proof", []byte(`{"proof":"not base64url!!!!"}`))
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/carol/proof", proof)

		p.ada.expect(202, "PUT", "/docs/"+space+"/members/dave?invite=1", []byte(`{"role":"read","keys":[]}`))
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/dave/proof", proof)
		if got := p.ada.proofs(); got["dave invited"] != first || got["carol member"] != first {
			t.Fatalf("the proofs the owner stored: %v", got)
		}
		p.dave.expect(204, "POST", "/invitations/ada/"+space+"/accept", nil)
		if got := p.ada.proofs()["dave member"]; got != first {
			t.Fatalf("the proof after accepting: %q", got)
		}
		p.ada.expect(204, "DELETE", "/docs/"+space+"/members/dave", nil)
		p.dave.join(404, linkID(1), keyID)
	})
}

func TestJoiningKeepsTheProofOfTheInvitation(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.makeLink(linkID(1), "write", nil, nil)
		invited, sent := strings.Repeat("a", 43), strings.Repeat("b", 43)
		for _, name := range []string{"bob", "dave"} {
			p.ada.expect(202, "PUT", "/docs/"+space+"/members/"+name+"?invite=1", shareBody("read", keyID))
			p.ada.expect(204, "PUT", "/docs/"+space+"/members/"+name+"/proof", []byte(`{"proof":"`+invited+`"}`))
		}
		p.dave.join(200, linkID(1), keyID)
		p.bob.expect(200, "POST", "/links/"+linkID(1)+"/join", joinWithProof(sent))
		if got := p.ada.proofs(); got["dave member"] != invited || got["bob member"] != sent {
			t.Fatalf("the proofs after joining: %v", got)
		}
	})
}

func TestTheLookupLimitDoesNotCountMembers(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", shareBody("write", keyID))
		p.ada.expect(202, "PUT", "/docs/"+space+"/members/carol?invite=1", shareBody("read", keyID))
		p.f.srv.lookups = newLimiter(1, time.Minute)
		proof := []byte(`{"proof":"` + strings.Repeat("a", 43) + `"}`)
		for range 5 {
			for _, name := range []string{"bob", "carol"} {
				p.ada.expect(204, "PUT", "/docs/"+space+"/members/"+name+"/proof", proof)
				p.ada.expect(200, "GET", "/users/"+name+"/key", nil)
			}
			p.bob.expect(200, "GET", "/users/ada/key", nil)
		}
		p.ada.expect(200, "GET", "/users/dave/key", nil)
		p.ada.expect(429, "GET", "/users/dave/key", nil)
		p.ada.expect(429, "GET", "/users/nobody/key", nil)
		p.carol.expect(200, "GET", "/users/bob/key", nil)
		p.carol.expect(429, "GET", "/users/bob/key", nil)
	})
}
