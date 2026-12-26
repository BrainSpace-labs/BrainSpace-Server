package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"slices"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type socketClient struct {
	t     *testing.T
	conn  *websocket.Conn
	id    string
	lists uint64
}

func openSocket(t *testing.T, s *session) *socketClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, s.f.server.URL+"/api/v1/socket?ticket="+s.ticket(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	_, hello, err := conn.Read(ctx)
	if err != nil || len(hello) == 0 || hello[0] != socketAlive {
		t.Fatalf("the start: %q %v", hello, err)
	}
	id, _, ok := cutName(hello[1:])
	if !ok || id == "" {
		t.Fatalf("no id in %q", hello)
	}
	return &socketClient{t: t, conn: conn, id: id}
}

func (c *socketClient) expect(want []byte) {
	c.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, got, err := c.conn.Read(ctx); err != nil || !bytes.Equal(got, want) {
		c.t.Fatalf("the socket got %q %v, want %q", got, err, want)
	}
}

func (c *socketClient) send(message []byte) {
	c.t.Helper()
	if err := c.conn.Write(context.Background(), websocket.MessageBinary, message); err != nil {
		c.t.Fatal(err)
	}
}

func (c *socketClient) watch(docs ...string) {
	c.t.Helper()
	c.lists++
	c.send(watchList(c.lists, docs...))
	c.expect(binary.AppendUvarint([]byte{socketWatching}, c.lists))
}

func watchList(number uint64, docs ...string) []byte {
	message := binary.AppendUvarint([]byte{socketWatch}, number)
	for _, doc := range docs {
		message = appendName(message, doc)
	}
	return message
}

func pushed(doc string, seq uint64, data string) []byte {
	return append(binary.AppendUvarint(appendName([]byte{socketUpdate}, doc), seq), data...)
}

func TestTheSocketPushesUpdatesOfOpenSpacesOnly(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.makeLink(linkID(1), "write", nil, nil)
		p.bob.join(200, linkID(1), keyID)
		mine, his := openSocket(t, p.ada), openSocket(t, p.bob)
		seq := uint64(len(p.ada.updates(space, 0)))

		p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("unseen"))
		his.watch(space)
		p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("small"))
		his.expect(pushed(space, seq+2, "small"))
		p.ada.expect(200, "POST", "/docs/"+space+"/updates", bytes.Repeat([]byte("x"), maxPushedBytes+1))
		his.expect(pushed(space, seq+3, ""))

		mine.send(append(appendName([]byte{socketSayPresence}, space), "here"...))
		his.expect(append(appendName(appendName([]byte{socketPresence}, space), "ada"), "here"...))

		his.watch()
		p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("unseen again"))
		p.ada.expect(204, "DELETE", "/docs/"+space+"/members/bob", nil)
		his.expect(appendName([]byte{socketChanged}, space))
		mine.expect(appendName([]byte{socketChanged}, space))
	})
}

func TestAnUploadIsHiddenOnlyFromTheSocketItNames(t *testing.T) {
	p := spaceOwners(t, "", nil)
	first, second := openSocket(t, p.ada), openSocket(t, p.ada)
	first.watch(space)
	second.watch(space)
	seq := uint64(len(p.ada.updates(space, 0)))

	p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("from the first"), "X-Socket", first.id)
	second.expect(pushed(space, seq+1, "from the first"))
	p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("from elsewhere"))
	first.expect(pushed(space, seq+2, "from elsewhere"))
	second.expect(pushed(space, seq+2, "from elsewhere"))
}

func TestAListThatIsTooLongIsNotAnswered(t *testing.T) {
	p := spaceOwners(t, "", nil)
	c := openSocket(t, p.ada)
	c.watch(space)
	seq := uint64(len(p.ada.updates(space, 0)))
	c.send(watchList(90, slices.Repeat([]string{linkID(1)}, maxWatched+1)...))
	p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("still watched"))
	c.expect(pushed(space, seq+1, "still watched"))
}

func TestPresenceLeavesHalfTheBufferFree(t *testing.T) {
	h := newHub()
	l, stop := h.follow(1, "a")
	defer stop()
	l.watch([]string{space})
	for range cap(l.events) {
		h.send([]int64{1}, presenceEvent(space, "bob", []byte("here")))
	}
	if len(l.events) != cap(l.events)/2 {
		t.Fatalf("presence fills %d of %d", len(l.events), cap(l.events))
	}
}

func TestEveryMemberIsToldWhenTheMembersChange(t *testing.T) {
	p := spaceOwners(t, "", nil)
	p.ada.makeLink(linkID(1), "write", nil, nil)
	mine := openSocket(t, p.ada)
	p.bob.join(200, linkID(1), keyID)
	changed := appendName([]byte{socketChanged}, space)
	mine.expect(changed)
	his := openSocket(t, p.bob)

	p.ada.expect(204, "PUT", "/docs/"+space+"/members/bob", []byte(`{"role":"read","keys":[]}`))
	mine.expect(changed)
	his.expect(changed)
	bob, err := p.f.store.UserByName(context.Background(), "bob")
	if err != nil {
		t.Fatal(err)
	}
	if err := p.f.srv.deleteTheAccount(context.Background(), bob); err != nil {
		t.Fatal(err)
	}
	mine.expect(changed)
}

func TestTheSocketNeedsASignIn(t *testing.T) {
	f := start(t, "", nil)
	f.addUser("ada", "correct horse battery")
	ada := f.signIn("ada", "correct horse battery")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ticket := ada.ticket()
	if _, res, err := websocket.Dial(ctx, f.server.URL+"/api/v1/socket", nil); err == nil || res.StatusCode != 401 {
		t.Fatalf("a socket without a sign-in: %v", err)
	}
	conn, _, err := websocket.Dial(ctx, f.server.URL+"/api/v1/socket?ticket="+ticket, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	if _, res, err := websocket.Dial(ctx, f.server.URL+"/api/v1/socket?ticket="+ticket, nil); err == nil || res.StatusCode != 401 {
		t.Fatalf("a ticket used twice: %v", err)
	}
	for _, broken := range [][]byte{{}, {99}, {socketWatch}, {socketWatch, 1, 90, 'x'}, {socketSayPresence}, appendName([]byte{socketSayPresence}, "s-unknown")} {
		if err := conn.Write(ctx, websocket.MessageBinary, broken); err != nil {
			t.Fatal(err)
		}
	}
	if _, got, err := conn.Read(ctx); err != nil || got[0] != socketAlive {
		t.Fatalf("the start: %q %v", got, err)
	}
	ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("still heard"))
	if _, got, err := conn.Read(ctx); err != nil || !bytes.Equal(got, pushed(deck, 1, "still heard")) {
		t.Fatalf("after broken messages: %q %v", got, err)
	}
}

func TestTheSocketEndsWithTheSignIn(t *testing.T) {
	f := start(t, "", nil)
	f.srv.pingEvery = 20 * time.Millisecond
	f.addUser("ada", "correct horse battery")
	c := openSocket(t, f.signIn("ada", "correct horse battery"))
	f.signIn("ada", "correct horse battery").expect(204, "POST", "/logout/all", nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for {
		_, _, err := c.conn.Read(ctx)
		if err == nil {
			continue
		}
		if websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
			t.Fatalf("the socket ended with %v", err)
		}
		return
	}
}

func TestASlowSocketIsToldThatItMissedSomething(t *testing.T) {
	h := newHub()
	l, stop := h.follow(1, "a")
	defer stop()
	for range cap(l.events) {
		h.updated([]int64{1}, deck, "b", 1, nil)
	}
	if len(l.behind) > 0 {
		t.Fatal("behind before anything was dropped")
	}
	h.updated([]int64{1}, deck, "b", 2, nil)
	if len(l.behind) == 0 {
		t.Fatal("a dropped event is not noted")
	}
	if h.updated([]int64{1}, deck, "a", 3, nil); len(l.events) != cap(l.events) {
		t.Fatal("an event of its own was queued")
	}
}

func FuzzReadNames(f *testing.F) {
	f.Add([]byte{})
	f.Add(appendName(appendName(nil, deck), "ada"))
	f.Add([]byte{5, 'a'})
	f.Add(bytes.Repeat([]byte{0xff}, 12))
	f.Add(binary.AppendUvarint(nil, 1<<63))
	f.Add(binary.AppendUvarint(nil, maxNameBytes+1))
	f.Add(make([]byte, maxWatched+1))
	f.Fuzz(func(t *testing.T, data []byte) {
		names, ok := readNames(data)
		if !ok {
			return
		}
		if len(names) > maxWatched {
			t.Fatalf("%d names", len(names))
		}
		var again []byte
		for _, name := range names {
			if len(name) > maxNameBytes {
				t.Fatalf("a name of %d bytes", len(name))
			}
			again = appendName(again, name)
		}
		if back, ok := readNames(again); !ok || !slices.Equal(back, names) {
			t.Fatalf("%q came back as %q", names, back)
		}
	})
}
