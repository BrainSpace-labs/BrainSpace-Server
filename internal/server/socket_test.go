package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"

	"github.com/coder/websocket"
)

type socketClient struct {
	t    *testing.T
	conn *websocket.Conn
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
	c := &socketClient{t, conn}
	c.expect([]byte{socketAlive})
	return c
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

func (c *socketClient) watch(hub *hub, userID int64, docs ...string) {
	c.t.Helper()
	message := []byte{socketWatch}
	for _, doc := range docs {
		message = appendName(message, doc)
	}
	c.send(message)
	for range 500 {
		if hub.watching(userID, docs) {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	c.t.Fatal("the server did not take the watch message")
}

func (h *hub) watching(userID int64, docs []string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for l := range h.listeners[userID] {
		watched := l.watched.Load()
		if watched == nil || len(*watched) != len(docs) {
			return false
		}
		for _, doc := range docs {
			if !(*watched)[doc] {
				return false
			}
		}
	}
	return len(h.listeners[userID]) > 0
}

func pushed(doc string, seq uint64, data string) []byte {
	return append(binary.BigEndian.AppendUint64(appendName([]byte{socketUpdate}, doc), seq), data...)
}

func TestTheSocketPushesUpdatesOfOpenSpacesOnly(t *testing.T) {
	eachDatabase(t, func(t *testing.T, database string) {
		p := spaceOwners(t, database, nil)
		p.ada.makeLink(linkID(1), "write", nil, nil)
		p.bob.join(200, linkID(1), keyID)
		bob, err := p.f.store.UserByName(context.Background(), "bob")
		if err != nil {
			t.Fatal(err)
		}
		mine, his := openSocket(t, p.ada), openSocket(t, p.bob)
		seq := uint64(len(p.ada.updates(space, 0)))

		p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("unseen"))
		his.watch(p.f.srv.hub, bob.ID, space)
		p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("small"))
		his.expect(pushed(space, seq+2, "small"))
		p.ada.expect(200, "POST", "/docs/"+space+"/updates", bytes.Repeat([]byte("x"), maxPushedBytes+1))
		his.expect(pushed(space, seq+3, ""))

		mine.send(append(appendName([]byte{socketSayPresence}, space), "here"...))
		his.expect(append(appendName(appendName([]byte{socketPresence}, space), "ada"), "here"...))

		his.watch(p.f.srv.hub, bob.ID)
		p.ada.expect(200, "POST", "/docs/"+space+"/updates", []byte("unseen again"))
		p.ada.expect(204, "DELETE", "/docs/"+space+"/members/bob", nil)
		his.expect(appendName([]byte{socketChanged}, space))
		mine.expect(appendName([]byte{socketChanged}, space))
	})
}

func TestTheSocketNeedsASignInAndEndsWithIt(t *testing.T) {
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
	for _, broken := range [][]byte{{}, {99}, {socketWatch, 200, 'x'}, {socketSayPresence}, appendName([]byte{socketSayPresence}, "s-unknown")} {
		if err := conn.Write(ctx, websocket.MessageBinary, broken); err != nil {
			t.Fatal(err)
		}
	}
	ada.expect(200, "POST", "/docs/"+deck+"/updates", []byte("her own"))
	if _, got, err := conn.Read(ctx); err != nil || !bytes.Equal(got, []byte{socketAlive}) {
		t.Fatalf("the start: %q %v", got, err)
	}
}

func TestASlowSocketIsToldThatItMissedSomething(t *testing.T) {
	h := newHub()
	l, stop := h.follow(1, "a")
	defer stop()
	for range cap(l.events) {
		h.updated([]int64{1}, deck, "b", 1, nil)
	}
	if l.behind.Load() {
		t.Fatal("behind before anything was dropped")
	}
	h.updated([]int64{1}, deck, "b", 2, nil)
	if !l.behind.Load() {
		t.Fatal("a dropped event is not noted")
	}
	if h.updated([]int64{1}, deck, "a", 3, nil); len(l.events) != cap(l.events) {
		t.Fatal("an event of its own was queued")
	}
}
