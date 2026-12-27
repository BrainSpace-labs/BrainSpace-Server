package server

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
	"github.com/coder/websocket"
)

// The first byte of a message on /api/v1/socket says what it is; openapi.yaml describes them.
const (
	socketAlive       = 0
	socketUpdate      = 1
	socketChanged     = 2
	socketPresence    = 3
	socketInvitations = 4
	socketBehind      = 5
	socketWatching    = 6

	socketWatch       = 1
	socketSayPresence = 2
)

const (
	// maxPushedBytes is the largest update that is pushed itself; of a larger one only the number is.
	maxPushedBytes = 16 << 10
	// maxSocketBytes holds a presence message, or a watch message with maxWatched documents
	maxSocketBytes = 32 << 10
	maxWatched     = 200
	maxNameBytes   = 100
	socketTimeout  = 10 * time.Second
)

// socket is the light way to follow documents: the server pushes each small update itself, and only of the shared
// spaces the app has open, and the app sends its presence without a request of its own. It opens with a ticket or the
// Authorization header and reads no cookie, so a page of another origin gains nothing by opening one.
func (s *Server) socket(w http.ResponseWriter, r *http.Request, user *store.User) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(maxSocketBytes)
	session, _ := r.Context().Value(sessionKey{}).(string)
	id := randomToken()
	l, stop := s.hub.follow(user.ID, id)
	defer stop()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		defer cancel()
		s.hearSocket(ctx, conn, user, l)
	}()
	ping := time.NewTicker(s.pingEvery)
	defer ping.Stop()
	if writeSocket(ctx, conn, appendName([]byte{socketAlive}, id)) != nil {
		return
	}
	missed := 0
	for {
		var message []byte
		select {
		case <-ctx.Done():
			return
		case e := <-l.events:
			message = e.message()
		case <-l.behind:
			message = []byte{socketBehind}
		case <-ping.C:
			if _, err := s.store.SessionUser(ctx, session); errors.Is(err, store.ErrNotFound) {
				if missed++; missed == 2 {
					_ = conn.Close(websocket.StatusPolicyViolation, "sign in again")
					return
				}
			} else {
				missed = 0
			}
			message = []byte{socketAlive}
		}
		if message != nil && writeSocket(ctx, conn, message) != nil {
			return
		}
	}
}

func writeSocket(ctx context.Context, conn *websocket.Conn, message []byte) error {
	ctx, cancel := context.WithTimeout(ctx, socketTimeout)
	defer cancel()
	return conn.Write(ctx, websocket.MessageBinary, message)
}

func (s *Server) hearSocket(ctx context.Context, conn *websocket.Conn, user *store.User, l *listener) {
	for {
		_, message, err := conn.Read(ctx)
		if err != nil {
			return
		}
		if len(message) == 0 {
			continue
		}
		switch message[0] {
		case socketWatch:
			if number, docs, ok := readWatch(message[1:]); ok {
				l.watch(docs)
				// tells the app that it misses nothing of these from here on, so that it can read what it lacks
				if writeSocket(ctx, conn, binary.AppendUvarint([]byte{socketWatching}, number)) != nil {
					return
				}
			}
		case socketSayPresence:
			if doc, data, ok := cutName(message[1:]); ok {
				s.sayPresence(ctx, user, doc, data)
			}
		}
	}
}

// sayPresence passes presence on as postPresence does; what is over a limit or not allowed is dropped, as presence is
// only of use at once.
func (s *Server) sayPresence(ctx context.Context, user *store.User, id string, data []byte) {
	sender := strconv.FormatInt(user.ID, 10)
	if ok, _ := s.presenceSenders.allow(sender); !ok || len(data) == 0 || len(data) > maxPresenceBytes {
		return
	}
	doc, err := s.store.Doc(ctx, user.ID, id)
	if err != nil {
		return
	}
	if ok, _ := s.presence.allow(sender + " " + strconv.FormatInt(doc.PK, 10)); !ok {
		return
	}
	if ids, err := s.store.MemberIDs(ctx, doc); err == nil {
		s.hub.send(othersThan(user.ID, ids), presenceEvent(doc.ID, user.Name, data))
	}
}

func presenceEvent(doc, from string, data []byte) event {
	text, _ := json.Marshal(presenceMessage{Doc: doc, From: from, Data: data})
	return event{kind: "presence", data: string(text), doc: doc, from: from, bytes: data}
}

// message is the event as the socket sends it, nil for one it does not know.
func (e event) message() []byte {
	switch e.kind {
	case "doc":
		if e.seq == 0 {
			return appendName([]byte{socketChanged}, e.doc)
		}
		out := binary.AppendUvarint(appendName([]byte{socketUpdate}, e.doc), uint64(e.seq))
		return append(out, e.bytes...)
	case "presence":
		return append(appendName(appendName([]byte{socketPresence}, e.doc), e.from), e.bytes...)
	case "invitations":
		return []byte{socketInvitations}
	}
	return nil
}

// appendName and cutName write and read a name as lib0 does, the encoding library of Yjs that the app uses: its
// length as an unsigned varint, then its bytes.
func appendName(out []byte, name string) []byte {
	return append(binary.AppendUvarint(out, uint64(len(name))), name...)
}

func cutName(data []byte) (name string, rest []byte, ok bool) {
	size, n := binary.Uvarint(data)
	if n <= 0 || size > maxNameBytes || size > uint64(len(data)-n) {
		return "", nil, false
	}
	data = data[n:]
	return string(data[:size]), data[size:], true
}

func readWatch(data []byte) (number uint64, docs []string, ok bool) {
	number, n := binary.Uvarint(data)
	if n <= 0 {
		return 0, nil, false
	}
	docs, ok = readNames(data[n:])
	return number, docs, ok
}

func readNames(data []byte) ([]string, bool) {
	names := []string{}
	for len(data) > 0 {
		name, rest, ok := cutName(data)
		if !ok || len(names) == maxWatched {
			return nil, false
		}
		names, data = append(names, name), rest
	}
	return names, true
}
