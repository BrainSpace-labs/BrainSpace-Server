package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// A share link is <PUBLIC_URL>/join/<id>#<secret>. Browsers and apps never send the part after # to the server: it
// gets a proof derived from the secret, of which it stores the hash, and the document's keys sealed with another key
// derived from it. Neither the secret nor the proof is ever stored or logged.

var (
	linkPattern      = regexp.MustCompile(`^[0-9a-f]{32}$`)
	proofHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

const (
	maxLinkBytes  = 128 << 10
	minSealedKeys = 12 + 16 // a nonce and a tag
)

// linkGone is the answer for every link that does not let the caller in, so it never tells which links exist.
func linkGone(w http.ResponseWriter) {
	fail(w, http.StatusNotFound, "this link does not work: it is wrong, was revoked, has expired or is used up")
}

// ownedDoc is doc for a request about the document's links, which only its owner may make.
func (s *Server) ownedDoc(w http.ResponseWriter, r *http.Request, user *store.User) *store.Doc {
	doc := s.doc(w, r, user, false)
	if doc != nil && (doc.Role != "owner" || doc.ID == "user") {
		fail(w, http.StatusForbidden, "only the owner of a document shares it with links")
		return nil
	}
	return doc
}

func (s *Server) putLink(w http.ResponseWriter, r *http.Request, user *store.User) {
	id := r.PathValue("id")
	if !linkPattern.MatchString(id) {
		fail(w, http.StatusBadRequest, "not a link id")
		return
	}
	doc := s.ownedDoc(w, r, user)
	if doc == nil {
		return
	}
	data, ok := readBody(w, r, maxLinkBytes)
	if !ok {
		return
	}
	link, problem := readLink(data)
	if problem != "" {
		fail(w, http.StatusBadRequest, problem)
		return
	}
	link.ID = id
	switch err := s.store.AddLink(r.Context(), doc, user.ID, link, s.cfg.QuotaBytes); {
	case errors.Is(err, store.ErrTooManyLinks):
		fail(w, http.StatusBadRequest, "this document has too many links: revoke one first")
		return
	case err != nil:
		s.failStore(w, err)
		return
	}
	s.auditInfo(r.Context(), "share link made", "owner", user.Name, "doc", doc.ID, "link", id, "role", link.Role,
		"expires", limitText(link.ExpiresAt, func(t time.Time) string { return t.UTC().Format(time.RFC3339) }),
		"uses", limitText(link.UsesLeft, func(n int64) string { return strconv.FormatInt(n, 10) }))
	w.WriteHeader(http.StatusCreated)
}

func limitText[T any](limit *T, text func(T) string) string {
	if limit == nil {
		return "no limit"
	}
	return text(*limit)
}

func readLink(data []byte) (store.ShareLink, string) {
	var body struct {
		Role      string     `json:"role"`
		ProofHash string     `json:"proofHash"`
		Data      string     `json:"data"`
		ExpiresAt *time.Time `json:"expiresAt"`
		Uses      *int64     `json:"uses"`
	}
	if err := json.Unmarshal(data, &body); err != nil {
		return store.ShareLink{}, "the body must be JSON with role, proofHash, data, expiresAt and uses"
	}
	sealed, err := base64.StdEncoding.DecodeString(body.Data)
	switch {
	case body.Role != "read" && body.Role != "write":
		return store.ShareLink{}, "the role must be read or write"
	case !proofHashPattern.MatchString(body.ProofHash):
		return store.ShareLink{}, "proofHash must be a SHA-256 in lower case hexadecimal"
	case err != nil || len(sealed) < minSealedKeys || len(sealed) > maxKeysBytes:
		return store.ShareLink{}, "data is not valid"
	case body.ExpiresAt != nil && !body.ExpiresAt.After(time.Now()):
		return store.ShareLink{}, "expiresAt must be in the future"
	case body.Uses != nil && *body.Uses < 1:
		return store.ShareLink{}, "uses must be at least 1"
	}
	return store.ShareLink{Role: body.Role, ProofHash: body.ProofHash, Data: sealed, ExpiresAt: body.ExpiresAt, UsesLeft: body.Uses}, ""
}

// wireLink is a link as its document's owner sees it.
type wireLink struct {
	ID        string     `json:"id"`
	Role      string     `json:"role"`
	CreatedAt time.Time  `json:"createdAt"`
	ExpiresAt *time.Time `json:"expiresAt"`
	UsesLeft  *int64     `json:"usesLeft"`
}

func wireLinkOf(l store.ShareLink) wireLink {
	return wireLink{ID: l.ID, Role: l.Role, CreatedAt: l.CreatedAt, ExpiresAt: l.ExpiresAt, UsesLeft: l.UsesLeft}
}

func (s *Server) listLinks(w http.ResponseWriter, r *http.Request, user *store.User) {
	doc := s.ownedDoc(w, r, user)
	if doc == nil {
		return
	}
	links, err := s.store.Links(r.Context(), doc)
	if err != nil {
		s.failStore(w, err)
		return
	}
	out := []wireLink{}
	for _, l := range links {
		out = append(out, wireLinkOf(l))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) deleteLink(w http.ResponseWriter, r *http.Request, user *store.User) {
	doc := s.ownedDoc(w, r, user)
	if doc == nil {
		return
	}
	id := r.PathValue("id")
	if err := s.store.DeleteLink(r.Context(), doc, id); err != nil {
		s.failStore(w, err)
		return
	}
	s.auditInfo(r.Context(), "share link revoked", "owner", user.Name, "doc", doc.ID, "link", id)
	w.WriteHeader(http.StatusNoContent)
}

// allowLink counts a try to open a link against the account's limit; it answers 429 itself when there were too many
// links that did not work. worked takes the try back.
func (s *Server) allowLink(w http.ResponseWriter, user *store.User) (worked func(), ok bool) {
	if s.links == nil {
		return func() {}, true
	}
	key := strconv.FormatInt(user.ID, 10)
	if !withinLimit(w, s.links, key) {
		return nil, false
	}
	return func() { s.links.giveBack(key, 1) }, true
}

func (s *Server) readShareLink(w http.ResponseWriter, r *http.Request, user *store.User) {
	worked, ok := s.allowLink(w, user)
	if !ok {
		return
	}
	link, err := s.store.OpenLink(r.Context(), r.PathValue("id"), hashToken(r.Header.Get("X-Link-Proof")), user)
	if errors.Is(err, store.ErrNotFound) {
		linkGone(w)
		return
	}
	worked()
	if err != nil {
		s.failStore(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"doc": link.Doc.ID, "owner": link.Doc.Owner, "role": link.Role, "expiresAt": link.ExpiresAt,
		"data": base64.StdEncoding.EncodeToString(link.Data), "member": link.MemberRole != ""})
}

func (s *Server) joinLink(w http.ResponseWriter, r *http.Request, user *store.User) {
	if user.PublicKey == "" {
		fail(w, http.StatusBadRequest, "set up sync before joining: the account has no keys yet")
		return
	}
	data, ok := readBody(w, r, 4<<20)
	if !ok {
		return
	}
	var body struct {
		Proof       string    `json:"proof"`
		Keys        []wireKey `json:"keys"`
		MemberProof string    `json:"memberProof"`
	}
	if err := json.Unmarshal(data, &body); err != nil {
		fail(w, http.StatusBadRequest, "the body must be JSON with proof and keys")
		return
	}
	if body.MemberProof != "" && !memberProofPattern.MatchString(body.MemberProof) {
		fail(w, http.StatusBadRequest, badMemberProof)
		return
	}
	keys, ok := docKeys(w, body.Keys)
	if !ok {
		return
	}
	worked, ok := s.allowLink(w, user)
	if !ok {
		return
	}
	id := r.PathValue("id")
	link, joined, err := s.store.Join(r.Context(), id, hashToken(body.Proof), user, keys, body.MemberProof)
	if errors.Is(err, store.ErrNotFound) {
		linkGone(w)
		return
	}
	worked()
	switch {
	case errors.Is(err, store.ErrKeysOutdated):
		fail(w, http.StatusConflict, "the newest key of the document is not among the keys")
		return
	case errors.Is(err, store.ErrConflict):
		fail(w, http.StatusConflict, "you have a document of your own with the same id")
		return
	case err != nil:
		s.failStore(w, err)
		return
	}
	if joined {
		s.auditInfo(r.Context(), "joined through a share link", "doc", link.Doc.ID, "owner", link.Doc.Owner, "member", user.Name, "role", link.MemberRole, "link", id)
		s.changed(r.Context(), &link.Doc)
		s.hub.invited(user.ID) // an open invitation to the document ended with it
	}
	writeJSON(w, http.StatusOK, map[string]string{"doc": link.Doc.ID, "owner": link.Doc.Owner, "role": link.MemberRole})
}

var _ = must(pages.Parse(`
{{define "join"}}{{template "head" .}}
<div class="scene" id="scene" aria-hidden="true">
<span class="halo"></span><span class="ring"></span>
<img class="planet" src="/assets/icon.svg?v={{.Look}}" alt="">
<span class="rider avatar tint0">{{icon "user"}}</span><span class="rider avatar tint1">{{icon "user"}}</span><span class="rider avatar tint4">{{icon "user"}}</span>
<span class="bit tint2">{{icon "layers"}}</span><span class="bit tint3">{{icon "file-text"}}</span><span class="bit tint0">{{icon "image"}}</span><span class="bit tint4">{{icon "link"}}</span>
</div>
<div {{card "content" "body" "invite"}}>
<h1>You’re invited!</h1>
<p class="muted">Learn together in a shared space.</p>
<div class="join">
<a {{button "default" "default"}} id="open" hidden>{{icon "users"}}Open in BrainSpace</a>
<button {{button "outline" "default"}} type="button" id="copy" hidden>{{icon "copy"}}<span id="copylabel" role="status">Copy link</span></button>
<a {{button "outline" "default"}} href="https://github.com/BrainSpace-app/BrainSpace/releases/latest" rel="noopener noreferrer">{{icon "download"}}Get the app</a>
</div>
<div role="status">
<p class="small" id="paste" hidden>In BrainSpace on your computer, choose <strong>Join a shared space…</strong> and paste the link.</p>
<p class="small" id="byhand" hidden>Copy this page’s whole address from the address bar.</p>
<p class="small" id="cut" hidden>This link is not complete, or has something extra at its end. Check it, or ask for the whole link.</p>
</div>
<script src="/assets/join.js?v={{.Look}}"></script>
<noscript><p class="small">Copy this page’s whole address. In BrainSpace, choose <strong>Join a shared space…</strong> and paste it.</p></noscript>
<details class="small"><summary>No account yet?{{icon "chevron-down"}}</summary>
{{range .NewAccount}}<p class="muted">{{.}}</p>
{{end}}<p class="muted">Server: <code class="address">{{.Address}}</code></p></details>
{{template "foot" .}}{{end}}
`))

// joinPage hands the share link someone opens in a browser to the app. It looks nothing up, so it says nothing about
// whether the link works. Its script reads the secret after the #, sends it nowhere, and the page's policy blocks connections. It must
// never redirect: a browser would carry the secret along.
func (s *Server) joinPage(w http.ResponseWriter, r *http.Request) {
	if !linkPattern.MatchString(r.PathValue("id")) {
		s.message(w, http.StatusNotFound, "This link is not complete", "Ask whoever sent it for the whole link, and copy it in one piece.")
		return
	}
	s.page(w, http.StatusOK, "join", pageData{Title: "You’re invited", NoForms: true, Script: true, Address: s.cfg.PublicURL, NewAccount: s.waysToAnAccount()})
}

// waysToAnAccount tells how someone gets an account here, as the configuration allows.
func (s *Server) waysToAnAccount() []string {
	var ways []string
	switch registration := s.cfg.Auth.Local.Registration; {
	case registration == config.RegistrationOpen:
		ways = append(ways, "Choose “Create an account” on the sign-in page that BrainSpace opens.")
	case registration == config.RegistrationApproval:
		ways = append(ways, "Choose “Create an account” on the sign-in page that BrainSpace opens. An administrator approves the account before you can sign in.")
	case registration.InviteLinks():
		ways = append(ways, "Ask whoever runs this server for an invite link that creates an account.")
	}
	for _, p := range s.cfg.Auth.OIDC.Providers {
		if p.CreatesUsers() {
			ways = append(ways, "Choose “Continue with "+p.Name+"” on the sign-in page that BrainSpace opens: the first sign-in makes the account.")
		}
	}
	if len(ways) == 0 {
		ways = append(ways, "Ask whoever runs this server for an account.")
	}
	return ways
}
