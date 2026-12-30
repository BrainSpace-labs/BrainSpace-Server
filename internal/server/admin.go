package server

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// The administration page: an administrator signs in to the account page as usual and opens /admin. Like the account
// page, it keeps its own browser session in a cookie, and every form carries the CSRF token of that session.

var _ = must(pages.Parse(`
{{define "keepPlace"}}{{if .SortQuery ""}}<input type="hidden" name="sort" value="{{.Sort}}">{{end}}{{if .Audit.Before}}<input type="hidden" name="before" value="{{.Audit.Before}}">{{end}}{{end}}

{{define "admin"}}{{template "head" .}}
{{template "error" .Error}}
{{template "info" .Info}}
{{if .Admin.NewLink}}<section {{card "" "section"}}>
<div {{card "header" "sectionHeader"}}>{{icon "link"}}<h2 {{card "title" "sectionTitle"}}>The new invite link</h2></div>
<div {{card "content" "sectionContent"}}>
<div class="panelBody"><input {{input}} readonly value="{{.Admin.NewLink}}" aria-label="The new invite link">
<p class="muted small">Shown only now: copy it and send it to the person it is for.</p></div>
</div>
</section>{{end}}

{{with .Admin.Overview}}<dl class="tiles">
<div class="tile"><dt>{{icon "hard-drive"}}Storage used</dt><dd>{{.Used}}</dd></div>
<div class="tile"><dt>{{icon "users"}}Accounts</dt><dd>{{.Accounts}}</dd></div>
<div class="tile"><dt>{{icon "shield"}}Administrators</dt><dd>{{.Admins}}</dd></div>
<div class="tile"><dt>{{icon "ban"}}Blocked · waiting</dt><dd>{{.Blocked}} · {{.Waiting}}</dd></div>
</dl>{{end}}

{{if .Admin.Pending}}<section {{card "" "section"}}>
<div {{card "header" "sectionHeader"}}>{{icon "hourglass"}}<h2 {{card "title" "sectionTitle"}}>Waiting for approval</h2></div>
<ul {{card "content" "sectionContent" "people"}}>
{{range .Admin.Pending}}<li class="person waiting">
<div class="who"><span class="avatar tint{{.Avatar.Tint}}" aria-hidden="true">{{.Avatar.Initials}}</span>
  <div><p class="name">{{.Name}}</p><p class="muted small">{{.Email}}</p></div></div>
<p class="muted small">since {{.Registered}}{{if not .Confirmed}} <span {{badge "outline"}}>not confirmed</span>{{end}}</p>
<div class="controls">
  <form method="post" action="/admin/approve">
    <input type="hidden" name="csrf" value="{{$.Admin.CSRF}}">{{template "keepPlace" $.Admin}}<input type="hidden" name="user" value="{{.ID}}">
    <button {{button "default" "sm"}} aria-label="Approve {{.Name}}">{{icon "check"}}Approve</button>
  </form>
  <form method="post" action="/admin/reject">
    <input type="hidden" name="csrf" value="{{$.Admin.CSRF}}">{{template "keepPlace" $.Admin}}<input type="hidden" name="user" value="{{.ID}}">
    <button {{button "outline" "sm"}} aria-label="Reject and delete {{.Name}}">{{icon "x"}}Reject and delete</button>
  </form>
</div>
</li>{{end}}
</ul>
</section>{{end}}

<section {{card "" "section" "open"}} id="accounts">
<div {{card "header" "sectionHeader"}}>{{icon "users"}}<h2 {{card "title" "sectionTitle"}}>Accounts</h2>
<nav class="sort" aria-label="Sort the accounts">{{range .Admin.Sorts}}<a href="{{.Href}}"{{if .On}} class="on" aria-current="true"{{end}}>{{.Label}}</a>{{end}}</nav></div>
<ul {{card "content" "sectionContent" "people"}}>
{{range .Admin.Users}}<li class="person">
<div class="who"><span class="avatar tint{{.Avatar.Tint}}" aria-hidden="true">{{.Avatar.Initials}}</span>
  <div><p class="name">{{.Name}}{{if .DisplayName}} <span class="muted">{{.DisplayName}}</span>{{end}}</p>
  <p class="muted small">{{if .Email}}{{.Email}}{{else}}no email{{end}}</p></div></div>
<div class="badges">{{if eq .Role "admin"}}<span {{badge "default"}}>{{icon "shield"}}admin</span>{{else}}<span {{badge "outline"}}>{{.Role}}</span>{{end}}
  {{if eq .ID $.Admin.Self}}<span {{badge "secondary"}}>you</span>{{end}}
  {{if .DeleteAt}}<span {{badge "destructive"}}>{{icon "trash-2"}}to be deleted</span><span class="muted small">on {{.DeleteAt}}</span>{{else if .Disabled}}<span {{badge "destructive"}}>{{icon "ban"}}blocked</span>{{end}}
  {{if .Usage.Full}}<span {{badge "destructive"}}>{{icon "hard-drive"}}full</span>{{end}}</div>
<div class="signin"><div>{{range .Methods}}<p class="method">{{if eq . "password"}}{{icon "key-round"}}{{else}}{{icon "globe"}}{{end}}{{.}}</p>{{else}}<p>no way to sign in</p>{{end}}</div>
  <p class="muted small">{{if .LastSignIn}}last {{.LastSignIn}}{{else}}not signed in yet{{end}}</p></div>
{{template "usage" .Usage}}
<details class="menu" name="account">
<summary {{button "ghost" "icon-sm"}} aria-label="Actions for {{.Name}}">{{icon "ellipsis"}}</summary>
<div {{menu "content"}}>
  <form method="post" action="/admin/quota" class="quota">
    <input type="hidden" name="csrf" value="{{$.Admin.CSRF}}">{{template "keepPlace" $.Admin}}<input type="hidden" name="user" value="{{.ID}}">
    <label for="quota-{{.ID}}">Quota <span class="hint">· MB, 0 for no limit, or default</span></label>
    <input id="quota-{{.ID}}" {{input}} name="quota" value="{{.QuotaValue}}" autocapitalize="none" autocomplete="off" spellcheck="false">
    <button {{button "outline" "sm"}} aria-label="Set the quota of {{.Name}}">Set</button>
  </form>
  <div {{menu "separator"}}></div>
  <form method="post" action="/admin/password">
    <input type="hidden" name="csrf" value="{{$.Admin.CSRF}}">{{template "keepPlace" $.Admin}}<input type="hidden" name="user" value="{{.ID}}">
    <button {{menuItem "default"}}>{{icon "mail"}}Mail a reset link</button>
  </form>
  {{if ne .ID $.Admin.Self}}<div {{menu "separator"}}></div>
  <form method="post" action="/admin/{{if .Disabled}}enable{{else}}disable{{end}}">
    <input type="hidden" name="csrf" value="{{$.Admin.CSRF}}">{{template "keepPlace" $.Admin}}<input type="hidden" name="user" value="{{.ID}}">
    <button {{menuItem "default"}}>{{if .Disabled}}{{icon "circle-check"}}Unblock{{else}}{{icon "ban"}}Block{{end}}</button>
  </form>
  <form method="get" action="/admin/delete">
    <input type="hidden" name="user" value="{{.ID}}">{{template "keepPlace" $.Admin}}
    <button {{menuItem "destructive"}}>{{icon "trash-2"}}Delete…</button>
  </form>{{end}}
</div>
</details>
</li>{{end}}
</ul>
</section>

<section {{card "" "section"}}>
<div {{card "header" "sectionHeader"}}>{{icon "user-plus"}}<h2 {{card "title" "sectionTitle"}}>Add an account</h2></div>
<div {{card "content" "sectionContent"}}>
<form method="post" action="/admin/users" class="form-grid columns">
  <input type="hidden" name="csrf" value="{{.Admin.CSRF}}">{{template "keepPlace" .Admin}}
  <label>User name<input {{input}} name="username" autocapitalize="none" spellcheck="false" autocomplete="off" required value="{{.Admin.NewName}}"><span class="hint">2 to 63 letters, digits, . - _</span></label>
  <label>Email<input {{input}} name="email" type="email" autocomplete="off" value="{{.Admin.NewEmail}}"><span class="hint">optional, counts as confirmed</span></label>
  <label>Password<input {{input}} name="password" type="password" autocomplete="new-password" minlength="10"{{if not .Admin.Mail}} required{{end}}><span class="hint">at least 10 characters{{if .Admin.Mail}}; empty mails a link{{end}}</span></label>
  <div class="submit"><label class="check"><input type="checkbox" name="admin" value="1"{{if .Admin.NewAdmin}} checked{{end}}> An administrator</label>
  <button {{button "outline" "default"}}>{{icon "user-plus"}}Add</button></div>
</form>
</div>
</section>

<section {{card "" "section"}}>
<div {{card "header" "sectionHeader"}}>{{icon "link"}}<h2 {{card "title" "sectionTitle"}}>Invite links</h2></div>
<div {{card "content" "sectionContent"}}>
{{if .Admin.InviteLinks}}<form method="post" action="/admin/invite" class="form-grid columns">
  <input type="hidden" name="csrf" value="{{.Admin.CSRF}}">{{template "keepPlace" .Admin}}
  <label>For<input {{input}} name="note" maxlength="100" value="{{.Admin.InviteNote}}"><span class="hint">a note for you, optional</span></label>
  <label>Works for<input {{input}} name="days" inputmode="numeric" value="{{.Admin.InviteDays}}"><span class="hint">days, 1 to 90</span></label>
  <label>Quota<input {{input}} name="quota" value="{{.Admin.InviteQuota}}" autocapitalize="none" spellcheck="false"><span class="hint">MB, 0 for no limit, or default</span></label>
  <div class="submit"><span class="muted small">One account per link, without approval.</span>
  <button {{button "outline" "default"}}>{{icon "link"}}Create a link</button></div>
</form>
{{range .Admin.Links}}<div class="setting">
  <div class="label"><p>{{if .Note}}{{.Note}}{{else}}Invite link{{end}}</p><p class="description">until {{.Expires}} · {{.Quota}}{{if .CreatedBy}} · by {{.CreatedBy}}{{end}}</p></div>
  <form method="post" action="/admin/invite/withdraw" class="controls">
    <input type="hidden" name="csrf" value="{{$.Admin.CSRF}}">{{template "keepPlace" $.Admin}}<input type="hidden" name="link" value="{{.ID}}">
    <button {{button "outline" "sm"}}>{{icon "x"}}Withdraw</button>
  </form>
</div>{{end}}
{{else}}<p class="muted small note">Invite links work once <code>auth.local.registration</code> in config.yaml is <code>invite</code>, <code>approval</code> or <code>true</code>.</p>
{{end}}</div>
</section>

<section {{card "" "section"}}>
<div {{card "header" "sectionHeader"}}>{{icon "settings"}}<h2 {{card "title" "sectionTitle"}}>Settings</h2><span class="muted small end">from the server's configuration</span></div>
<div {{card "content" "sectionContent"}}>
<dl class="facts">
<div><dt>Public URL</dt><dd>{{.Admin.PublicURL}}</dd></div>
<div><dt>Registration</dt><dd>{{.Admin.Registration}}</dd></div>
<div><dt>Password sign-in</dt><dd>{{if .Admin.Local}}on{{else}}off{{end}}</dd></div>
<div><dt>Default quota</dt><dd>{{.Admin.DefaultQuota}}</dd></div>
<div><dt>Max upload</dt><dd>{{.Admin.MaxUpload}}</dd></div>
<div><dt>Session lifetime</dt><dd>{{.Admin.Session}}</dd></div>
<div><dt>Sign-in rate limit</dt><dd>{{.Admin.RateLimit}}</dd></div>
<div><dt>Member writes</dt><dd>{{.Admin.MemberWrites}}</dd></div>
<div><dt>Member bytes</dt><dd>{{.Admin.MemberBytes}}</dd></div>
<div><dt>Invitations</dt><dd>{{.Admin.Invitations}}</dd></div>
<div><dt>Mail</dt><dd>{{if .Admin.Mail}}on ({{.Admin.MailHost}}){{else}}off{{end}}</dd></div>
{{range .Admin.Providers}}<div><dt>Provider {{.Name}}</dt><dd>{{if .Available}}reachable{{else}}not reached{{end}}</dd></div>{{end}}
</dl>
<form method="post" action="/admin/mail" class="setting">
  <input type="hidden" name="csrf" value="{{.Admin.CSRF}}">{{template "keepPlace" .Admin}}
  <div class="label"><label for="testmail">Test mail</label></div>
  <div class="controls"><input id="testmail" {{input}} name="email" type="email" autocomplete="email" value="{{.Admin.SelfEmail}}" placeholder="you@example.org"><button {{button "outline" "default"}}>{{icon "send"}}Send</button></div>
</form>
</div>
</section>

<section {{card "" "section"}} id="audit">
{{with .Admin.Audit}}<div {{card "header" "sectionHeader"}}>{{icon "scroll-text"}}<h2 {{card "title" "sectionTitle"}}>Audit log</h2>{{if .Kept}}<span class="muted small end">last {{.Days}}, UTC</span>{{end}}</div>
<div {{card "content" "sectionContent"}}>
{{if .Kept}}{{if .Entries}}<ol class="events" tabindex="0" aria-label="Events, newest first">
{{range .Entries}}<li><time class="muted">{{.At}}</time><div><p{{if .Warning}} class="warning"{{end}}>{{.Event}}</p>
<p class="small">{{range .Details}}<span class="detail"><span class="muted">{{.Key}}</span> {{.Value}}</span> {{end}}</p></div></li>{{end}}
</ol>
{{else}}<p class="muted small note">No events{{if .Before}} older than these{{end}}.</p>{{end}}
{{if or .Before .Older}}<p class="row small pager">{{if .Before}}<a class="go" href="/admin{{$.Admin.SortQuery "?"}}#audit">{{icon "arrow-left"}}Newest</a>{{else}}<span></span>{{end}}{{if .Older}}<a class="go" href="/admin?before={{.Older}}&amp;sort={{$.Admin.Sort}}#audit">Older{{icon "arrow-right"}}</a>{{end}}</p>{{end}}
{{else}}<p class="muted small note">AUDIT_DAYS is 0: events go to stdout only and are not kept here.</p>{{end}}
</div>{{end}}
</section>
{{template "foot" .}}{{end}}
`))

var _ = must(pages.Parse(`
{{define "adminDelete"}}{{template "head" .}}
<div {{card "header" "head"}}><span class="mark">{{icon "trash-2"}}</span><h1 {{card "title"}}>Delete {{.Admin.DeleteName}}</h1><p {{card "description" "host"}}>{{.Host}}</p></div>
<div {{card "content" "body"}}>
{{template "error" .Error}}
<p>This deletes the account at once, with every deck it owns, and ends its sign-ins. It cannot be undone.</p>
{{if .Shared}}<div {{alert "destructive"}}>{{icon "circle-alert"}}<div {{alertDescription}}><p>These decks and spaces of the account are shared with others and are
deleted for them too:</p><ul>{{range .Shared}}<li>{{.}}</li>{{end}}</ul></div></div>{{end}}
{{if .HasPassword}}
<form method="post" action="/admin/delete" class="form-grid">
  <input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="user" value="{{.Admin.DeleteID}}">{{template "keepPlace" .Admin}}
  <label>Your password ({{.Name}})<input {{input}} name="password" type="password" autocomplete="current-password" required autofocus></label>
  <button {{button "destructive" "default"}}>Delete {{.Admin.DeleteName}}</button>
</form>
{{else}}
<div {{alert "default"}}>{{icon "info"}}<div {{alertDescription}}><p>Your own account signs in through a provider and has no password here. Set
one on your account page first, or use <code>user delete</code> on the command line.</p></div></div>
{{end}}
<p class="small"><a class="go" href="/admin{{.Admin.PlaceQuery "?"}}">{{icon "arrow-left"}}Back to the administration page</a></p>
{{template "foot" .}}{{end}}
`))

// adminUser is one row of the user list. Methods are the ways it signs in: a password and the providers.
type adminUser struct {
	ID          int64
	Name        string
	DisplayName string
	Email       string
	Role        string
	Avatar      avatar
	QuotaValue  string
	Usage       usageBar
	LastSignIn  string
	Methods     []string
	DeleteAt    string
	Disabled    bool
}

// adminPending is an account that waits for approval.
type adminPending struct {
	ID          int64
	Name, Email string
	Avatar      avatar
	Confirmed   bool
	Registered  string
}

// adminLink is an invite link that still works.
type adminLink struct {
	ID                              int64
	Note, CreatedBy, Expires, Quota string
}

type adminProvider struct {
	Name      string
	Available bool
}

// adminPage is what the administration page shows: the users and the read-only settings.
type adminPage struct {
	Overview adminOverview
	// Sort is the order of Users, Sorts the links to change it
	Sort    string
	Sorts   []adminSort
	Users   []adminUser
	Pending []adminPending
	Links   []adminLink
	// InviteLinks tells that the registration mode lets invite links make accounts; NewLink is a link just made,
	// and the Invite… fields fill the form to make one
	InviteLinks                                  bool
	NewLink, InviteNote, InviteDays, InviteQuota string
	// the form to add an account, filled again when it is refused
	NewName, NewEmail string
	NewAdmin          bool
	// the account the deletion page is for
	DeleteID                                                                            int64
	DeleteName                                                                          string
	CSRF                                                                                string
	Self                                                                                int64
	SelfEmail                                                                           string
	PublicURL                                                                           string
	Local, Mail                                                                         bool
	Registration, MailHost                                                              string
	Providers                                                                           []adminProvider
	MaxUpload, DefaultQuota, RateLimit, Session, MemberWrites, MemberBytes, Invitations string
	Audit                                                                               auditPage
}

// auditPage is one page of the audit log, newest first. Before is the event the page starts before, 0 for the newest;
// Older the one to start the next page before, 0 when there is none.
type auditPage struct {
	Kept          bool
	Days          string
	Entries       []auditRow
	Before, Older int64
}

type auditRow struct {
	At, Event string
	Warning   bool
	Details   []store.AuditDetail
}

const auditPageSize = 50

var adminNotices = map[string]string{
	"disable":  "The account is blocked and its sign-ins ended.",
	"enable":   "The account is unblocked.",
	"quota":    "The quota is changed.",
	"password": "Check your mail: we sent the account a link to set a new password. It works for an hour.",
	"mail":     "The test mail is on its way. It can take a minute; look in the spam folder too.",
	"approve":  "The account is approved and can sign in.",
	"reject":   "The registration is rejected and the account deleted.",
	"withdraw": "The invite link is withdrawn.",
	"invite":   "The invite link is made.",
	"add":      "The account is added.",
	"addmail":  "The account is added, and we mailed it a link to set its password. It works for a day.",
	"delete":   "The account and its decks are deleted.",
}

// admin shows the administration page. A window without a browser session is sent to sign in first.
func (s *Server) admin(w http.ResponseWriter, r *http.Request) {
	user, cookie, ok := s.accountUser(r)
	if !ok {
		http.Redirect(w, r, "/account?next=/admin", http.StatusSeeOther)
		return
	}
	if user.Role != store.RoleAdmin {
		s.adminForbidden(w)
		return
	}
	s.showAdmin(w, r, http.StatusOK, user, cookie, r.URL.Query().Get("done"), "")
}

func (s *Server) adminForbidden(w http.ResponseWriter) {
	s.message(w, http.StatusForbidden, "Not an administrator", "This page is for the server's administrators. Ask one if you should have access.")
}

// adminForm is the account page's form check for the administration forms: it answers itself when the window has no
// browser session, the account is not an administrator, or the form's CSRF token is missing or wrong.
func (s *Server) adminForm(w http.ResponseWriter, r *http.Request) (*store.User, string) {
	user, cookie, ok := s.accountUser(r)
	if !ok {
		http.Redirect(w, r, "/account?next=/admin", http.StatusSeeOther)
		return nil, ""
	}
	if user.Role != store.RoleAdmin {
		s.adminForbidden(w)
		return nil, ""
	}
	if subtle.ConstantTimeCompare([]byte(csrfToken(cookie)), []byte(r.PostFormValue("csrf"))) != 1 {
		s.message(w, http.StatusForbidden, "Not sent from this page", "Open the administration page again and try once more.")
		return nil, ""
	}
	return user, cookie
}

// showAdmin renders the administration page; problem is shown as an error, done's notice as information.
func (s *Server) showAdmin(w http.ResponseWriter, r *http.Request, status int, user *store.User, cookie, done, problem string) {
	data, err := s.adminData(r, user, cookie)
	if err != nil {
		s.failStore(w, err)
		return
	}
	data.Error, data.Info = problem, adminNotices[done]
	if done == "invite" {
		data.Admin.NewLink = s.newLinks.take(hashToken(cookie), r.URL.Query().Get("link"))
	}
	s.page(w, status, "admin", data)
}

// adminData is what the administration page shows, with an empty form to make an invite link.
func (s *Server) adminData(r *http.Request, user *store.User, cookie string) (pageData, error) {
	ctx := r.Context()
	users, err := s.store.Users(ctx)
	if err != nil {
		return pageData{}, err
	}
	identities, err := s.store.AllIdentities(ctx)
	if err != nil {
		return pageData{}, err
	}
	usage, err := s.store.UsageByOwner(ctx)
	if err != nil {
		return pageData{}, err
	}
	order := accountSort(r.FormValue("sort"))
	sortAccounts(users, usage, order)
	data := pageData{Title: "Administration", Nav: "admin", Name: user.Name, Avatar: avatarOf(user), CSRF: csrfToken(cookie), IsAdmin: true,
		Admin: &adminPage{Overview: overviewOf(users, usage), Sort: order, CSRF: csrfToken(cookie), Self: user.ID, SelfEmail: user.Email, PublicURL: s.cfg.PublicURL,
			Local: s.cfg.Auth.Local.Enabled, Registration: registrationText(s.cfg.Auth.Local.Registration), Mail: s.cfg.Mail.Enabled(), MailHost: s.cfg.Mail.Host,
			InviteLinks: s.cfg.Auth.Local.Registration.InviteLinks(), InviteDays: strconv.Itoa(defaultInviteDays), InviteQuota: "default"}}
	for _, p := range s.cfg.Auth.OIDC.Providers {
		data.Admin.Providers = append(data.Admin.Providers, adminProvider{Name: p.Name, Available: s.oidc[p.ID].available()})
	}
	for _, u := range users {
		if u.Pending {
			data.Admin.Pending = append(data.Admin.Pending, adminPending{ID: u.ID, Name: u.Name, Email: u.Email, Avatar: avatarOf(u), Confirmed: u.EmailVerified, Registered: adminTime(u.CreatedAt)})
			continue
		}
		row := adminUser{ID: u.ID, Name: u.Name, DisplayName: u.DisplayName, Email: u.Email, Role: u.Role, Avatar: avatarOf(u),
			Usage: usageOf(usage[u.ID], s.quotaOf(u.Quota)), Methods: s.signInMethods(u, identities[u.ID]), Disabled: u.Disabled}
		if !u.LastSignIn.IsZero() {
			row.LastSignIn = adminTime(u.LastSignIn)
		}
		if u.Deleting() {
			row.DeleteAt = u.DeleteAt.Format("2 Jan 2006")
		}
		switch {
		case u.Quota == nil:
			row.QuotaValue = "default"
		case *u.Quota == 0:
			row.QuotaValue = "0"
		default:
			row.QuotaValue = strconv.FormatInt((*u.Quota+1<<20-1)>>20, 10)
		}
		data.Admin.Users = append(data.Admin.Users, row)
	}
	if data.Admin.InviteLinks {
		links, err := s.store.InviteLinks(ctx)
		if err != nil {
			return pageData{}, err
		}
		for _, l := range links {
			data.Admin.Links = append(data.Admin.Links, adminLink{ID: l.ID, Note: l.Note, CreatedBy: l.CreatedBy, Expires: adminTime(l.ExpiresAt), Quota: s.quotaLabel(l.Quota)})
		}
	}
	if data.Admin.Audit, err = s.auditPage(r); err != nil {
		return pageData{}, err
	}
	data.Admin.Sorts = sortLinks(order, data.Admin.Audit.Before)
	settings := data.Admin
	settings.MaxUpload = quotaText(s.cfg.MaxUploadBytes)
	settings.DefaultQuota = quotaText(s.cfg.QuotaBytes)
	settings.RateLimit = perMinute(s.cfg.RateLimit)
	settings.Session = "no end"
	if s.cfg.SessionLifetime > 0 {
		settings.Session = strconv.Itoa(int(s.cfg.SessionLifetime.Hours()/24)) + " days"
	}
	settings.MemberWrites = perMinute(s.cfg.MemberWritesPerMinute)
	if s.cfg.MemberBytesPerDay == 0 {
		settings.MemberBytes = "none"
	} else {
		settings.MemberBytes = quotaText(s.cfg.MemberBytesPerDay) + " a day"
	}
	if s.cfg.InviteLimit == 0 {
		settings.Invitations = "optional, no limit an hour"
	} else if s.cfg.InvitationsRequired {
		settings.Invitations = fmt.Sprintf("required, at most %d an hour", s.cfg.InviteLimit)
	} else {
		settings.Invitations = fmt.Sprintf("optional, at most %d an hour", s.cfg.InviteLimit)
	}
	return data, nil
}

// quotaLabel writes an account's quota: bytes, 0 for no limit, nil for the server's default.
func (s *Server) quotaLabel(quota *int64) string {
	switch {
	case quota == nil:
		return "default (" + quotaText(s.cfg.QuotaBytes) + ")"
	case *quota == 0:
		return "no limit"
	}
	return humanBytes(*quota)
}

func adminTime(t time.Time) string { return t.Format("2 Jan 2006 15:04") }

// signInMethods names the ways the account signs in: a password, and the providers of its identities by name, or by
// their issuer's host when the provider is no longer configured.
func (s *Server) signInMethods(user *store.User, identities []store.Identity) []string {
	var out []string
	if user.PasswordHash != "" {
		out = append(out, "password")
	}
	for _, i := range identities {
		name := i.Issuer
		if p := s.providerOf(i.Issuer); p != nil {
			name = p.config.Name
		} else if u, err := url.Parse(i.Issuer); err == nil && u.Host != "" {
			name = u.Host
		}
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// parseQuota reads a quota from a form: a number of megabytes, 0 for no limit, or default (or nothing) for the
// server's, which is nil.
func parseQuota(value string) (*int64, bool) {
	if value == "" || value == "default" {
		return nil, true
	}
	mb, err := strconv.ParseInt(value, 10, 64)
	if err != nil || mb < 0 || mb > 1<<40 {
		return nil, false
	}
	bytes := mb << 20
	return &bytes, true
}

// auditBefore reads the event the page of the audit log starts before, from the address or a form of the page;
// 0, the newest page, for anything else.
func auditBefore(r *http.Request) int64 {
	before, err := strconv.ParseInt(r.FormValue("before"), 10, 64)
	if err != nil {
		return 0
	}
	return max(before, 0)
}

// auditPage reads the page of the audit log the request names with before.
func (s *Server) auditPage(r *http.Request) (auditPage, error) {
	if s.cfg.AuditRetention == 0 {
		return auditPage{}, nil
	}
	page := auditPage{Kept: true, Days: days(s.cfg.AuditRetention)}
	page.Before = auditBefore(r)
	entries, err := s.store.Audit(r.Context(), s.auditSince(), page.Before, auditPageSize+1)
	if err != nil {
		return page, err
	}
	if len(entries) > auditPageSize {
		entries = entries[:auditPageSize]
		page.Older = entries[auditPageSize-1].ID
	}
	for _, e := range entries {
		page.Entries = append(page.Entries, auditRow{At: e.At.UTC().Format(time.DateTime), Event: e.Event,
			Warning: e.Level != slog.LevelInfo.String(), Details: e.Details})
	}
	return page, nil
}

func days(d time.Duration) string {
	if n := int(d.Hours() / 24); n != 1 {
		return strconv.Itoa(n) + " days"
	}
	return "day"
}

// adminDone goes back to the administration page after an action, with the accounts in the order they were in
// and the audit log on the page it was on.
func adminDone(w http.ResponseWriter, r *http.Request, done string) {
	page := adminPage{Sort: accountSort(r.FormValue("sort")), Audit: auditPage{Before: auditBefore(r)}}
	http.Redirect(w, r, "/admin?done="+done+page.PlaceQuery("&"), http.StatusSeeOther)
}

// adminTarget finds the account a form of the administration page names by its id.
func (s *Server) adminTarget(r *http.Request) (*store.User, error) {
	id, err := strconv.ParseInt(r.PostFormValue("user"), 10, 64)
	if err != nil {
		return nil, store.ErrNotFound
	}
	return s.store.User(r.Context(), id)
}

func (s *Server) adminNoSuchAccount(w http.ResponseWriter) {
	s.message(w, http.StatusNotFound, "No such account", "Open the administration page again; the account may have been deleted.")
}

// adminSetDisabled blocks or unblocks an account; blocking also ends its sign-ins (store.SetDisabled).
func (s *Server) adminSetDisabled(w http.ResponseWriter, r *http.Request, disabled bool) {
	user, cookie := s.adminForm(w, r)
	if user == nil {
		return
	}
	target, err := s.adminTarget(r)
	if err != nil {
		s.adminNoSuchAccount(w)
		return
	}
	if disabled && target.ID == user.ID {
		s.showAdmin(w, r, http.StatusBadRequest, user, cookie, "", "Your own account cannot be blocked from this page.")
		return
	}
	if err := s.store.SetDisabled(r.Context(), target.ID, disabled); err != nil {
		s.failStore(w, err)
		return
	}
	if disabled {
		s.auditInfo(r.Context(), "account blocked on the administration page", "user", target.Name, "by", user.Name)
		adminDone(w, r, "disable")
	} else {
		s.auditInfo(r.Context(), "account unblocked on the administration page", "user", target.Name, "by", user.Name)
		adminDone(w, r, "enable")
	}
}

func (s *Server) adminDisable(w http.ResponseWriter, r *http.Request) { s.adminSetDisabled(w, r, true) }
func (s *Server) adminEnable(w http.ResponseWriter, r *http.Request)  { s.adminSetDisabled(w, r, false) }

// adminQuota sets an account's quota: a number of megabytes, 0 for no limit, or default for the server's.
func (s *Server) adminQuota(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.adminForm(w, r)
	if user == nil {
		return
	}
	target, err := s.adminTarget(r)
	if err != nil {
		s.adminNoSuchAccount(w)
		return
	}
	value := strings.TrimSpace(r.PostFormValue("quota"))
	quota, ok := parseQuota(value)
	if !ok {
		s.showAdmin(w, r, http.StatusBadRequest, user, cookie, "", quotaProblem(value))
		return
	}
	if err := s.store.SetQuota(r.Context(), target.ID, quota); err != nil {
		s.failStore(w, err)
		return
	}
	s.auditInfo(r.Context(), "quota set on the administration page", "user", target.Name, "by", user.Name, "quota", value)
	adminDone(w, r, "quota")
}

func quotaProblem(value string) string {
	return "The quota is a number of megabytes (0 for no limit) or default, not “" + value + "”."
}

const (
	defaultInviteDays = 7
	maxInviteDays     = 90
	maxInviteNote     = 100
)

// adminInviteLink makes an invite link and shows it once; only its hash is stored.
func (s *Server) adminInviteLink(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.adminForm(w, r)
	if user == nil {
		return
	}
	note := strings.TrimSpace(r.PostFormValue("note"))
	days, quotaValue := strings.TrimSpace(r.PostFormValue("days")), strings.TrimSpace(r.PostFormValue("quota"))
	again := func(problem string) {
		data, err := s.adminData(r, user, cookie)
		if err != nil {
			s.failStore(w, err)
			return
		}
		data.Error = problem
		data.Admin.InviteNote, data.Admin.InviteDays, data.Admin.InviteQuota = note, days, quotaValue
		s.page(w, http.StatusBadRequest, "admin", data)
	}
	n, err := strconv.Atoi(days)
	quota, quotaOK := parseQuota(quotaValue)
	switch {
	case !s.cfg.Auth.Local.Registration.InviteLinks():
		again("Invite links are switched off: set auth.local.registration in config.yaml to invite, approval or true.")
		return
	case err != nil || n < 1 || n > maxInviteDays:
		again(fmt.Sprintf("An invite link works for 1 to %d days, not “%s”.", maxInviteDays, days))
		return
	case !quotaOK:
		again(quotaProblem(quotaValue))
		return
	case utf8.RuneCountInString(note) > maxInviteNote:
		again(fmt.Sprintf("The note has at most %d characters.", maxInviteNote))
		return
	}
	token := randomToken()
	if err := s.store.AddInviteLink(r.Context(), hashToken(token), user.ID, note, quota, time.Duration(n)*24*time.Hour); err != nil {
		s.failStore(w, err)
		return
	}
	s.auditInfo(r.Context(), "invite link made on the administration page", "by", user.Name, "days", n, "quota", quotaValue)
	// redirected, so reloading the page does not make another link; the page shows this one once
	shown := s.newLinks.put(hashToken(cookie), s.cfg.PublicURL+"/invite?token="+token)
	adminDone(w, r, "invite&link="+shown)
}

// shownOnce keeps values for one browser session to take once, within a few minutes.
type shownOnce struct {
	mu     sync.Mutex
	values map[string]shownValue
}

type shownValue struct {
	session, value string
	until          time.Time
}

const shownFor = 5 * time.Minute

// put keeps the value for the session and returns the id to take it with.
func (o *shownOnce) put(session, value string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	now := time.Now()
	if o.values == nil {
		o.values = map[string]shownValue{}
	}
	for id, v := range o.values {
		if now.After(v.until) {
			delete(o.values, id)
		}
	}
	id := randomToken()
	o.values[id] = shownValue{session: session, value: value, until: now.Add(shownFor)}
	return id
}

// take returns the value kept under the id for the session and forgets it; empty when there is none.
func (o *shownOnce) take(session, id string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	v, ok := o.values[id]
	if !ok || v.session != session || time.Now().After(v.until) {
		return ""
	}
	delete(o.values, id)
	return v.value
}

// adminWithdrawInviteLink deletes an invite link that was not used yet.
func (s *Server) adminWithdrawInviteLink(w http.ResponseWriter, r *http.Request) {
	user, _ := s.adminForm(w, r)
	if user == nil {
		return
	}
	id, err := strconv.ParseInt(r.PostFormValue("link"), 10, 64)
	if err == nil {
		err = s.store.DeleteInviteLink(r.Context(), id)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.failStore(w, err)
		return
	}
	if err != nil {
		s.message(w, http.StatusNotFound, "No such invite link", "Open the administration page again; the link may have been used or withdrawn.")
		return
	}
	s.auditInfo(r.Context(), "invite link withdrawn on the administration page", "by", user.Name)
	adminDone(w, r, "withdraw")
}

// adminPendingTarget finds the account waiting for approval that a form names; it answers itself when there is none.
func (s *Server) adminPendingTarget(w http.ResponseWriter, r *http.Request) (*store.User, *store.User) {
	user, _ := s.adminForm(w, r)
	if user == nil {
		return nil, nil
	}
	target, err := s.adminTarget(r)
	if err == nil && !target.Pending {
		err = store.ErrNotFound
	}
	if err != nil {
		s.adminPendingFailed(w, err)
		return nil, nil
	}
	return user, target
}

func (s *Server) adminPendingFailed(w http.ResponseWriter, err error) {
	if !errors.Is(err, store.ErrNotFound) {
		s.failStore(w, err)
		return
	}
	s.message(w, http.StatusNotFound, "No such registration", "Open the administration page again; the account may have been approved or deleted already.")
}

// adminApprove lets an account that waits for approval sign in, and tells it so by mail at a confirmed address.
func (s *Server) adminApprove(w http.ResponseWriter, r *http.Request) {
	user, target := s.adminPendingTarget(w, r)
	if user == nil {
		return
	}
	if err := s.store.Approve(r.Context(), target.ID); err != nil {
		s.adminPendingFailed(w, err)
		return
	}
	s.auditInfo(r.Context(), "account approved on the administration page", "user", target.Name, "by", user.Name)
	if target.EmailVerified {
		s.send(target.Email, "Your BrainSpace sync account is ready", "Hello "+target.Name+",\n\nan administrator approved your account. Sign in from BrainSpace under Settings › Sync.\n")
	}
	adminDone(w, r, "approve")
}

// adminReject deletes an account that waits for approval.
func (s *Server) adminReject(w http.ResponseWriter, r *http.Request) {
	user, target := s.adminPendingTarget(w, r)
	if user == nil {
		return
	}
	if err := s.store.DeletePending(r.Context(), target.ID); err != nil {
		s.adminPendingFailed(w, err)
		return
	}
	s.auditInfo(r.Context(), "registration rejected on the administration page; account deleted", "user", target.Name, "by", user.Name)
	adminDone(w, r, "reject")
}

// adminAddUser adds an account, as `user add` does: an address given counts as confirmed. Without a password, the
// account is mailed a link to set one.
func (s *Server) adminAddUser(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.adminForm(w, r)
	if user == nil {
		return
	}
	ctx := r.Context()
	name, email := store.CleanName(r.PostFormValue("username")), store.CleanName(r.PostFormValue("email"))
	password, admin := r.PostFormValue("password"), r.PostFormValue("admin") != ""
	again := func(problem string) {
		data, err := s.adminData(r, user, cookie)
		if err != nil {
			s.failStore(w, err)
			return
		}
		data.Error = problem
		data.Admin.NewName, data.Admin.NewEmail, data.Admin.NewAdmin = name, email, admin
		s.page(w, http.StatusBadRequest, "admin", data)
	}
	switch {
	case !ValidName(name) || strings.Contains(name, "@"):
		again("A user name has 2 to 63 letters, digits, dots, dashes or underscores.")
		return
	case email != "" && !validEmail(email):
		again("Enter one email address, or none.")
		return
	case password == "" && s.mail == nil:
		again("Give the account a password of at least 10 characters.")
		return
	case password == "" && email == "":
		again("Give the account a password of at least 10 characters, or an email address to mail it a link to set one.")
		return
	case password != "" && len(password) < 10:
		again("The password needs at least 10 characters.")
		return
	}
	hash := ""
	if password != "" {
		hash = HashPassword(password)
	}
	create := s.store.CreateUser
	if email != "" {
		create = s.store.CreateConfirmedUser
	}
	created, err := create(ctx, name, email, hash)
	switch {
	case errors.Is(err, store.ErrEmailTaken):
		again("Another account has the address " + email + ".")
		return
	case errors.Is(err, store.ErrConflict):
		again("The user name " + name + " is taken.")
		return
	case err != nil:
		s.failStore(w, err)
		return
	}
	role := store.RoleUser
	if admin {
		role = store.RoleAdmin
		if err := s.store.SetRole(ctx, created.ID, role); err != nil {
			s.failStore(w, err)
			return
		}
	}
	s.auditInfo(ctx, "account added on the administration page", "user", created.Name, "by", user.Name, "role", role)
	if password != "" {
		adminDone(w, r, "add")
		return
	}
	s.mailTo(ctx, created, "reset", emailTTL, "Your BrainSpace sync account",
		"an administrator made you an account on this BrainSpace sync server, with the user name "+created.Name+". Set its password with this link, which works for a day:", "/reset")
	adminDone(w, r, "addmail")
}

// adminDeletePage asks for the administrator's password before deleting an account, and names the shared decks
// the deletion deletes for others too.
func (s *Server) adminDeletePage(w http.ResponseWriter, r *http.Request) {
	user, cookie, ok := s.accountUser(r)
	if !ok {
		http.Redirect(w, r, "/account?next=/admin", http.StatusSeeOther)
		return
	}
	if user.Role != store.RoleAdmin {
		s.adminForbidden(w)
		return
	}
	id, err := strconv.ParseInt(r.URL.Query().Get("user"), 10, 64)
	var target *store.User
	if err == nil {
		target, err = s.store.User(r.Context(), id)
	}
	if err != nil {
		s.adminNoSuchAccount(w)
		return
	}
	s.adminDeleteForm(w, r, http.StatusOK, user, cookie, target, "")
}

func (s *Server) adminDeleteForm(w http.ResponseWriter, r *http.Request, status int, user *store.User, cookie string, target *store.User, problem string) {
	if target.ID == user.ID {
		s.message(w, http.StatusBadRequest, "Your own account", "Delete your own account on your account page.")
		return
	}
	shared, err := s.store.SharedDocs(r.Context(), target.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	s.page(w, status, "adminDelete", pageData{Title: "Delete " + target.Name, Name: user.Name, Error: problem, IsAdmin: true,
		CSRF: csrfToken(cookie), HasPassword: user.PasswordHash != "", Shared: shared,
		Admin: &adminPage{Sort: accountSort(r.FormValue("sort")), Audit: auditPage{Before: auditBefore(r)}, DeleteID: target.ID, DeleteName: target.Name}})
}

// adminDelete deletes an account at once, as `user delete` does, once the administrator's own password is right.
func (s *Server) adminDelete(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.adminForm(w, r)
	if user == nil {
		return
	}
	target, err := s.adminTarget(r)
	if err != nil {
		s.adminNoSuchAccount(w)
		return
	}
	if target.ID == user.ID {
		s.adminDeleteForm(w, r, http.StatusBadRequest, user, cookie, target, "")
		return
	}
	if user.PasswordHash == "" {
		s.adminDeleteForm(w, r, http.StatusForbidden, user, cookie, target, "Your account has no password to confirm the deletion with.")
		return
	}
	wait, problem := s.checkDeletePassword(r, user, r.PostFormValue("password"), "deletion of an account on the administration page with a wrong password")
	switch {
	case wait > 0:
		s.adminDeleteForm(w, r, http.StatusTooManyRequests, user, cookie, target, problem)
		return
	case problem != "":
		s.adminDeleteForm(w, r, http.StatusForbidden, user, cookie, target, problem)
		return
	}
	if err := s.deleteTheAccount(r.Context(), target); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			s.adminNoSuchAccount(w)
			return
		}
		s.failStore(w, err)
		return
	}
	s.auditInfo(r.Context(), "account deleted on the administration page", "user", target.Name, "by", user.Name, "address", s.clientIP(r))
	adminDone(w, r, "delete")
}

// adminPassword mails the account a link to set a new password, the same link "Forgot your password?" sends. It goes
// only to an address the account has confirmed: a link mailed anywhere else could give someone else a sign-in.
func (s *Server) adminPassword(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.adminForm(w, r)
	if user == nil {
		return
	}
	target, err := s.adminTarget(r)
	if err != nil {
		s.adminNoSuchAccount(w)
		return
	}
	var problem string
	switch {
	case s.mail == nil:
		problem = "This server cannot send mail (no SMTP_HOST). Set a new password with `brainspace-sync user passwd` on the command line."
	case target.Disabled:
		problem = "The account is blocked; unblock it before mailing it a link."
	case target.Email == "":
		problem = "The account has no email address. Give it one with `brainspace-sync user email` first."
	case !target.EmailVerified:
		problem = "The account's email address is not confirmed, so no link is mailed there."
	}
	if problem != "" {
		s.showAdmin(w, r, http.StatusBadRequest, user, cookie, "", problem)
		return
	}
	s.mailTo(r.Context(), target, "reset", resetTTL, "Set a new password for BrainSpace sync",
		"the administrator of this BrainSpace sync server asked for a link to set a new password for your account. This link works for an hour:", "/reset")
	s.auditInfo(r.Context(), "password reset link mailed from the administration page", "user", target.Name, "by", user.Name)
	adminDone(w, r, "password")
}

// adminMail sends a test mail through the configured mailer, to the address in the form or the administrator's own.
func (s *Server) adminMail(w http.ResponseWriter, r *http.Request) {
	user, cookie := s.adminForm(w, r)
	if user == nil {
		return
	}
	to := store.CleanName(r.PostFormValue("email"))
	if to == "" {
		to = user.Email
	}
	switch {
	case s.mail == nil:
		s.showAdmin(w, r, http.StatusBadRequest, user, cookie, "", "This server cannot send mail (no SMTP_HOST), so there is nothing to test.")
	case !validEmail(to):
		s.showAdmin(w, r, http.StatusBadRequest, user, cookie, "", "Enter one email address to send the test mail to.")
	case !s.mailed.once("test "+to, mailGap):
		s.showAdmin(w, r, http.StatusBadRequest, user, cookie, "", "A test mail went to "+to+" a moment ago already.")
	default:
		s.send(to, "A test mail from your BrainSpace sync server", "Hello,\n\nthis is a test mail from the BrainSpace sync server. Mail works.")
		s.auditInfo(r.Context(), "test mail sent from the administration page", "to", to, "by", user.Name)
		adminDone(w, r, "mail")
	}
}

func registrationText(mode config.Registration) string {
	switch mode {
	case config.RegistrationOpen:
		return "open"
	case config.RegistrationInvite:
		return "with an invite link"
	case config.RegistrationApproval:
		return "open, approved by an administrator"
	}
	return "closed"
}

// humanBytes writes a byte count as people read it, e.g. "512 MB", "1.5 GB" or "2 KB".
func humanBytes(n int64) string {
	switch {
	case n <= 0:
		return "0"
	case n < 1<<10:
		return fmt.Sprintf("%d B", n)
	case n < 1<<20:
		return fmt.Sprintf("%d KB", (n+1<<10-1)>>10)
	}
	for _, unit := range []struct {
		name  string
		shift uint
	}{{"TB", 40}, {"GB", 30}} {
		if n >= 1<<unit.shift {
			return fmt.Sprintf("%g %s", math.Round(float64(n)/float64(int64(1)<<unit.shift)*10)/10, unit.name)
		}
	}
	return fmt.Sprintf("%g MB", math.Round(float64(n)/(1<<20)*10)/10)
}

// quotaText writes a limit of bytes, 0 for none.
func quotaText(n int64) string {
	if n == 0 {
		return "no limit"
	}
	return humanBytes(n)
}

func perMinute(n int) string {
	if n == 0 {
		return "none"
	}
	return fmt.Sprintf("%d a minute", n)
}
