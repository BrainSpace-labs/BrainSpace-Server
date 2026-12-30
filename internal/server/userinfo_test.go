package server

import (
	"context"
	"strings"
	"testing"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

func (f *fixture) statusThroughProvider() int {
	f.t.Helper()
	res, _ := f.throughProvider("idp")
	res.Body.Close()
	return res.StatusCode
}

func profileOnlyAtUserInfo(t *testing.T, status int, claims map[string]any) *issuer {
	idp := newIssuer(t)
	idp.extra = map[string]any{"preferred_username": nil, "email": nil, "email_verified": nil}
	idp.userInfo = func() (int, map[string]any) { return status, claims }
	return idp
}

func TestProfileFromUserInfo(t *testing.T) {
	idp := profileOnlyAtUserInfo(t, 200, map[string]any{"sub": "sub-1", "preferred_username": "ada", "name": "Ada Lovelace", "email": "ada@example.org",
		"email_verified": true, "groups": []string{"brainspace", "admins"}, "quota_mb": 5, "sid": "not-from-here"})
	f := start(t, "", withProvider(idp, func(p *config.OIDCProvider) {
		p.AllowedDomains = []string{"example.org"}
		p.RequiredClaim = &config.Claim{Name: "groups", Value: "brainspace"}
		p.AdminClaim = &config.Claim{Name: "groups", Value: "admins"}
		p.QuotaClaim = "quota_mb"
	}))
	if status := f.statusThroughProvider(); status != 303 {
		t.Fatalf("signing in: %d", status)
	}
	ada, err := f.store.UserByName(context.Background(), "ada")
	if err != nil {
		t.Fatal(err)
	}
	if ada.DisplayName != "Ada Lovelace" || ada.Email != "ada@example.org" || !ada.EmailVerified || ada.Role != store.RoleAdmin || ada.Quota == nil || *ada.Quota != 5<<20 {
		t.Fatalf("ada: %+v", ada)
	}
}

func TestTheIdentityTokenWinsOverUserInfo(t *testing.T) {
	idp := newIssuer(t)
	idp.extra = map[string]any{"groups": []string{"staff"}}
	idp.userInfo = func() (int, map[string]any) {
		return 200, map[string]any{"sub": "sub-1", "preferred_username": "eve", "email": "eve@example.org", "email_verified": true,
			"groups": []string{"admins"}, "quota_mb": 5}
	}
	f := start(t, "", withProvider(idp, func(p *config.OIDCProvider) {
		p.AdminClaim = &config.Claim{Name: "groups", Value: "admins"}
		p.QuotaClaim = "quota_mb"
	}))
	if status := f.statusThroughProvider(); status != 303 {
		t.Fatalf("signing in: %d", status)
	}
	grace, err := f.store.UserByName(context.Background(), "grace")
	if err != nil {
		t.Fatal(err)
	}
	if grace.Email != "grace@example.org" || grace.Role != store.RoleUser || grace.Quota == nil {
		t.Fatalf("grace: %+v", grace)
	}
}

func TestUserInfoVerifiesOnlyItsOwnAddress(t *testing.T) {
	for name, claims := range map[string]map[string]any{
		"an address without email_verified": {"sub": "sub-1", "preferred_username": "ada", "email": "ada@example.org"},
		"email_verified without an address": {"sub": "sub-1", "preferred_username": "ada", "email_verified": true},
	} {
		t.Run(name, func(t *testing.T) {
			idp := profileOnlyAtUserInfo(t, 200, claims)
			idp.extra["email"] = "someone-else@example.org"
			f := start(t, "", withProvider(idp, nil))
			if status := f.statusThroughProvider(); status != 303 {
				t.Fatalf("signing in: %d", status)
			}
			if ada, err := f.store.UserByName(context.Background(), "ada"); err != nil || ada.Email != "" {
				t.Fatalf("ada: %+v, %v", ada, err)
			}
		})
	}
}

func TestARequiredEmailVerifiedIsNotTakenFromElsewhere(t *testing.T) {
	idp := profileOnlyAtUserInfo(t, 200, map[string]any{"sub": "sub-1", "preferred_username": "ada", "email_verified": true})
	idp.extra["email"] = "someone-else@example.org"
	f := start(t, "", withProvider(idp, func(p *config.OIDCProvider) {
		p.RequiredClaim = &config.Claim{Name: "email_verified", Value: "true"}
	}))
	if status := f.statusThroughProvider(); status != 403 {
		t.Fatalf("an address nobody verified: %d", status)
	}
	idp.userInfo = func() (int, map[string]any) {
		return 200, map[string]any{"sub": "sub-1", "preferred_username": "ada", "email": "ada@example.org", "email_verified": true}
	}
	if status := f.statusThroughProvider(); status != 303 {
		t.Fatalf("a verified address: %d", status)
	}
	if ada, err := f.store.UserByName(context.Background(), "ada"); err != nil || ada.Email != "ada@example.org" {
		t.Fatalf("ada: %+v, %v", ada, err)
	}
}

func TestUserInfoThatCannotBeUsed(t *testing.T) {
	admins := func(p *config.OIDCProvider) { p.AdminClaim = &config.Claim{Name: "groups", Value: "admins"} }
	domains := func(p *config.OIDCProvider) { p.AllowedDomains = []string{"example.org"} }
	someoneElse := map[string]any{"sub": "sub-2", "preferred_username": "eve", "email": "eve@example.org", "email_verified": true, "groups": "admins"}
	for _, c := range []struct {
		name   string
		status int
		claims map[string]any
		change func(*config.OIDCProvider)
		want   int
	}{
		{"an error, for a new account", 500, nil, nil, 401},
		{"an error, with a role to decide", 500, nil, admins, 401},
		{"an error, with a domain to check", 500, nil, domains, 401},
		{"someone else, with a role to decide", 200, someoneElse, admins, 401},
		{"someone else, for a new account", 200, someoneElse, nil, 401},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := start(t, "", withProvider(profileOnlyAtUserInfo(t, c.status, c.claims), c.change))
			if status := f.statusThroughProvider(); status != c.want {
				t.Fatalf("%d, want %d", status, c.want)
			}
			if _, err := f.store.UserByName(context.Background(), "eve"); err == nil {
				t.Fatal("an account named after someone else")
			}
		})
	}
}

func TestNamesOfAnUnexpectedTypeCountAsMissing(t *testing.T) {
	odd := map[string]any{"preferred_username": 7, "name": map[string]any{"a": "b"}}
	for _, c := range []struct {
		name        string
		userInfo    map[string]any
		username    string
		displayName string
	}{
		{"userinfo has them", map[string]any{"sub": "sub-1", "preferred_username": "ada", "name": "Ada Lovelace"}, "ada", "Ada Lovelace"},
		{"userinfo has them wrong too", map[string]any{"sub": "sub-1", "preferred_username": []string{"ada"}, "name": 7}, "grace", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			idp := newIssuer(t)
			idp.extra = odd
			idp.userInfo = func() (int, map[string]any) { return 200, c.userInfo }
			f := start(t, "", withProvider(idp, nil))
			for range 2 {
				if status := f.statusThroughProvider(); status != 303 {
					t.Fatalf("signing in: %d", status)
				}
			}
			if user, err := f.store.UserByName(context.Background(), c.username); err != nil || user.DisplayName != c.displayName {
				t.Fatalf("%+v, %v", user, err)
			}
		})
	}
}

func TestAnExistingAccountNeedsNoNamesFromUserInfo(t *testing.T) {
	asked := 0
	idp := newIssuer(t)
	idp.extra = map[string]any{"preferred_username": nil}
	idp.userInfo = func() (int, map[string]any) {
		asked++
		return 200, map[string]any{"sub": "sub-1", "preferred_username": "ada", "name": "Ada Lovelace"}
	}
	f := start(t, "", withProvider(idp, nil))
	for range 3 {
		if status := f.statusThroughProvider(); status != 303 {
			t.Fatalf("signing in: %d", status)
		}
	}
	if asked != 1 {
		t.Fatalf("userinfo was asked %d times, want once for the new account", asked)
	}
}

func TestAFailingUserInfoGivesNoAccountAMakeshiftName(t *testing.T) {
	status := 500
	idp := profileOnlyAtUserInfo(t, 200, nil)
	idp.userInfo = func() (int, map[string]any) {
		return status, map[string]any{"sub": "sub-1", "preferred_username": "ada", "name": "Ada Lovelace"}
	}
	f := start(t, "", withProvider(idp, nil))
	for _, c := range []struct{ userInfo, want int }{{500, 401}, {200, 303}, {500, 303}} {
		status = c.userInfo
		if got := f.statusThroughProvider(); got != c.want {
			t.Fatalf("userinfo %d: %d, want %d", c.userInfo, got, c.want)
		}
	}
	if _, err := f.store.UserByName(context.Background(), "user"); err == nil {
		t.Fatal("an account named user")
	}
	if ada, err := f.store.UserByName(context.Background(), "ada"); err != nil || ada.DisplayName != "Ada Lovelace" {
		t.Fatalf("ada: %+v, %v", ada, err)
	}
}

func TestANameInTheIdentityTokenIsEnoughForANewAccount(t *testing.T) {
	idp := profileOnlyAtUserInfo(t, 500, nil)
	idp.extra["preferred_username"] = "ada"
	f := start(t, "", withProvider(idp, nil))
	if status := f.statusThroughProvider(); status != 303 {
		t.Fatalf("signing in: %d", status)
	}
	if _, err := f.store.UserByName(context.Background(), "ada"); err != nil {
		t.Fatal(err)
	}
}

func TestAFailingUserInfoLeavesTheRole(t *testing.T) {
	status := 200
	idp := newIssuer(t)
	idp.userInfo = func() (int, map[string]any) {
		return status, map[string]any{"sub": "sub-1", "groups": "admins"}
	}
	f := start(t, "", withProvider(idp, func(p *config.OIDCProvider) {
		p.AdminClaim = &config.Claim{Name: "groups", Value: "admins"}
	}))
	for _, c := range []struct{ userInfo, want int }{{200, 303}, {503, 401}} {
		status = c.userInfo
		if got := f.statusThroughProvider(); got != c.want {
			t.Fatalf("userinfo %d: %d, want %d", c.userInfo, got, c.want)
		}
		if grace, _ := f.store.UserByName(context.Background(), "grace"); grace.Role != store.RoleAdmin {
			t.Fatalf("userinfo %d: grace is %s", c.userInfo, grace.Role)
		}
	}
}

func TestTheDisplayNameOfANewAccount(t *testing.T) {
	idp := newIssuer(t)
	f := start(t, "", withProvider(idp, nil))
	ctx := context.Background()
	for _, c := range []struct {
		subject, username string
		name              any
		want              string
	}{
		{"sub-1", "grace", " Grace  Hopper ", "Grace Hopper"},
		{"sub-2", "ada", strings.Repeat("a", maxDisplayName+1), ""},
		{"sub-3", "eve", "Eve\u202e", ""},
		{"sub-4", "bob", nil, ""},
	} {
		idp.subject, idp.username, idp.email, idp.extra = c.subject, c.username, "", map[string]any{"name": c.name}
		if status := f.statusThroughProvider(); status != 303 {
			t.Fatalf("%s: %d", c.username, status)
		}
		if user, err := f.store.UserByName(ctx, c.username); err != nil || user.DisplayName != c.want {
			t.Fatalf("%s: %+v, %v", c.username, user, err)
		}
	}

	if err := f.store.SetDisplayName(ctx, f.userID("grace"), ""); err != nil {
		t.Fatal(err)
	}
	idp.subject, idp.extra = "sub-1", map[string]any{"name": "Grace Hopper"}
	f.statusThroughProvider()
	if grace, _ := f.store.UserByName(ctx, "grace"); grace.DisplayName != "" {
		t.Fatalf("a later sign-in set the display name again: %q", grace.DisplayName)
	}
}

func TestAVerifiedAddressNamesANewAccountWhenUserInfoFails(t *testing.T) {
	for _, c := range []struct {
		name     string
		username any
		email    string
		verified any
		want     int
	}{
		{"a verified address", nil, "grace@example.org", true, 303},
		{"an unusable user name and a verified address", "Grace Hopper", "grace@example.org", true, 303},
		{"an address nobody verified", nil, "grace@example.org", false, 401},
		{"an address without email_verified", nil, "grace@example.org", nil, 401},
		{"an address that gives no name", nil, "g@example.org", true, 401},
	} {
		t.Run(c.name, func(t *testing.T) {
			idp := profileOnlyAtUserInfo(t, 500, nil)
			idp.extra = map[string]any{"preferred_username": c.username, "email": c.email, "email_verified": c.verified}
			f := start(t, "", withProvider(idp, nil))
			if status := f.statusThroughProvider(); status != c.want {
				t.Fatalf("%d, want %d", status, c.want)
			}
			if _, err := f.store.UserByName(context.Background(), "grace"); (err == nil) != (c.want == 303) {
				t.Fatalf("grace: %v", err)
			}
		})
	}
}

func TestAFailingUserInfoDoesNotStopAnAccountItCouldNotName(t *testing.T) {
	idp := profileOnlyAtUserInfo(t, 500, nil)
	idp.extra = map[string]any{"preferred_username": "Grace Hopper", "email": "grace@example.org", "email_verified": false}
	f := start(t, "", withProvider(idp, nil))
	if status := f.statusThroughProvider(); status != 303 {
		t.Fatalf("signing in: %d", status)
	}
}

func TestEmptyNamesCountAsMissing(t *testing.T) {
	idp := profileOnlyAtUserInfo(t, 200, map[string]any{"sub": "sub-1", "preferred_username": "ada", "name": "Ada Lovelace"})
	idp.extra["preferred_username"], idp.extra["name"] = "", " "
	f := start(t, "", withProvider(idp, nil))
	if status := f.statusThroughProvider(); status != 303 {
		t.Fatalf("signing in: %d", status)
	}
	if ada, err := f.store.UserByName(context.Background(), "ada"); err != nil || ada.DisplayName != "Ada Lovelace" {
		t.Fatalf("ada: %+v, %v", ada, err)
	}
}

func TestTheAnswerOfAFailingUserInfoStaysOutOfTheAuditLog(t *testing.T) {
	idp := profileOnlyAtUserInfo(t, 502, map[string]any{"page": strings.Repeat("bad gateway ", 1000)})
	f := start(t, "", withProvider(idp, nil))
	if status := f.statusThroughProvider(); status != 401 {
		t.Fatalf("signing in: %d", status)
	}
	audited := f.audited()
	if !strings.Contains(audited, "reason="+errUserInfo.Error()+"\n") || strings.Contains(audited, "bad gateway") {
		t.Fatalf("audited:\n%.500s", audited)
	}
}
