package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/config"
	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

type profileClaims struct {
	Email         string          `json:"email"`
	EmailVerified json.RawMessage `json:"email_verified"`
	SID           string          `json:"sid"`
	Username      string          `json:"-"`
	Name          string          `json:"-"`
}

func readProfile(claims map[string]any) (profileClaims, error) {
	var profile profileClaims
	encoded, err := json.Marshal(claims)
	if err != nil {
		return profile, err
	}
	profile.Username, _ = claims["preferred_username"].(string)
	profile.Name, _ = claims["name"].(string)
	return profile, json.Unmarshal(encoded, &profile)
}

// accountName is the user name the claims give a new account, or empty when they hold none it could have.
func (c profileClaims) accountName() string {
	if name := store.CleanName(c.Username); ValidName(name) {
		return name
	}
	if !verifiedClaim(c.EmailVerified) {
		return ""
	}
	name, _, _ := strings.Cut(store.CleanName(c.Email), "@")
	if !ValidName(name) {
		return ""
	}
	return name
}

var errUserInfo = errors.New("the provider's userinfo cannot be read")

// addUserInfo adds the claims the provider leaves out of the identity token and gives only at its userinfo
// endpoint, as Zitadel does by default. What the identity token has is not replaced, except an address without
// email_verified: the two are taken from the same place. The names matter only to a new account.
func (s *Server) addUserInfo(ctx context.Context, p *oidcProvider, token *oauth2.Token, subject string, isNew bool, claims map[string]any) error {
	missing := missingClaims(p.config, isNew, claims)
	addressMissing := lacks(claims, "email") || lacks(claims, "email_verified")
	if p.userInfo == nil || (len(missing) == 0 && !addressMissing) {
		return nil
	}
	found, err := p.fetchUserInfo(ctx, token, subject)
	if err != nil {
		s.log.Warn(errUserInfo.Error(), "provider", p.config.ID, "error", shortened(err.Error()))
		if decidesByMissing(p.config, claims, addressMissing) || (isNew && namedByMissing(claims, addressMissing)) {
			return errUserInfo
		}
		return nil
	}
	for _, name := range missing {
		// the two belong together: email_verified says nothing about an address from elsewhere
		if name == "email" || name == "email_verified" {
			continue
		}
		if value, ok := found[name]; ok {
			claims[name] = value
		}
	}
	if addressMissing && !lacks(found, "email") {
		claims["email"], claims["email_verified"] = found["email"], found["email_verified"]
	}
	return nil
}

func (p *oidcProvider) fetchUserInfo(ctx context.Context, token *oauth2.Token, subject string) (map[string]any, error) {
	info, err := p.userInfo(oidc.ClientContext(ctx, oidcClient), oauth2.StaticTokenSource(token))
	if err != nil {
		return nil, fmt.Errorf("userinfo: %w", err)
	}
	if info.Subject != subject {
		return nil, errors.New("userinfo is about someone else")
	}
	var claims map[string]any
	if err := info.Claims(&claims); err != nil {
		return nil, fmt.Errorf("userinfo: %w", err)
	}
	return claims, nil
}

// shortened keeps an error readable that holds the whole page a provider or a proxy answered with.
func shortened(text string) string {
	const limit = 200
	if runes := []rune(text); len(runes) > limit {
		return string(runes[:limit]) + "…"
	}
	return text
}

func lacks(claims map[string]any, name string) bool {
	return claims[name] == nil
}

func lacksText(claims map[string]any, name string) bool {
	text, _ := claims[name].(string)
	return strings.TrimSpace(text) == ""
}

func missingClaims(p config.OIDCProvider, isNew bool, claims map[string]any) []string {
	var missing []string
	if isNew {
		for _, name := range []string{"preferred_username", "name"} {
			if lacksText(claims, name) {
				missing = append(missing, name)
			}
		}
	}
	for _, name := range decidingClaims(p) {
		if lacks(claims, name) {
			missing = append(missing, name)
		}
	}
	return missing
}

func decidingClaims(p config.OIDCProvider) []string {
	var names []string
	for _, claim := range []*config.Claim{p.RequiredClaim, p.AdminClaim} {
		if claim != nil {
			names = append(names, claim.Name)
		}
	}
	if p.QuotaClaim != "" {
		names = append(names, p.QuotaClaim)
	}
	return names
}

// decidesByMissing tells whether a claim that could not be read decides about access, the role or the quota.
// Signing in without it would take an administrator's role away because the provider had a hiccup.
func decidesByMissing(p config.OIDCProvider, claims map[string]any, addressMissing bool) bool {
	if addressMissing && len(p.AllowedDomains) > 0 {
		return true
	}
	for _, name := range decidingClaims(p) {
		if lacks(claims, name) {
			return true
		}
	}
	return false
}

// namedByMissing tells whether a new account has no name so far that a claim that could not be read might give.
// It would be called "user" for good.
func namedByMissing(claims map[string]any, addressMissing bool) bool {
	if !addressMissing && !lacksText(claims, "preferred_username") {
		return false
	}
	profile, err := readProfile(claims)
	return err == nil && profile.accountName() == ""
}
