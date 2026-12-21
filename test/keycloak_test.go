package test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ubixsys/ubixgate/internal/config"
	"github.com/ubixsys/ubixgate/internal/exchange"
	"github.com/ubixsys/ubixgate/internal/secrets"
)

// TestKeycloak runs token exchange against a real Keycloak (bin/ci/keycloak.sh), with the
// realm in test/keycloak: the gateway's client may exchange for "reports" and not for
// "payroll", and a token whose session was ended is refused.
func TestKeycloak(t *testing.T) {
	base := os.Getenv("KEYCLOAK_URL")
	if base == "" {
		t.Skip("KEYCLOAK_URL not set; run bin/ci/keycloak.sh")
	}
	realm := base + "/realms/work"
	waitFor(t, realm+"/.well-known/openid-configuration")
	ctx := context.Background()
	newClient := func(audience string) *exchange.Client {
		cfg := &config.Exchange{TokenURL: realm + "/protocol/openid-connect/token", Audience: audience,
			ClientID: "ubixgate", ClientSecret: config.Secret{Path: "secret/data/kc", Field: "secret"}, Timeout: 10 * time.Second}
		return exchange.New(cfg, secrets.NewCache(staticSecret("gw-keycloak-secret")), http.DefaultTransport)
	}

	alice, _ := login(t, realm, "alice", "alice-pass")
	tok, err := newClient("reports").Token(ctx, "alice", alice, time.Now().Add(5*time.Minute))
	if err != nil {
		t.Fatalf("exchange for reports: %v", err)
	}
	claims := jwtClaims(t, tok)
	t.Logf("issued for reports: aud=%v azp=%v preferred_username=%v", claims["aud"], claims["azp"], claims["preferred_username"])
	if !hasAudience(claims["aud"], "reports") || claims["preferred_username"] != "alice" {
		t.Errorf("issued token: aud=%v preferred_username=%v", claims["aud"], claims["preferred_username"])
	}
	if tok == alice {
		t.Error("the issued token is the caller's own token")
	}

	_, err = newClient("payroll").Token(ctx, "alice", alice, time.Now().Add(5*time.Minute))
	t.Logf("exchange for payroll: %v", err)
	if !errors.Is(err, secrets.ErrNoSecret) {
		t.Errorf("an audience the client may not have: want a refusal, got %v", err)
	}

	bob, refresh := login(t, realm, "bob", "bob-pass")
	logout(t, realm, refresh)
	_, err = newClient("reports").Token(ctx, "bob", bob, time.Now().Add(5*time.Minute))
	t.Logf("exchange after logout: %v", err)
	if !errors.Is(err, secrets.ErrNoSecret) {
		t.Errorf("a token whose session ended: want a refusal, got %v", err)
	}

	wrong := exchange.New(&config.Exchange{TokenURL: realm + "/protocol/openid-connect/token", Audience: "reports",
		ClientID: "ubixgate", ClientSecret: config.Secret{Path: "secret/data/kc", Field: "secret"}, Timeout: 10 * time.Second},
		secrets.NewCache(staticSecret("not-the-secret")), http.DefaultTransport)
	alice2, _ := login(t, realm, "alice", "alice-pass")
	_, err = wrong.Token(ctx, "alice", alice2, time.Now().Add(5*time.Minute))
	t.Logf("exchange with a wrong client secret: %v", err)
	if err == nil || errors.Is(err, secrets.ErrNoSecret) || strings.Contains(err.Error(), "not-the-secret") || strings.Contains(err.Error(), alice2) {
		t.Errorf("a wrong client secret is the gateway's fault, an outage: got %v", err)
	}
}

// staticSecret is a secrets.Reader holding the gateway's client secret.
type staticSecret string

func (s staticSecret) Read(context.Context, string) (secrets.Secret, error) {
	return secrets.Secret{Data: map[string]any{"secret": string(s)}}, nil
}

func (staticSecret) Revoke(context.Context, string) error { return nil }

func waitFor(t *testing.T, u string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Minute)
	for {
		res, err := http.Get(u)
		if err == nil {
			res.Body.Close()
			if res.StatusCode == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not answer: %v", u, err)
		}
		time.Sleep(2 * time.Second)
	}
}

// login gets a user's access and refresh tokens from the agents' client.
func login(t *testing.T, realm, user, pass string) (access, refresh string) {
	t.Helper()
	body := postForm(t, realm+"/protocol/openid-connect/token", url.Values{"grant_type": {"password"},
		"client_id": {"agents"}, "username": {user}, "password": {pass}, "scope": {"openid"}}, http.StatusOK)
	var out struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.AccessToken == "" {
		t.Fatalf("login %s: %v %s", user, err, body)
	}
	return out.AccessToken, out.RefreshToken
}

// logout ends the session the refresh token belongs to.
func logout(t *testing.T, realm, refresh string) {
	t.Helper()
	postForm(t, realm+"/protocol/openid-connect/logout", url.Values{"client_id": {"agents"}, "refresh_token": {refresh}}, http.StatusNoContent)
}

func postForm(t *testing.T, u string, form url.Values, want int) []byte {
	t.Helper()
	res, err := http.PostForm(u, form)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != want {
		t.Fatalf("POST %s: HTTP %d %s", u, res.StatusCode, b)
	}
	return b
}

func jwtClaims(t *testing.T, tok string) map[string]any {
	t.Helper()
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func hasAudience(aud any, want string) bool {
	switch a := aud.(type) {
	case string:
		return a == want
	case []any:
		return slices.ContainsFunc(a, func(v any) bool { return v == want })
	}
	return false
}
