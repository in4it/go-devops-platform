package rest

import (
	"bytes"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/in4it/go-devops-platform/auth/saml"
	"github.com/in4it/go-devops-platform/auth/saml/samltest"
)

const samlTestLogin = "john@example.inv"

// setupSAML does the setup in docs/saml.md of the VPN server: the admin creates
// the provider with the metadata URL of the identity provider, and copies the
// ACS URL and Audience URL to the identity provider.
func setupSAML(t *testing.T, c *Context, idp *samltest.IdP, allowMissingAttributes bool) saml.Provider {
	t.Helper()
	c.Hostname, c.Protocol = "vpn.example.inv", "https"
	payload, err := json.Marshal(saml.Provider{Name: "idp", MetadataURL: idp.MetadataURL, AllowMissingAttributes: allowMissingAttributes})
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	c.samlSetupHandler(w, httptest.NewRequest(http.MethodPost, "https://vpn.example.inv/api/saml-setup", bytes.NewReader(payload)))
	if w.Code != http.StatusOK {
		t.Fatalf("can't create saml provider: %d %s", w.Code, w.Body)
	}
	var created saml.Provider
	if err := json.NewDecoder(w.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	c.samlSetupHandler(w, httptest.NewRequest(http.MethodGet, "https://vpn.example.inv/api/saml-setup", nil))
	var providers []saml.Provider
	if err := json.NewDecoder(w.Body).Decode(&providers); err != nil {
		t.Fatal(err)
	}
	for _, provider := range providers {
		if provider.ID == created.ID {
			idp.ACSURL, idp.Audience = provider.Acs, provider.Audience
			return provider
		}
	}
	t.Fatalf("created provider not found")
	return saml.Provider{}
}

// postSAMLResponse posts the response to the ACS URL, like the browser does after
// the user clicked on the application in the identity provider
func postSAMLResponse(c *Context, idp *samltest.IdP, response string) *httptest.ResponseRecorder {
	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString([]byte(response))}}
	req := httptest.NewRequest(http.MethodPost, idp.ACSURL, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	c.SAML.Client.GetRouter().ServeHTTP(w, req)
	return w
}

func expectSAMLLogin(t *testing.T, c *Context, idp *samltest.IdP, provider saml.Provider, response string) {
	t.Helper()
	w := postSAMLResponse(c, idp, response)
	if w.Code != http.StatusFound {
		t.Fatalf("response rejected: %d %q", w.Code, w.Body)
	}
	// the webapp exchanges the code in the redirect for a token
	location, err := url.Parse(w.Header().Get("Location"))
	if err != nil || location.Path != "/callback/saml/"+provider.ID {
		t.Fatalf("unexpected redirect: %q", w.Header().Get("Location"))
	}
	status, loginResponse := postSAMLCallback(c, provider.ID, location.Query().Get("code"))
	if status != http.StatusOK || !loginResponse.Authenticated {
		t.Fatalf("not authenticated: %d %+v", status, loginResponse)
	}
	claims := jwt.MapClaims{}
	if _, err := jwt.ParseWithClaims(loginResponse.Token, claims, func(*jwt.Token) (any, error) { return c.JWTKeys.PublicKey, nil }); err != nil {
		t.Fatalf("invalid token: %s", err)
	}
	if subject, _ := claims.GetSubject(); subject != samlTestLogin {
		t.Fatalf("unexpected subject in token: %q", subject)
	}
	found := false
	for _, user := range c.UserStore.ListUsers() {
		if user.Login == samlTestLogin {
			found = user.Role == "user" && user.SAMLID != ""
		}
	}
	if !found {
		t.Fatalf("user not created")
	}
}

func expectSAMLRejected(t *testing.T, c *Context, idp *samltest.IdP, response, expectedBody string) {
	t.Helper()
	w := postSAMLResponse(c, idp, response)
	if w.Code != http.StatusForbidden || w.Header().Get("Location") != "" {
		t.Fatalf("expected response to be rejected, got: %d %q", w.Code, w.Header().Get("Location"))
	}
	if w.Body.String() != expectedBody {
		t.Fatalf("unexpected error: %q", w.Body)
	}
}

// TestSAMLLoginMockIdP does complete logins with a mock OneLogin and Entra ID.
func TestSAMLLoginMockIdP(t *testing.T) {
	const invalidAudience = "saml error: incorrect audience\n"
	type options = samltest.Options

	for name, kind := range map[string]samltest.Kind{"OneLogin": samltest.OneLogin, "Entra ID": samltest.EntraID} {
		t.Run(name, func(t *testing.T) {
			c := newTestContext(t)
			idp := samltest.New(t, kind)
			provider := setupSAML(t, c, idp, false)
			key := samlEncryptionKey(t, c)

			accept := map[string]options{
				"default":                             {},
				"SHA-1":                               {SHA1: true},
				"signed response and assertion":       {SignResponse: true, SignAssertion: true},
				"typed attributes":                    {TypedValues: true, SignAssertion: true},
				"encrypted, AES-CBC, signed response": {EncryptFor: key, SignResponse: true},
				"encrypted, AES-CBC, signed response and assertion": {EncryptFor: key, SignResponse: true, SignAssertion: true},
				"encrypted, AES-GCM": {EncryptFor: key, DataMethod: samltest.AES256GCM},
			}
			for name, o := range accept {
				t.Run("accept "+name, func(t *testing.T) {
					expectSAMLLogin(t, c, idp, provider, idp.Response(t, samlTestLogin, o))
				})
			}

			reject := map[string]struct {
				options options
				body    string
			}{
				"unsigned":                   {options{Unsigned: true}, saml.INVALID_RESPONSE_ERROR},
				"expired":                    {options{Expired: true}, saml.INVALID_RESPONSE_ERROR},
				"no audience":                {options{NoAudience: true}, invalidAudience},
				"no attributes":              {options{NoAttributes: true}, saml.INVALID_RESPONSE_ERROR},
				"encrypted, unsigned":        {options{EncryptFor: key, Unsigned: true, DataMethod: samltest.AES256GCM}, saml.INVALID_RESPONSE_ERROR},
				"encrypted, PKCS#1 v1.5 key": {options{EncryptFor: key, SignResponse: true, KeyMethod: samltest.RSA15}, saml.INVALID_RESPONSE_ERROR},
			}
			for name, tt := range reject {
				t.Run("reject "+name, func(t *testing.T) {
					expectSAMLRejected(t, c, idp, idp.Response(t, samlTestLogin, tt.options), tt.body)
				})
			}

			t.Run("reject changed login", func(t *testing.T) {
				response := strings.ReplaceAll(idp.Response(t, samlTestLogin, options{}), samlTestLogin, "admin@example.inv")
				expectSAMLRejected(t, c, idp, response, saml.INVALID_RESPONSE_ERROR)
			})
			t.Run("reject replay", func(t *testing.T) {
				response := idp.Response(t, samlTestLogin, options{})
				expectSAMLLogin(t, c, idp, provider, response)
				expectSAMLRejected(t, c, idp, response, saml.INVALID_RESPONSE_ERROR)
			})
			t.Run("reject audience of another provider", func(t *testing.T) {
				other := *idp
				other.Audience = "https://vpn.example.inv/saml/aud/other"
				expectSAMLRejected(t, c, idp, other.Response(t, samlTestLogin, options{}), invalidAudience)
			})
			t.Run("reject unknown signing key", func(t *testing.T) {
				other := *idp
				other.RotateKey(t)
				expectSAMLRejected(t, c, idp, other.Response(t, samlTestLogin, options{}), saml.INVALID_RESPONSE_ERROR)
			})
		})
	}
}

// TestSAMLLoginOneLoginSCIM: the OneLogin application in docs/saml.md (SCIM
// Provisioner with SAML) doesn't send attributes, so the docs enable "Allow
// Missing Attributes".
func TestSAMLLoginOneLoginSCIM(t *testing.T) {
	c := newTestContext(t)
	idp := samltest.New(t, samltest.OneLogin)
	provider := setupSAML(t, c, idp, true)
	expectSAMLLogin(t, c, idp, provider, idp.Response(t, samlTestLogin, samltest.Options{NoAttributes: true}))
}

// TestSAMLLoginEntraIDTokenEncryption: with token encryption, Entra ID encrypts
// with AES-256-CBC. gosaml2 v0.13.0 refuses this if only the assertion is signed,
// which is the default (GHSA-fhfr-6hpf-pcwh). The signing option of the
// application must be changed to "Sign SAML response and assertion".
func TestSAMLLoginEntraIDTokenEncryption(t *testing.T) {
	c := newTestContext(t)
	idp := samltest.New(t, samltest.EntraID)
	provider := setupSAML(t, c, idp, false)
	key := samlEncryptionKey(t, c)
	expectSAMLRejected(t, c, idp, idp.Response(t, samlTestLogin, samltest.Options{EncryptFor: key}), saml.INVALID_RESPONSE_ERROR)
	expectSAMLLogin(t, c, idp, provider, idp.Response(t, samlTestLogin, samltest.Options{EncryptFor: key, SignResponse: true}))
}

// samlEncryptionKey returns the public key an identity provider encrypts with
func samlEncryptionKey(t *testing.T, c *Context) *rsa.PublicKey {
	t.Helper()
	key, _, err := saml.NewKeyPair(c.Storage.Client, c.Hostname).GetKeyPair()
	if err != nil {
		t.Fatalf("can't get saml keypair: %s", err)
	}
	return &key.PublicKey
}
