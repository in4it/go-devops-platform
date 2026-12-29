// Package samltest is a mock SAML identity provider (IdP) for tests. It serves
// metadata and makes signed (and encrypted) responses, in the format of OneLogin
// or Entra ID (Azure AD).
//
// The XML is written in its canonical form (exclusive canonicalization), so it's
// signed without goxmldsig: a bug in goxmldsig can't stay unnoticed by being in
// both the signing and the verification.
package samltest

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	_ "crypto/sha256" // registers crypto.SHA256
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	nsAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsMetadata  = "urn:oasis:names:tc:SAML:2.0:metadata"
	nsDsig      = "http://www.w3.org/2000/09/xmldsig#"
	nsXenc      = "http://www.w3.org/2001/04/xmlenc#"
	nsXS        = "http://www.w3.org/2001/XMLSchema"
	nsXSI       = "http://www.w3.org/2001/XMLSchema-instance"
	excC14N     = "http://www.w3.org/2001/10/xml-exc-c14n#"
)

// Encryption methods
const (
	AES256GCM = "http://www.w3.org/2009/xmlenc11#aes256-gcm"
	AES256CBC = nsXenc + "aes256-cbc"
	RSAOAEP   = nsXenc + "rsa-oaep-mgf1p"
	RSA15     = nsXenc + "rsa-1_5"
)

// Kind is the product that is mocked
type Kind int

const (
	// OneLogin signs the response. The elements have a prefix.
	OneLogin Kind = iota
	// EntraID signs the assertion only. The assertion and its signature use
	// default namespaces, and there is no SessionNotOnOrAfter.
	EntraID
)

// IdP is a mock identity provider. ACSURL and Audience are the values an admin
// copies from the VPN server to the identity provider.
type IdP struct {
	Kind        Kind
	MetadataURL string
	EntityID    string
	ACSURL      string
	Audience    string

	key  *rsa.PrivateKey
	cert []byte
}

// Options change the response from the default of the identity provider
type Options struct {
	SignResponse  bool // sign the response, also if it's not the default
	SignAssertion bool // sign the assertion, also if it's not the default
	Unsigned      bool // don't sign anything
	SHA1          bool // sign with rsa-sha1 instead of rsa-sha256
	NoAttributes  bool // no AttributeStatement, like the SCIM application in OneLogin
	TypedValues   bool // xsi:type on the attribute values, signed with a PrefixList
	NoAudience    bool // no AudienceRestriction
	Expired       bool

	// EncryptFor encrypts the assertion with the public key of the service provider
	EncryptFor *rsa.PublicKey
	DataMethod string // default: AES256CBC, the default of most identity providers
	KeyMethod  string // default: RSAOAEP
}

// New starts a mock identity provider, which is closed when the test ends
func New(t testing.TB, kind Kind) *IdP {
	t.Helper()
	idp := &IdP{Kind: kind}
	idp.RotateKey(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/samlmetadata+xml")
		_, _ = w.Write([]byte(idp.metadata()))
	}))
	t.Cleanup(ts.Close)
	switch kind {
	case EntraID:
		idp.EntityID = "https://sts.windows.net/11111111-2222-3333-4444-555555555555/"
		idp.MetadataURL = ts.URL + "/11111111-2222-3333-4444-555555555555/federationmetadata/2007-06/federationmetadata.xml?appid=66666666-7777-8888-9999-000000000000"
	default:
		idp.EntityID = "https://app.onelogin.com/saml/metadata/11111111-2222-3333-4444-555555555555"
		idp.MetadataURL = ts.URL + "/saml/metadata/11111111-2222-3333-4444-555555555555"
	}
	return idp
}

// RotateKey replaces the signing key. A service provider that already loaded the
// metadata doesn't trust the new key.
func (idp *IdP) RotateKey(t testing.TB) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("can't generate key: %s", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "Mock IdP"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("can't create certificate: %s", err)
	}
	idp.key, idp.cert = key, cert
}

func (idp *IdP) metadata() string {
	keyDescriptor := `<KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="` + nsDsig + `"><ds:X509Data><ds:X509Certificate>` +
		base64.StdEncoding.EncodeToString(idp.cert) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>`
	if idp.Kind == EntraID {
		return `<?xml version="1.0" encoding="utf-8"?><EntityDescriptor ID="_metadata" entityID="` + idp.EntityID + `" xmlns="` + nsMetadata + `">` +
			`<RoleDescriptor xsi:type="fed:SecurityTokenServiceType" protocolSupportEnumeration="http://docs.oasis-open.org/wsfed/federation/200706" xmlns:xsi="` + nsXSI + `" xmlns:fed="http://docs.oasis-open.org/wsfed/federation/200706">` + keyDescriptor + `</RoleDescriptor>` +
			`<IDPSSODescriptor protocolSupportEnumeration="` + nsProtocol + `">` + keyDescriptor +
			`<SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://login.example.inv/saml2" />` +
			`<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://login.example.inv/saml2" />` +
			`<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://login.example.inv/saml2" />` +
			`</IDPSSODescriptor></EntityDescriptor>`
	}
	return `<?xml version="1.0"?>` + "\n" + `<EntityDescriptor xmlns="` + nsMetadata + `" entityID="` + idp.EntityID + `">` + "\n  " +
		`<IDPSSODescriptor xmlns:ds="` + nsDsig + `" protocolSupportEnumeration="` + nsProtocol + `">` + keyDescriptor +
		`<NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</NameIDFormat>` +
		`<SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://company.onelogin.example.inv/trust/saml2/http-redirect/sso/1"/>` +
		`</IDPSSODescriptor>` + "\n" + `</EntityDescriptor>`
}

// Response returns the XML of a response that logs in the user
func (idp *IdP) Response(t testing.TB, login string, o Options) string {
	t.Helper()
	assertionID, responseID := randomID(), randomID()
	signAssertion := !o.Unsigned && (o.SignAssertion || idp.Kind == EntraID)
	signResponse := !o.Unsigned && (o.SignResponse || idp.Kind == OneLogin)

	assertion := idp.assertion(assertionID, login, o)
	if signAssertion {
		prefixList := ""
		if o.TypedValues {
			prefixList = "xs"
		}
		assertion = idp.sign(t, assertion, assertionID, prefixList, o.SHA1)
	}
	if o.EncryptFor != nil {
		assertion = idp.encrypt(t, assertion, o)
	}
	response := `<samlp:Response xmlns:samlp="` + nsProtocol + `" Destination="` + idp.ACSURL + `" ID="` + responseID + `" IssueInstant="` + samlTime(0) + `" Version="2.0">` +
		`<saml:Issuer xmlns:saml="` + nsAssertion + `">` + idp.EntityID + `</saml:Issuer>` +
		`<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"></samlp:StatusCode></samlp:Status>` +
		assertion + `</samlp:Response>`
	if signResponse {
		prefixList := ""
		if o.TypedValues && o.EncryptFor == nil {
			prefixList = "xs"
		}
		response = idp.sign(t, response, responseID, prefixList, o.SHA1)
	}

	// identity providers don't send canonical XML: use self-closing tags and
	// declarations that aren't used
	response = strings.ReplaceAll(response, `></samlp:StatusCode>`, `/>`)
	response = strings.ReplaceAll(response, `></ds:DigestMethod>`, `/>`)
	if idp.Kind == OneLogin {
		response = strings.Replace(response, `<samlp:Response xmlns:samlp=`, `<samlp:Response xmlns:saml="`+nsAssertion+`" xmlns:samlp=`, 1)
	}
	return response
}

// assertion returns an unsigned assertion in canonical form
func (idp *IdP) assertion(id, login string, o Options) string {
	notOnOrAfter := samlTime(5 * time.Minute)
	if o.Expired {
		notOnOrAfter = samlTime(-time.Minute)
	}
	audience := `<saml:AudienceRestriction><saml:Audience>` + idp.Audience + `</saml:Audience></saml:AudienceRestriction>`
	if o.NoAudience {
		audience = ""
	}
	xs, valueType := "", ""
	if o.TypedValues {
		xs = ` xmlns:xs="` + nsXS + `"`
		valueType = ` xmlns:xsi="` + nsXSI + `" xsi:type="xs:string"`
	}
	attributeName := "User.email"
	sessionNotOnOrAfter := ` SessionNotOnOrAfter="` + samlTime(time.Hour) + `"`
	if idp.Kind == EntraID {
		attributeName = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress"
		sessionNotOnOrAfter = ""
	}
	attributes := `<saml:AttributeStatement><saml:Attribute Name="` + attributeName + `">` +
		`<saml:AttributeValue` + valueType + `>` + login + `</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>`
	if o.NoAttributes {
		attributes = ""
	}
	assertion := `<saml:Assertion xmlns:saml="` + nsAssertion + `"` + xs + ` ID="` + id + `" IssueInstant="` + samlTime(0) + `" Version="2.0">` +
		`<saml:Issuer>` + idp.EntityID + `</saml:Issuer>` +
		`<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">` + login + `</saml:NameID>` +
		`<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
		`<saml:SubjectConfirmationData NotOnOrAfter="` + notOnOrAfter + `" Recipient="` + idp.ACSURL + `"></saml:SubjectConfirmationData>` +
		`</saml:SubjectConfirmation></saml:Subject>` +
		`<saml:Conditions NotBefore="` + samlTime(-5*time.Minute) + `" NotOnOrAfter="` + notOnOrAfter + `">` + audience + `</saml:Conditions>` +
		`<saml:AuthnStatement AuthnInstant="` + samlTime(0) + `" SessionIndex="` + id + `"` + sessionNotOnOrAfter + `>` +
		`<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>` +
		`</saml:AuthnStatement>` + attributes + `</saml:Assertion>`
	if idp.Kind == EntraID {
		return defaultNamespace(assertion, "saml")
	}
	return assertion
}

// sign adds an enveloped signature after the first Issuer of the element, which
// must be in canonical form
func (idp *IdP) sign(t testing.TB, element, id, prefixList string, useSHA1 bool) string {
	t.Helper()
	hash, signatureMethod, digestMethod := crypto.SHA256, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", nsXenc+"sha256"
	if useSHA1 {
		hash, signatureMethod, digestMethod = crypto.SHA1, nsDsig+"rsa-sha1", nsDsig+"sha1"
	}
	sum := func(in string) []byte {
		h := hash.New()
		h.Write([]byte(in))
		return h.Sum(nil)
	}
	inclusiveNamespaces := ""
	if prefixList != "" {
		inclusiveNamespaces = `<ec:InclusiveNamespaces xmlns:ec="` + excC14N + `" PrefixList="` + prefixList + `"></ec:InclusiveNamespaces>`
	}
	declaration := ` xmlns:ds="` + nsDsig + `"`
	signedInfo := `<ds:SignedInfo` + declaration + `>` +
		`<ds:CanonicalizationMethod Algorithm="` + excC14N + `"></ds:CanonicalizationMethod>` +
		`<ds:SignatureMethod Algorithm="` + signatureMethod + `"></ds:SignatureMethod>` +
		`<ds:Reference URI="#` + id + `"><ds:Transforms>` +
		`<ds:Transform Algorithm="` + nsDsig + `enveloped-signature"></ds:Transform>` +
		`<ds:Transform Algorithm="` + excC14N + `">` + inclusiveNamespaces + `</ds:Transform></ds:Transforms>` +
		`<ds:DigestMethod Algorithm="` + digestMethod + `"></ds:DigestMethod>` +
		`<ds:DigestValue>` + base64.StdEncoding.EncodeToString(sum(element)) + `</ds:DigestValue>` +
		`</ds:Reference></ds:SignedInfo>`
	// the declaration of ds is on the Signature element, and not repeated on SignedInfo
	embedded := strings.Replace(signedInfo, declaration, "", 1)
	if idp.Kind == EntraID {
		signedInfo = defaultNamespace(signedInfo, "ds")
	}
	signatureValue, err := rsa.SignPKCS1v15(rand.Reader, idp.key, hash, sum(signedInfo))
	if err != nil {
		t.Fatalf("sign error: %s", err)
	}
	signature := `<ds:Signature` + declaration + `>` + embedded +
		`<ds:SignatureValue>` + base64.StdEncoding.EncodeToString(signatureValue) + `</ds:SignatureValue>` +
		`<ds:KeyInfo><ds:X509Data><ds:X509Certificate>` + base64.StdEncoding.EncodeToString(idp.cert) + `</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>`
	if idp.Kind == EntraID {
		signature = defaultNamespace(signature, "ds")
	}

	for _, issuerEnd := range []string{idp.EntityID + "</saml:Issuer>", idp.EntityID + "</Issuer>"} {
		if before, after, found := strings.Cut(element, issuerEnd); found {
			return before + issuerEnd + signature + after
		}
	}
	t.Fatalf("no issuer found")
	return ""
}

// encrypt returns an EncryptedAssertion in canonical form
func (idp *IdP) encrypt(t testing.TB, assertion string, o Options) string {
	t.Helper()
	key, iv := make([]byte, 32), make([]byte, aes.BlockSize)
	_, _ = rand.Read(key)
	_, _ = rand.Read(iv)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatalf("cipher error: %s", err)
	}
	dataMethod, keyMethod := AES256CBC, RSAOAEP
	if o.DataMethod != "" {
		dataMethod = o.DataMethod
	}
	if o.KeyMethod != "" {
		keyMethod = o.KeyMethod
	}

	var data []byte
	switch dataMethod {
	case AES256GCM:
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatalf("gcm error: %s", err)
		}
		nonce := iv[:gcm.NonceSize()]
		data = append(data, nonce...)
		data = gcm.Seal(data, nonce, []byte(assertion), nil)
	case AES256CBC:
		padding := aes.BlockSize - len(assertion)%aes.BlockSize
		plain := append([]byte(assertion), make([]byte, padding)...)
		plain[len(plain)-1] = byte(padding)
		cipher.NewCBCEncrypter(block, iv).CryptBlocks(plain, plain)
		data = append(iv, plain...)
	default:
		t.Fatalf("unknown data encryption method: %s", dataMethod)
	}

	var encryptedKey []byte
	switch keyMethod {
	case RSAOAEP:
		encryptedKey, err = rsa.EncryptOAEP(sha1.New(), rand.Reader, o.EncryptFor, key, nil)
	case RSA15:
		encryptedKey, err = rsa.EncryptPKCS1v15(rand.Reader, o.EncryptFor, key)
	default:
		t.Fatalf("unknown key encryption method: %s", keyMethod)
	}
	if err != nil {
		t.Fatalf("key encryption error: %s", err)
	}
	cipherData := func(in []byte) string {
		return `<xenc:CipherData><xenc:CipherValue>` + base64.StdEncoding.EncodeToString(in) + `</xenc:CipherValue></xenc:CipherData>`
	}
	return `<saml:EncryptedAssertion xmlns:saml="` + nsAssertion + `"><xenc:EncryptedData xmlns:xenc="` + nsXenc + `" Type="` + nsXenc + `Element">` +
		`<xenc:EncryptionMethod Algorithm="` + dataMethod + `"></xenc:EncryptionMethod>` +
		`<ds:KeyInfo xmlns:ds="` + nsDsig + `"><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="` + keyMethod + `"></xenc:EncryptionMethod>` +
		cipherData(encryptedKey) + `</xenc:EncryptedKey></ds:KeyInfo>` + cipherData(data) + `</xenc:EncryptedData></saml:EncryptedAssertion>`
}

// defaultNamespace removes a prefix, and makes its namespace the default
func defaultNamespace(in, prefix string) string {
	return strings.NewReplacer("xmlns:"+prefix+"=", "xmlns=", "<"+prefix+":", "<", "</"+prefix+":", "</").Replace(in)
}

func samlTime(d time.Duration) string {
	return time.Now().Add(d).UTC().Format("2006-01-02T15:04:05.000Z")
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("_%x", b)
}
