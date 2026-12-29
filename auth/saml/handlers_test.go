package saml

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	saml2 "github.com/russellhaering/gosaml2"
	dsig "github.com/russellhaering/goxmldsig"
)

func postSAMLResponse(t *testing.T, s *saml, samlResponse string) (int, string) {
	t.Helper()
	form := url.Values{"SAMLResponse": {samlResponse}}
	req := httptest.NewRequest(http.MethodPost, "http://vpn.example.inv/saml/acs/prov-1", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	s.GetRouter().ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

func newTestSAMLWithProvider() *saml {
	s := newTestSAML()
	s.Providers = &[]Provider{{ID: "prov-1"}}
	s.serviceProvider["prov-1"] = &saml2.SAMLServiceProvider{
		AssertionConsumerServiceURL: "http://vpn.example.inv/saml/acs/prov-1",
		IDPCertificateStore:         &dsig.MemoryX509CertificateStore{},
	}
	return s
}

// TestSAMLHandlerGenericError: the response must not tell why a SAMLResponse
// was rejected (GHSA-fhfr-6hpf-pcwh).
func TestSAMLHandlerGenericError(t *testing.T) {
	s := newTestSAMLWithProvider()
	encode := func(in string) string { return base64.StdEncoding.EncodeToString([]byte(in)) }
	for name, samlResponse := range map[string]string{
		"not base64":        "%%%",
		"not xml":           encode("not xml"),
		"unsigned response": encode(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="secret-id" Version="2.0" Destination="http://vpn.example.inv/saml/acs/prov-1"></samlp:Response>`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := s.serviceProvider["prov-1"].RetrieveAssertionInfo(samlResponse); err == nil {
				t.Fatalf("expected the library to reject the response")
			}
			status, body := postSAMLResponse(t, s, samlResponse)
			if status != http.StatusForbidden || body != INVALID_RESPONSE_ERROR {
				t.Fatalf("expected generic error, got %d %q", status, body)
			}
		})
	}
}

// TestSAMLHandlerManyAttributes: an element with many attributes must be
// rejected before the expensive (quadratic) validation, which runs before the
// signature is checked (GHSA-2wj8-hm29-c84x).
func TestSAMLHandlerManyAttributes(t *testing.T) {
	s := newTestSAMLWithProvider()
	var doc strings.Builder
	doc.WriteString(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:a="urn:a"`)
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&doc, ` a:b%d=""`, i)
	}
	doc.WriteString("></samlp:Response>")
	samlResponse := base64.StdEncoding.EncodeToString([]byte(doc.String()))
	_, err := s.serviceProvider["prov-1"].RetrieveAssertionInfo(samlResponse)
	if err == nil || !strings.Contains(err.Error(), "attributes") {
		t.Fatalf("expected the response to be rejected because of its attributes, got: %v", err)
	}
	status, body := postSAMLResponse(t, s, samlResponse)
	if status != http.StatusForbidden || body != INVALID_RESPONSE_ERROR {
		t.Fatalf("expected generic error, got %d %q", status, body)
	}
}
