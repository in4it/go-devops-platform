package licensing

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	memorystorage "github.com/in4it/go-devops-platform/storage/memory"
)

// the same value is tested in vpn-server-stripe-webhook: the two implementations have to stay the same
func TestLicenseReference(t *testing.T) {
	if reference := LicenseReference("test-key"); reference != "sha256_62af8704764faf8ea82fc61ce9c4c3908b6cb97d463a634e9e587d7c885db0ef" {
		t.Fatalf("unexpected reference: %s", reference)
	}
	if reference := LicenseReference(""); reference != "" {
		t.Fatalf("expected no reference without a key, got: %s", reference)
	}
}

// the key shown to buy licenses has to be the key the license is fetched with
func TestAzureBYOLLicenseKeyIsTheFetchedKey(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metadata/instance/compute" {
			w.Write([]byte(`{"vmId":"vm-1"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer ts.Close()
	origIP, origLicenseURL := MetadataIP, licenseURL
	defer func() { MetadataIP, licenseURL = origIP, origLicenseURL }()
	MetadataIP = strings.TrimPrefix(ts.URL, "http://")

	fetched := ""
	licenseServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetched = strings.TrimPrefix(r.URL.Path, "/")
		w.Write([]byte(`{"users":13}`))
	}))
	defer licenseServer.Close()
	licenseURL = licenseServer.URL

	storage := &memorystorage.MockMemoryStorage{}
	if users := GetMaxUsersAzureBYOL(http.Client{}, storage); users != 13 {
		t.Fatalf("unexpected users: %d", users)
	}
	if key := GetLicenseKey(storage, "azure-byol"); key == "" || key != fetched {
		t.Fatalf("expected the fetched key %q, got: %q", fetched, key)
	}
}
