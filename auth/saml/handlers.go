package saml

import (
	"fmt"
	"net/http"

	"github.com/in4it/go-devops-platform/logging"
)

// INVALID_RESPONSE_ERROR is returned for every SAMLResponse that is rejected
// while it's being validated. The reason is only logged: returning it would help
// an attacker to decrypt captured assertions (GHSA-fhfr-6hpf-pcwh).
const INVALID_RESPONSE_ERROR = "saml error: invalid saml response\n"

// logSAMLError logs why a login was rejected. The error can contain text from
// the (untrusted) request, so it's quoted to keep it on one line.
func logSAMLError(providerID string, err error) {
	logging.ErrorLog(fmt.Errorf("saml login rejected (provider %s): %q", providerID, err.Error()))
}

func (s *saml) samlHandler(w http.ResponseWriter, r *http.Request) {
	providerID := r.PathValue("id")

	if providerID == "" {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("saml error: no provider specified\n"))
		return
	}

	provider, err := s.getProviderByID(providerID)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(fmt.Sprintf("saml error: can't find provider with specified id: %s", err)))
		return
	}

	err = s.ensureSPLoaded(provider)
	if err != nil {
		logSAMLError(providerID, fmt.Errorf("invalid saml configuration: %s", err))
		w.WriteHeader(http.StatusBadRequest)
		w.Write([]byte("saml error: invalid saml configuration\n"))
		return
	}
	err = r.ParseForm()
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}

	if r.Method != "POST" {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("saml error: not a POST request\n"))
		return
	}

	if r.FormValue("SAMLResponse") == "" {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("saml error: empty SAMLResponse\n"))
		return
	}

	sp, ok := s.getServiceProvider(providerID)
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("saml error: can't find provider with specified id\n"))
		return
	}

	assertionInfo, err := sp.RetrieveAssertionInfo(r.FormValue("SAMLResponse"))
	if err != nil {
		logSAMLError(providerID, err)
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(INVALID_RESPONSE_ERROR))
		return
	}

	if assertionInfo.WarningInfo.InvalidTime {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("saml error: invalid time\n"))
		return
	}

	if assertionInfo.WarningInfo.NotInAudience {
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte("saml error: incorrect audience\n"))
		return
	}

	sessionID, err := s.createSessionFromAssertion(providerID, assertionInfo)
	if err != nil {
		logSAMLError(providerID, err)
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(INVALID_RESPONSE_ERROR))
		return
	}
	w.Header().Add("Location", fmt.Sprintf("/callback/saml/%s?code=%s", providerID, sessionID))
	w.WriteHeader(http.StatusFound)
}
