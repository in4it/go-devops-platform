package licensing

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"time"

	"github.com/in4it/go-devops-platform/logging"
	"github.com/in4it/go-devops-platform/storage"
	randomutils "github.com/in4it/go-devops-platform/utils/random"
)

var MetadataIP = "169.254.169.254"
var licenseURL = "https://in4it-vpn-server.s3.amazonaws.com/licenses"

func guessInfrastructure(client http.Client) string {
	// check whether we are on AWS, Azure, DigitalOcean or something undefined

	if isOnAWSMarketPlace(client) {
		return "aws-marketplace"
	}

	if isOnAWS(client) {
		return "aws"
	}

	if isOnAzure(client) {
		if plan := getAzureInstancePlan(client); plan.Name != "" {
			if plan.Publisher == "in4it" && plan.Name == "vpn-server-plan" && plan.Product == "vpn-server" {
				return "azure"
			}
		}
		return "azure-byol"
	}

	if isOnDigitalOcean(client) {
		return "digitalocean"
	}

	if isOnGCP(client) {
		return "gcp"
	}

	return "" // no metadata server found
}

func GetInstanceType() (string, string) {
	client := http.Client{
		Timeout: 5 * time.Second,
	}
	switch guessInfrastructure(client) {
	case "azure":
		return "azure", getAzureInstanceType(client)
	case "azure-byol":
		return "azure-byol", getAzureInstanceType(client)
	case "aws-marketplace":
		return "aws-marketplace", getAWSInstanceType(client)
	case "aws":
		return "aws", getAWSInstanceType(client)
	case "digitalocean":
		return "digitalocean", "droplet"
	case "gcp":
		return "gcp", "instance"
	default:
		return "", ""
	}
}
func GetMaxUsers(storage storage.ReadWriter) (int, string) {
	cloudType, instanceType := GetInstanceType()
	return getMaxUsers(storage, cloudType, instanceType), cloudType
}
func getMaxUsers(storage storage.ReadWriter, cloudType, instanceType string) int {
	switch cloudType {
	case "azure":
		return GetMaxUsersAzure(instanceType)
	case "azure-byol":
		client := http.Client{
			Timeout: 5 * time.Second,
		}
		return GetMaxUsersAzureBYOL(client, storage)
	case "aws-marketplace":
		return GetMaxUsersAWS(instanceType)
	case "aws":
		client := http.Client{
			Timeout: 5 * time.Second,
		}
		return GetMaxUsersAWSBYOL(client, storage)
	case "digitalocean":
		client := http.Client{
			Timeout: 5 * time.Second,
		}
		return GetMaxUsersDigitalOceanBYOL(client, storage)
	case "gcp":
		client := http.Client{
			Timeout: 5 * time.Second,
		}
		return GetMaxUsersGCPBYOL(client, storage)
	case "":
		client := http.Client{
			Timeout: 5 * time.Second,
		}
		return GetMaxUsersBYOLNoCloud(client, storage)
	default:
		return 3
	}
}

func RefreshLicense(storage storage.ReadWriter, cloudType string, currentLicense int) int {
	if cloudType == "azure" || cloudType == "aws-marketplace" { // instance types / license is not going to change without a restart
		return currentLicense
	}
	cloudType, instanceType := GetInstanceType()
	return getMaxUsers(storage, cloudType, instanceType)
}

func GetLicenseKey(storage storage.ReadWriter, cloudType string) string {
	client := http.Client{
		Timeout: 5 * time.Second,
	}
	switch cloudType {
	case "aws":
		licenseKey, err := getAWSLicenseKey(storage, client)
		if err != nil {
			logging.DebugLog(fmt.Errorf("getAWSLicense error: %s", err))
			return ""
		}
		return licenseKey
	case "azure-byol":
		licenseKey, err := getAzureLicenseKey(storage, client)
		if err != nil {
			logging.DebugLog(fmt.Errorf("getAzureLicenseKey error: %s", err))
			return ""
		}
		return licenseKey
	case "digitalocean":
		licenseKey, err := getDigitalOceanLicenseKey(storage, client)
		if err != nil {
			logging.DebugLog(fmt.Errorf("getDigitalOceanLicense error: %s", err))
			return ""
		}
		return licenseKey
	case "gcp":
		licenseKey, err := getGCPLicenseKey(storage, client)
		if err != nil {
			logging.DebugLog(fmt.Errorf("getGCPLicenseKey error: %s", err))
			return ""
		}
		return licenseKey
	default:
		licenseKey, err := getLicenseKeyFromFile(storage)
		if err != nil {
			logging.DebugLog(fmt.Errorf("getLicenseKeyFromFile error: %s", err))
			return ""
		}
		return licenseKey
	}

}

// LicenseReference returns a reference to a license key that fits in Stripe's client_reference_id:
// Stripe silently drops values of more than 200 characters, and license keys on a cloud provider
// have 236. The webhook that processes the purchases finds the license key by this hash: keep it
// in sync with LicenseReference in vpn-server-stripe-webhook.
func LicenseReference(licenseKey string) string {
	if licenseKey == "" {
		return ""
	}
	return fmt.Sprintf("sha256_%x", sha256.Sum256([]byte(licenseKey)))
}

func generateLicenseKey(key string, identifier string) string {
	h := sha256.New()
	h.Write([]byte(identifier))
	bs := h.Sum(nil)

	return key + "-" + fmt.Sprintf("%x", bs)
}

func getLicenseKeyFromFile(storage storage.ReadWriter) (string, error) {
	filename := storage.ConfigPath("license.key")

	if storage.FileExists(filename) {
		licenseKeyBytes, err := storage.ReadFile(filename)
		if err != nil {
			return "", fmt.Errorf("License read error: %s", err)
		}
		return string(licenseKeyBytes), nil
	}
	key, err := randomutils.GetRandomString(128)
	if err != nil {
		return "", fmt.Errorf("License generation error: %s", err)
	}
	err = storage.WriteFile(filename, []byte(key))
	if err != nil {
		return "", fmt.Errorf("License read error: %s", err)
	}
	return key, nil
}
