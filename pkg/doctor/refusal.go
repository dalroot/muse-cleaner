package doctor

import "strings"

// RefusalClass buckets server/client refusals from Muse 7.16.0.0 into
// actionable remediation classes (REA-verified against Muse.Auth.dll and
// Muse.Core.dll).
type RefusalClass string

const (
	RefusalExitIP   RefusalClass = "exit-ip"
	RefusalAccount  RefusalClass = "account"
	RefusalPlatform RefusalClass = "platform"
	RefusalClient   RefusalClass = "client"
	RefusalUnknown  RefusalClass = "unknown"
)

// RefusalDiagnosis is the structured classification of a refusal token,
// error body, or funnel entry.
type RefusalDiagnosis struct {
	Class   RefusalClass
	Code    string
	Summary string
	Action  string
}

type refusalRule struct {
	needle  string
	class   RefusalClass
	code    string
	summary string
	action  string
}

// refusalRules maps wire strings and enum names from Muse.Auth.dll
// (ActivationRegistrationRefusal, AbraExchangeRefusal, AuthErrorCategory,
// ActivationAPIErrorKind, AuthUrlError) and Muse.Core.dll (ColdLeaseRefusal,
// ShellFailureKind) to their remediation class.
var refusalRules = []refusalRule{
	// Exit-IP / country / regional availability refusals
	{"iosonlyregistration", RefusalExitIP, "iosOnlyRegistration", "Server allows iOS-only registration for this exit country", "Switch exit IP to a Windows-supported market (e.g. US), run Session Clean, and re-sync env"},
	{"platformregionnotsupported", RefusalExitIP, "platformRegionNotSupported", "Muse Windows is not available in the exit IP region", "Switch exit IP to a Windows-supported market (e.g. US) and re-sync env"},
	{"regionnotsupported", RefusalExitIP, "regionNotSupported", "Exit IP region is not supported by Meta AI / Muse", "Switch exit IP to a supported market (e.g. US) and re-sync env"},
	{"available on this device in your country", RefusalExitIP, "iosOnlyRegistration", "Server returned iOS-only country restriction", "Switch exit IP to a Windows-supported market (e.g. US) and run Session Clean"},
	{"not available in your region", RefusalExitIP, "regionNotSupported", "Regional block page returned", "Switch exit IP to a supported market"},
	{"not available in your country", RefusalExitIP, "regionNotSupported", "Country block page returned", "Switch exit IP to a supported market"},

	// Account-level refusals (cannot be fixed by client DLL patching)
	{"unlinked_account", RefusalAccount, "unlinked_account", "Meta account is not provisioned for Meta AI (ABRA)", "Finish setting up the account at meta.ai, then sign in again"},
	{"tos_required", RefusalAccount, "tos_required", "Account owes a blocking Meta AI Terms of Service acceptance", "Accept Meta AI terms at meta.ai, then sign in again"},
	{"social_profile_required", RefusalAccount, "social_profile_required", "Account has no completed Meta AI social profile/username", "Choose a Meta AI username at meta.ai, then sign in again"},
	{"invalid_frl_token", RefusalAccount, "invalid_frl_token", "FRL access token rejected or expired during ABRA exchange", "Run Session Clean and sign in again"},
	{"checkpointrequired", RefusalAccount, "checkpointRequired", "Meta security checkpoint required for this account", "Complete the checkpoint flow or test another account"},
	{"underageregistration", RefusalAccount, "underageRegistration", "Account registration rejected as underage", "Use an eligible adult account and run Session Clean"},
	{"registrationblocked", RefusalAccount, "registrationBlocked", "Server blocked account registration", "Wait, switch exit IP, or sign in with an existing Meta account"},
	{"createblocked", RefusalAccount, "createBlocked", "Server blocked new account creation", "Sign in with an existing Meta account or switch exit IP"},
	{"registrationdisabled", RefusalAccount, "registrationDisabled", "Registration is currently disabled on this endpoint", "Sign in with an existing Meta account"},
	{"accessdenied", RefusalAccount, "AccessDenied", "Server denied VM lease / activation access for this account", "Check account eligibility or test another account"},
	{"vmlimit", RefusalAccount, "VmLimit", "Account reached its server-side VM limit", "Wait or free an existing VM session on this account"},

	// Platform / device / capacity refusals
	{"deviceregistrationlimit", RefusalPlatform, "deviceRegistrationLimit", "Device reached server-side registration limit", "Run Session Clean to wipe device-id/datr and retry"},
	{"app_unsupported", RefusalPlatform, "app_unsupported", "Server rejected this app build for ABRA token exchange", "Update Muse package to a newer build"},
	{"appupdaterequired", RefusalPlatform, "appUpdateRequired", "Server requires a newer Muse app version", "Apply latest patches or update Muse package"},
	{"capacityunavailable", RefusalPlatform, "CapacityUnavailable", "Server reported no available VM capacity", "Retry later (server capacity issue)"},
	{"coldleasedisabled", RefusalPlatform, "ColdLeaseDisabled", "Server disabled CVM cold lease", "Retry later or use standard VM flow"},

	// Client / transport / local environment refusals
	{"access_check_unavailable", RefusalClient, "access_check_unavailable", "Account access check could not complete", "Verify active proxy, firewall fence, and endpoint reachability"},
	{"relogin_required", RefusalClient, "relogin_required", "Local session expired and requires fresh sign-in", "Run Session Clean and sign in again"},
	{"runtimemissing", RefusalClient, "RuntimeMissing", "WebView2 runtime missing", "Install Microsoft Edge WebView2 Evergreen Runtime"},
	{"dns_error", RefusalClient, "dns_error", "DNS resolution failed", "Check local proxy / VPN connectivity"},
	{"tls_error", RefusalClient, "tls_error", "TLS handshake failed", "Check local proxy / VPN or system clock"},
	{"network_error", RefusalClient, "network_error", "Network transport error", "Check local proxy / VPN connectivity"},
}

// ClassifyRefusal inspects a raw error message, HTTP JSON payload, or funnel
// state string and classifies it into exit-ip / account / platform / client.
func ClassifyRefusal(raw string) RefusalDiagnosis {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if lower == "" {
		return RefusalDiagnosis{Class: RefusalUnknown}
	}
	for _, r := range refusalRules {
		if strings.Contains(lower, r.needle) {
			return RefusalDiagnosis{
				Class:   r.class,
				Code:    r.code,
				Summary: r.summary,
				Action:  r.action,
			}
		}
	}
	return RefusalDiagnosis{Class: RefusalUnknown, Code: "unclassified"}
}
