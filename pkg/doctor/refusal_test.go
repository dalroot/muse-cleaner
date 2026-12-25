package doctor

import "testing"

func TestClassifyRefusal(t *testing.T) {
	cases := []struct {
		raw       string
		wantClass RefusalClass
		wantCode  string
	}{
		{`{"type":"iosOnlyRegistration"}`, RefusalExitIP, "iosOnlyRegistration"},
		{`Muse isn't available on this device in your country or region yet.`, RefusalExitIP, "iosOnlyRegistration"},
		{`error: platformRegionNotSupported`, RefusalExitIP, "platformRegionNotSupported"},
		{`ABRA refusal: tos_required`, RefusalAccount, "tos_required"},
		{`ABRA refusal: social_profile_required`, RefusalAccount, "social_profile_required"},
		{`ABRA refusal: unlinked_account`, RefusalAccount, "unlinked_account"},
		{`{"code":"deviceRegistrationLimit"}`, RefusalPlatform, "deviceRegistrationLimit"},
		{`{"code":"appUpdateRequired"}`, RefusalPlatform, "appUpdateRequired"},
		{`activation failed: access_check_unavailable`, RefusalClient, "access_check_unavailable"},
		{`completely unrelated text`, RefusalUnknown, "unclassified"},
	}
	for _, tc := range cases {
		got := ClassifyRefusal(tc.raw)
		if got.Class != tc.wantClass || got.Code != tc.wantCode {
			t.Errorf("ClassifyRefusal(%q) = (%s, %s), want (%s, %s)", tc.raw, got.Class, got.Code, tc.wantClass, tc.wantCode)
		}
	}
}
