package devices

import (
	"strings"
	"testing"
)

func TestArrayLimitsRefusedBeforeDecoding(t *testing.T) {
	cases := map[string]string{
		"devices":  `{"devices":[` + strings.Repeat(`{},`, MaxDevices) + `{}]}`,
		"revoked":  `{"revoked":[` + strings.Repeat(`{},`, MaxTombstones) + `{}]}`,
		"subjects": `{"devices":[{"subjects":[` + strings.Repeat(`"a",`, MaxSubjects) + `"a"]}]}`,
	}
	for name, in := range cases {
		_, err := ParsePayload([]byte(in))
		if err == nil || !strings.Contains(err.Error(), "more than") {
			t.Errorf("%s: err = %v, want a 'more than' refusal", name, err)
		}
	}
	if got := arrayLimit(0, "devices"); got != MaxDevices {
		t.Errorf("devices limit = %d", got)
	}
	if got := arrayLimit(0, "revoked"); got != MaxTombstones {
		t.Errorf("revoked limit = %d", got)
	}
	if got := arrayLimit(2, "subjects"); got != MaxSubjects {
		t.Errorf("subjects limit = %d", got)
	}
	if got := arrayLimit(1, "subjects"); got != 0 {
		t.Errorf("subjects at depth 1 limit = %d, want 0", got)
	}
}
