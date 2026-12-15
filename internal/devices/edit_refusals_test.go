package devices

import (
	"testing"
	"time"
)

func TestEditsRefuseBadValidity(t *testing.T) {
	_, j := machine(t)
	held := approve(t, nil, j, t0)
	_, j2 := machine(t)
	fp2, _ := j2.Fingerprint()
	bad := []time.Duration{0, -time.Hour, (MaxValidityDay*24 + 1) * time.Hour}
	for _, v := range bad {
		if _, _, err := Approve(held, aud, ApproveParams{Key: j2, Label: "x", Protection: TPM, ApprovedBy: "r", Now: t0, Validity: v}); err == nil {
			t.Errorf("Approve accepted validity %v", v)
		}
		if _, _, err := Revoke(held, fp2, "lost", t0, v); err == nil {
			t.Errorf("Revoke accepted validity %v", v)
		}
		if _, err := Renew(held, t0, v); err == nil {
			t.Errorf("Renew accepted validity %v", v)
		}
	}
	// The largest allowed validity is accepted.
	if _, err := Renew(held, t0.Add(time.Hour), MaxValidityDay*24*time.Hour); err != nil {
		t.Errorf("Renew refused the maximum validity: %v", err)
	}
}

func TestApproveRefusesAnInvalidKey(t *testing.T) {
	_, _, err := Approve(nil, aud, ApproveParams{Key: JWK{Kty: "EC", Crv: "P-256", X: "AA", Y: "AA"}, Now: t0, Validity: DefaultValidity})
	if err == nil {
		t.Fatal("an invalid key was approved")
	}
}
