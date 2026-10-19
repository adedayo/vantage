package probe

import (
	"crypto/x509"
	"testing"
	"time"
)

func TestChainErrorClassDistinguishesCertificateValidityWindows(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name      string
		cert      *x509.Certificate
		wantClass string
	}{
		{
			name:      "expired",
			cert:      &x509.Certificate{NotBefore: now.Add(-2 * time.Hour), NotAfter: now.Add(-time.Hour)},
			wantClass: "expired",
		},
		{
			name:      "not yet valid",
			cert:      &x509.Certificate{NotBefore: now.Add(time.Hour), NotAfter: now.Add(2 * time.Hour)},
			wantClass: "not_yet_valid",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := x509.CertificateInvalidError{Cert: tc.cert, Reason: x509.Expired}
			if got := chainErrorClass(err, now); got != tc.wantClass {
				t.Fatalf("chainErrorClass() = %q, want %q", got, tc.wantClass)
			}
		})
	}
}
