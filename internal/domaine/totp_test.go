package domaine

import (
	"testing"
	"time"
)

// Vecteur RFC 6238 : secret ASCII "12345678901234567890", T=59 -> 94287082 (8 chiffres), donc 287082 en 6.
func TestTOTPVectorRFC6238(t *testing.T) {
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	code, err := CodeTOTP(secret, time.Unix(59, 0))
	if err != nil {
		t.Fatal(err)
	}
	if code != "287082" {
		t.Fatalf("code = %s, attendu 287082", code)
	}
	if pas, juste := VerifierTOTP(secret, "287082", time.Unix(59, 0)); !juste || pas != 1 {
		t.Fatalf("vérification fenêtre centrale échouée : pas %d", pas)
	}
	if pas, juste := VerifierTOTP(secret, "287082", time.Unix(89, 0)); !juste || pas != 1 {
		t.Fatalf("le code du pas précédent garde son pas, reçu %d", pas)
	}
	if _, juste := VerifierTOTP(secret, "000000", time.Unix(59, 0)); juste {
		t.Fatal("mauvais code accepté")
	}
}
