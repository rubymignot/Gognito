package domaine

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

var base32SansPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// NouveauSecretTOTP : 20 octets aléatoires encodés base32 (RFC 6238).
func NouveauSecretTOTP(alea Alea) (string, error) {
	brut := make([]byte, 20)
	if err := alea.Remplir(brut); err != nil {
		return "", err
	}
	return base32SansPad.EncodeToString(brut), nil
}

func CodeTOTP(secret string, instant time.Time) (string, error) {
	cle, err := base32SansPad.DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return "", err
	}
	compteur := uint64(instant.Unix() / 30)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], compteur)
	mac := hmac.New(sha1.New, cle)
	mac.Write(msg[:])
	somme := mac.Sum(nil)
	offset := somme[len(somme)-1] & 0x0f
	valeur := (uint32(somme[offset])&0x7f)<<24 | uint32(somme[offset+1])<<16 |
		uint32(somme[offset+2])<<8 | uint32(somme[offset+3])
	return fmt.Sprintf("%06d", valeur%1_000_000), nil
}

// VerifierTOTP accepte une fenêtre de ±1 pas de 30 s, et donne le pas du
// code accepté.
func VerifierTOTP(secret, code string, instant time.Time) (int64, bool) {
	for _, delta := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		attendu, err := CodeTOTP(secret, instant.Add(delta))
		if err == nil && hmac.Equal([]byte(attendu), []byte(code)) {
			return instant.Add(delta).Unix() / 30, true
		}
	}
	return 0, false
}

// consommerTOTP vérifie un code et le note comme servi : AWS refuse de
// reprendre un code, y compris celui qui vient d'activer le facteur.
func (s *Service) consommerTOTP(u *Utilisateur, code string) error {
	secret, err := s.Chiffreur.Dechiffrer(u.TOTPSecretEnc)
	if err != nil {
		return err
	}
	pas, juste := VerifierTOTP(secret, code, s.Horloge.Maintenant())
	if !juste {
		return ErrCodeMismatch()
	}
	if pas <= u.TOTPDernierPas {
		return ErrTOTPDejaServi()
	}
	u.TOTPDernierPas = pas
	return s.Stockage.PutUtilisateur(u)
}
