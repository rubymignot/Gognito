package domaine

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Chiffrement AES-256-GCM des secrets au repos (ADR-0012).
type Chiffreur struct{ gcm cipher.AEAD }

func NouveauChiffreur(cle []byte) (*Chiffreur, error) {
	if len(cle) != 32 {
		return nil, fmt.Errorf("clé locale : 32 octets attendus, %d reçus", len(cle))
	}
	bloc, err := aes.NewCipher(cle)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(bloc)
	if err != nil {
		return nil, err
	}
	return &Chiffreur{gcm: gcm}, nil
}

func (c *Chiffreur) Chiffrer(alea Alea, clair string) (string, error) {
	nonce := make([]byte, c.gcm.NonceSize())
	if err := alea.Remplir(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(c.gcm.Seal(nonce, nonce, []byte(clair), nil)), nil
}

func (c *Chiffreur) Dechiffrer(chiffre string) (string, error) {
	brut, err := base64.StdEncoding.DecodeString(chiffre)
	if err != nil {
		return "", err
	}
	if len(brut) < c.gcm.NonceSize() {
		return "", fmt.Errorf("secret chiffré tronqué")
	}
	clair, err := c.gcm.Open(nil, brut[:c.gcm.NonceSize()], brut[c.gcm.NonceSize():], nil)
	return string(clair), err
}

func HashSHA256(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// SecretHash Cognito : Base64(HMAC-SHA256(secret, username+clientId)).
func SecretHashAttendu(secret, username, clientID string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(username + clientID))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func SecretHashValide(secret, username, clientID, fourni string) bool {
	return hmac.Equal([]byte(SecretHashAttendu(secret, username, clientID)), []byte(fourni))
}

// Paramètres Argon2id (réduits en mode test uniquement).
type ParamsArgon struct {
	Temps, MemoireKo uint32
	Threads          uint8
}

func ParamsArgonDefaut() ParamsArgon { return ParamsArgon{Temps: 3, MemoireKo: 64 * 1024, Threads: 4} }

// ParamsArgonTest : tests du dépôt, et COGNITO_LOCAL_FAST_HASH pour ceux d'une application.
func ParamsArgonTest() ParamsArgon { return ParamsArgon{Temps: 1, MemoireKo: 8 * 1024, Threads: 1} }

func HacherMotDePasse(alea Alea, p ParamsArgon, motDePasse string) (string, error) {
	sel := make([]byte, 16)
	if err := alea.Remplir(sel); err != nil {
		return "", err
	}
	h := argon2.IDKey([]byte(motDePasse), sel, p.Temps, p.MemoireKo, p.Threads, 32)
	return fmt.Sprintf("argon2id$v=19$t=%d,m=%d,p=%d$%s$%s", p.Temps, p.MemoireKo, p.Threads,
		base64.RawStdEncoding.EncodeToString(sel), base64.RawStdEncoding.EncodeToString(h)), nil
}

func VerifierMotDePasse(motDePasse, encode string) bool {
	parties := strings.Split(encode, "$")
	if len(parties) != 5 || parties[0] != "argon2id" {
		return false
	}
	var temps, memoire uint32
	var threads uint8
	for _, kv := range strings.Split(parties[2], ",") {
		paire := strings.SplitN(kv, "=", 2)
		if len(paire) != 2 {
			return false
		}
		n, err := strconv.ParseUint(paire[1], 10, 32)
		if err != nil {
			return false
		}
		switch paire[0] {
		case "t":
			temps = uint32(n)
		case "m":
			memoire = uint32(n)
		case "p":
			threads = uint8(n)
		}
	}
	sel, err1 := base64.RawStdEncoding.DecodeString(parties[3])
	attendu, err2 := base64.RawStdEncoding.DecodeString(parties[4])
	if err1 != nil || err2 != nil {
		return false
	}
	calcule := argon2.IDKey([]byte(motDePasse), sel, temps, memoire, threads, uint32(len(attendu)))
	return hmac.Equal(calcule, attendu)
}

func ValiderPolitique(p PolitiqueMotDePasse, motDePasse string) error {
	var manques []string
	if len([]rune(motDePasse)) < p.MinimumLength {
		manques = append(manques, fmt.Sprintf("au moins %d caractères", p.MinimumLength))
	}
	var maj, min, chiffre, symbole bool
	for _, r := range motDePasse {
		switch {
		case r >= 'A' && r <= 'Z':
			maj = true
		case r >= 'a' && r <= 'z':
			min = true
		case r >= '0' && r <= '9':
			chiffre = true
		default:
			symbole = true
		}
	}
	if p.RequireUppercase && !maj {
		manques = append(manques, "une majuscule")
	}
	if p.RequireLowercase && !min {
		manques = append(manques, "une minuscule")
	}
	if p.RequireNumbers && !chiffre {
		manques = append(manques, "un chiffre")
	}
	if p.RequireSymbols && !symbole {
		manques = append(manques, "un symbole")
	}
	if len(manques) > 0 {
		return Err("InvalidPasswordException", "Password did not conform with policy: "+strings.Join(manques, ", ")+".")
	}
	return nil
}
