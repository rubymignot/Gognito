package domaine

// Phase 3 — fidélité étendue : attributs et alias, SMS MFA simulé,
// appareils de confiance, import CSV, tags, domaines/resource
// servers/identity providers simulés. Tout reste local : aucun envoi
// SMS/email réel, codes livrés par logs/IHM/Mailpit comme en phase 1.

import (
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"time"
)

// --- Objets génériques (appareils, jobs, domaines, RS, IdP) ---

func (s *Service) putObjet(kind, cle, poolID string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return s.Stockage.PutObjet(kind, cle, poolID, b)
}

func getObjet[T any](s *Service, kind, cle string) (*T, error) {
	b, err := s.Stockage.GetObjet(kind, cle)
	if err != nil || b == nil {
		return nil, err
	}
	var v T
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	return &v, nil
}

func listObjets[T any](s *Service, kind, poolID string) ([]*T, error) {
	bruts, err := s.Stockage.ListObjets(kind, poolID)
	if err != nil {
		return nil, err
	}
	var out []*T
	for _, b := range bruts {
		var v T
		if err := json.Unmarshal(b, &v); err == nil {
			out = append(out, &v)
		}
	}
	return out, nil
}

// --- Attributs : schéma, validation, alias ---

var attributsStandards = map[string]bool{
	"sub": true, "name": true, "given_name": true, "family_name": true,
	"middle_name": true, "nickname": true, "preferred_username": true,
	"profile": true, "picture": true, "website": true, "email": true,
	"email_verified": true, "gender": true, "birthdate": true,
	"zoneinfo": true, "locale": true, "phone_number": true,
	"phone_number_verified": true, "address": true, "updated_at": true,
}

var attributsLectureSeule = map[string]bool{
	"sub": true, "email_verified": true, "phone_number_verified": true,
}

func schemaCustom(pool *Pool, nom string) *SchemaAttribut {
	court := strings.TrimPrefix(nom, "custom:")
	for i := range pool.CustomAttributes {
		if pool.CustomAttributes[i].Name == court {
			return &pool.CustomAttributes[i]
		}
	}
	return nil
}

// ValiderAttributs contrôle noms, types et contraintes (custom:* déclaré).
func ValiderAttributs(pool *Pool, attributs map[string]string, existant *Utilisateur) error {
	for nom, valeur := range attributs {
		if strings.HasPrefix(nom, "custom:") {
			schema := schemaCustom(pool, nom)
			if schema == nil {
				return ErrInvalidParam("Custom attribute " + nom + " does not exist in the user pool schema")
			}
			if existant != nil && !schema.Mutable && existant.Attributes[nom] != "" && existant.Attributes[nom] != valeur {
				return ErrInvalidParam("Attribute " + nom + " is not mutable")
			}
			switch schema.DataType {
			case "Number":
				n, err := strconv.ParseFloat(valeur, 64)
				if err != nil {
					return ErrInvalidParam("Attribute " + nom + " must be a number")
				}
				if schema.HasMinValue && n < schema.MinValue {
					return ErrInvalidParam("Attribute " + nom + " is below its minimum value")
				}
				if schema.HasMaxValue && n > schema.MaxValue {
					return ErrInvalidParam("Attribute " + nom + " exceeds its maximum value")
				}
			case "Boolean":
				if valeur != "true" && valeur != "false" {
					return ErrInvalidParam("Attribute " + nom + " must be true or false")
				}
			case "DateTime":
				if _, err := time.Parse(time.RFC3339, valeur); err != nil {
					return ErrInvalidParam("Attribute " + nom + " must be an ISO 8601 date-time")
				}
			default: // String
				if schema.MinLength > 0 && len(valeur) < schema.MinLength {
					return ErrInvalidParam("Attribute " + nom + " is shorter than its minimum length")
				}
				if schema.MaxLength > 0 && len(valeur) > schema.MaxLength {
					return ErrInvalidParam("Attribute " + nom + " exceeds its maximum length")
				}
			}
			continue
		}
		if !attributsStandards[nom] {
			return ErrInvalidParam("Invalid attribute name: " + nom)
		}
	}
	return nil
}

// AddCustomAttributes ajoute des attributs custom:* au schéma du pool.
func (s *Service) AddCustomAttributes(poolID string, schemas []SchemaAttribut) ([]SchemaAttribut, error) {
	pool, err := s.poolOuErreur(poolID)
	if err != nil {
		return nil, err
	}
	if len(schemas) == 0 {
		return nil, ErrInvalidParam("CustomAttributes is required")
	}
	for _, schema := range schemas {
		nom := strings.TrimPrefix(strings.TrimSpace(schema.Name), "custom:")
		if nom == "" || strings.ContainsAny(nom, " :") {
			return nil, ErrInvalidParam("Invalid custom attribute name: " + schema.Name)
		}
		if schemaCustom(pool, nom) != nil {
			return nil, ErrInvalidParam("Custom attribute custom:" + nom + " already exists")
		}
		switch schema.DataType {
		case "", "String", "Number", "Boolean", "DateTime":
		default:
			return nil, ErrInvalidParam("Invalid AttributeDataType: " + schema.DataType)
		}
		if schema.DataType == "" {
			schema.DataType = "String"
		}
		schema.Name = nom
		pool.CustomAttributes = append(pool.CustomAttributes, schema)
	}
	pool.UpdatedAt = s.Horloge.Maintenant()
	if err := s.Stockage.PutPool(pool); err != nil {
		return nil, err
	}
	return pool.CustomAttributes, nil
}

// resoudreIdentifiant : username exact, sinon sub d'un compte local, sinon
// alias email/téléphone si le pool l'autorise (UsernameAttributes ou
// AliasAttributes).
func (s *Service) resoudreIdentifiant(pool *Pool, identifiant string) (*Utilisateur, error) {
	identifiant = NormaliserUsername(identifiant)
	u, err := s.Stockage.GetUtilisateur(pool.ID, identifiant)
	if err != nil || u != nil {
		return u, err
	}
	// AWS : « this value must be the sub of a local user ». Un compte venu
	// d'un fournisseur externe n'a pas de mot de passe et ne se retrouve
	// que par son username.
	if u, err = s.Stockage.GetUtilisateurParSub(identifiant); err != nil {
		return nil, err
	} else if u != nil && u.PoolID == pool.ID && u.PasswordHash != "" {
		return u, nil
	}
	alias := append(append([]string{}, pool.UsernameAttributes...), pool.AliasAttributes...)
	if len(alias) == 0 {
		return nil, nil
	}
	utilisateurs, err := s.Stockage.ListUtilisateurs(pool.ID)
	if err != nil {
		return nil, err
	}
	for _, candidat := range utilisateurs {
		for _, attribut := range alias {
			valeur := candidat.Attributes[attribut]
			if attribut == "email" {
				valeur = NormaliserUsername(valeur)
			}
			if valeur != "" && valeur == identifiant {
				return candidat, nil
			}
		}
	}
	return nil, nil
}

func preventEnumeration(client *Client, pool *Pool) bool {
	if client != nil && client.PreventUserExistenceErrors != "" {
		return strings.EqualFold(client.PreventUserExistenceErrors, "ENABLED")
	}
	return pool != nil && pool.PreventEnumeration
}

// UpdateUserAttributes (jeton d'accès) : email/téléphone modifiés repassent
// non vérifiés et reçoivent un code local de vérification.
func (s *Service) UpdateUserAttributes(accessToken string, attributs map[string]string) ([]map[string]any, error) {
	u, _, err := s.ValiderAccessToken(accessToken)
	if err != nil {
		return nil, err
	}
	pool, err := s.poolOuErreur(u.PoolID)
	if err != nil {
		return nil, err
	}
	for nom := range attributs {
		if attributsLectureSeule[nom] {
			return nil, ErrInvalidParam("Attribute " + nom + " is read-only")
		}
	}
	if err := ValiderAttributs(pool, attributs, u); err != nil {
		return nil, err
	}
	var livraisons []map[string]any
	for nom, valeur := range attributs {
		ancien := u.Attributes[nom]
		u.Attributes[nom] = valeur
		if (nom == "email" || nom == "phone_number") && valeur != ancien {
			u.Attributes[nom+"_verified"] = "false"
			livraison, err := s.EmettreCode(u, "verify:"+nom)
			if err != nil {
				return nil, err
			}
			livraisons = append(livraisons, livraison)
		}
	}
	u.UpdatedAt = s.Horloge.Maintenant()
	if err := s.Stockage.PutUtilisateur(u); err != nil {
		return nil, err
	}
	return livraisons, nil
}

func (s *Service) DeleteUserAttributes(accessToken string, noms []string) error {
	u, _, err := s.ValiderAccessToken(accessToken)
	if err != nil {
		return err
	}
	pool, err := s.poolOuErreur(u.PoolID)
	if err != nil {
		return err
	}
	return s.supprimerAttributs(pool, u, noms)
}

func (s *Service) AdminDeleteUserAttributes(poolID, username string, noms []string) error {
	pool, err := s.poolOuErreur(poolID)
	if err != nil {
		return err
	}
	u, err := s.utilisateur(poolID, username)
	if err != nil {
		return err
	}
	return s.supprimerAttributs(pool, u, noms)
}

func (s *Service) supprimerAttributs(pool *Pool, u *Utilisateur, noms []string) error {
	for _, nom := range noms {
		if attributsLectureSeule[nom] {
			return ErrInvalidParam("Attribute " + nom + " cannot be deleted")
		}
		for _, requis := range pool.RequiredAttributes {
			if nom == requis {
				return ErrInvalidParam("Attribute " + nom + " is required and cannot be deleted")
			}
		}
		if !attributsStandards[nom] && schemaCustom(pool, nom) == nil {
			return ErrInvalidParam("Invalid attribute name: " + nom)
		}
		delete(u.Attributes, nom)
		if nom == "email" || nom == "phone_number" {
			delete(u.Attributes, nom+"_verified")
		}
	}
	u.UpdatedAt = s.Horloge.Maintenant()
	return s.Stockage.PutUtilisateur(u)
}

func (s *Service) GetUserAttributeVerificationCode(accessToken, attribut string) (map[string]any, error) {
	u, _, err := s.ValiderAccessToken(accessToken)
	if err != nil {
		return nil, err
	}
	if attribut != "email" && attribut != "phone_number" {
		return nil, ErrInvalidParam("AttributeName must be email or phone_number")
	}
	if u.Attributes[attribut] == "" {
		return nil, ErrInvalidParam("User does not have a value for attribute " + attribut)
	}
	return s.EmettreCode(u, "verify:"+attribut)
}

func (s *Service) VerifyUserAttribute(accessToken, attribut, code string) error {
	u, _, err := s.ValiderAccessToken(accessToken)
	if err != nil {
		return err
	}
	if attribut != "email" && attribut != "phone_number" {
		return ErrInvalidParam("AttributeName must be email or phone_number")
	}
	if err := s.VerifierCode(u, "verify:"+attribut, code); err != nil {
		return err
	}
	u.Attributes[attribut+"_verified"] = "true"
	u.UpdatedAt = s.Horloge.Maintenant()
	return s.Stockage.PutUtilisateur(u)
}

// --- Préférences MFA complètes (TOTP + SMS simulé) ---

type ReglagesMFA struct {
	SMSEnabled, SMSPreferred   bool
	TOTPEnabled, TOTPPreferred bool
	HasSMS, HasTOTP            bool
}

func (s *Service) appliquerReglagesMFA(pool *Pool, u *Utilisateur, r ReglagesMFA) error {
	if r.HasTOTP {
		if r.TOTPEnabled && !u.TOTPVerified {
			return ErrInvalidParam("Software token MFA is not verified for this user")
		}
		u.TOTPEnabled = r.TOTPEnabled
		u.TOTPPreferred = r.TOTPEnabled && r.TOTPPreferred
	}
	if r.HasSMS {
		if r.SMSEnabled && u.Attributes["phone_number"] == "" {
			return ErrInvalidParam("User does not have a phone_number for SMS MFA")
		}
		u.SMSEnabled = r.SMSEnabled
		u.SMSPreferred = r.SMSEnabled && r.SMSPreferred
	}
	if pool.MFA == "ON" && !u.TOTPEnabled && !u.SMSEnabled {
		return ErrInvalidParam("Cannot disable MFA when the user pool requires it (MFA ON)")
	}
	if u.TOTPPreferred && u.SMSPreferred {
		// Un seul facteur préféré : le dernier réglage explicite gagne.
		if r.HasSMS && r.SMSPreferred {
			u.TOTPPreferred = false
		} else {
			u.SMSPreferred = false
		}
	}
	u.UpdatedAt = s.Horloge.Maintenant()
	return s.Stockage.PutUtilisateur(u)
}

func (s *Service) SetUserMFAPreferenceComplet(accessToken string, r ReglagesMFA) error {
	u, _, err := s.ValiderAccessToken(accessToken)
	if err != nil {
		return err
	}
	pool, err := s.poolOuErreur(u.PoolID)
	if err != nil {
		return err
	}
	return s.appliquerReglagesMFA(pool, u, r)
}

func (s *Service) AdminSetUserMFAPreferenceComplet(poolID, username string, r ReglagesMFA) error {
	pool, err := s.poolOuErreur(poolID)
	if err != nil {
		return err
	}
	u, err := s.utilisateur(poolID, username)
	if err != nil {
		return err
	}
	return s.appliquerReglagesMFA(pool, u, r)
}

// FacteursMFA liste les facteurs actifs de l'utilisateur.
func FacteursMFA(u *Utilisateur) (liste []string, prefere string) {
	if u.SMSEnabled {
		liste = append(liste, "SMS_MFA")
		if u.SMSPreferred {
			prefere = "SMS_MFA"
		}
	}
	if u.TOTPEnabled && u.TOTPVerified {
		liste = append(liste, "SOFTWARE_TOKEN_MFA")
		if u.TOTPPreferred {
			prefere = "SOFTWARE_TOKEN_MFA"
		}
	}
	return liste, prefere
}

// --- Appareils de confiance ---

type Appareil struct {
	PoolID            string            `json:"poolId"`
	Sub               string            `json:"sub"`
	Username          string            `json:"username"`
	DeviceKey         string            `json:"deviceKey"`
	DeviceGroupKey    string            `json:"deviceGroupKey"`
	DeviceName        string            `json:"deviceName,omitempty"`
	Status            string            `json:"status"` // remembered | not_remembered
	Attributes        map[string]string `json:"attributes,omitempty"`
	SaltEnc           string            `json:"saltEnc,omitempty"`
	VerifierEnc       string            `json:"verifierEnc,omitempty"`
	CreatedAt         time.Time         `json:"createdAt"`
	LastModifiedAt    time.Time         `json:"lastModifiedAt"`
	LastAuthenticated time.Time         `json:"lastAuthenticated,omitempty"`
}

const kindAppareil = "appareil"

func (s *Service) appareil(sub, deviceKey string) (*Appareil, error) {
	return getObjet[Appareil](s, kindAppareil, sub+"|"+deviceKey)
}

func (s *Service) enregistrerAppareil(u *Utilisateur) (deviceKey, groupKey string, err error) {
	deviceKey, err = s.identifiant(24)
	if err != nil {
		return "", "", err
	}
	groupKey, err = s.identifiant(12)
	if err != nil {
		return "", "", err
	}
	maintenant := s.Horloge.Maintenant()
	a := &Appareil{PoolID: u.PoolID, Sub: u.Sub, Username: u.Username,
		DeviceKey: deviceKey, DeviceGroupKey: groupKey, Status: "not_remembered",
		CreatedAt: maintenant, LastModifiedAt: maintenant, LastAuthenticated: maintenant}
	return deviceKey, groupKey, s.putObjet(kindAppareil, u.Sub+"|"+deviceKey, u.PoolID, a)
}

// ConfirmDevice : confirme l'appareil, stocke le verifier SRP fourni
// (Salt/PasswordVerifier en base64 ou hexadécimal), chiffré au repos.
func (s *Service) ConfirmDevice(accessToken, deviceKey, deviceName, salt, verifier string, attributs map[string]string) (bool, error) {
	u, _, err := s.ValiderAccessToken(accessToken)
	if err != nil {
		return false, err
	}
	pool, err := s.poolOuErreur(u.PoolID)
	if err != nil {
		return false, err
	}
	a, err := s.appareil(u.Sub, deviceKey)
	if err != nil {
		return false, err
	}
	if a == nil {
		return false, Err("ResourceNotFoundException", "Device not found.")
	}
	if deviceName != "" {
		a.DeviceName = deviceName
	}
	if len(attributs) > 0 {
		a.Attributes = attributs
	}
	if salt != "" {
		if a.SaltEnc, err = s.Chiffreur.Chiffrer(s.Alea, salt); err != nil {
			return false, err
		}
	}
	if verifier != "" {
		if a.VerifierEnc, err = s.Chiffreur.Chiffrer(s.Alea, verifier); err != nil {
			return false, err
		}
	}
	confirmationNecessaire := pool.DeviceOnlyRemembered
	if !confirmationNecessaire {
		a.Status = "remembered"
	}
	a.LastModifiedAt = s.Horloge.Maintenant()
	return confirmationNecessaire, s.putObjet(kindAppareil, u.Sub+"|"+deviceKey, u.PoolID, a)
}

func (s *Service) appareilUtilisateur(u *Utilisateur, deviceKey string) (*Appareil, error) {
	a, err := s.appareil(u.Sub, deviceKey)
	if err != nil {
		return nil, err
	}
	if a == nil {
		return nil, Err("ResourceNotFoundException", "Device not found.")
	}
	return a, nil
}

func (s *Service) GetDevice(accessToken, deviceKey string) (*Appareil, error) {
	u, _, err := s.ValiderAccessToken(accessToken)
	if err != nil {
		return nil, err
	}
	return s.appareilUtilisateur(u, deviceKey)
}

func (s *Service) ListDevices(accessToken string, limite int, token string) ([]*Appareil, string, error) {
	u, _, err := s.ValiderAccessToken(accessToken)
	if err != nil {
		return nil, "", err
	}
	return s.listerAppareils(u, limite, token)
}

func (s *Service) listerAppareils(u *Utilisateur, limite int, token string) ([]*Appareil, string, error) {
	tous, err := listObjets[Appareil](s, kindAppareil, u.PoolID)
	if err != nil {
		return nil, "", err
	}
	var miens []*Appareil
	for _, a := range tous {
		if a.Sub == u.Sub {
			miens = append(miens, a)
		}
	}
	sort.Slice(miens, func(i, j int) bool { return miens[i].DeviceKey < miens[j].DeviceKey })
	return paginer(miens, limite, token)
}

func (s *Service) UpdateDeviceStatus(accessToken, deviceKey, statut string) error {
	u, _, err := s.ValiderAccessToken(accessToken)
	if err != nil {
		return err
	}
	return s.majStatutAppareil(u, deviceKey, statut)
}

func (s *Service) majStatutAppareil(u *Utilisateur, deviceKey, statut string) error {
	if statut != "remembered" && statut != "not_remembered" {
		return ErrInvalidParam("DeviceRememberedStatus must be remembered or not_remembered")
	}
	a, err := s.appareilUtilisateur(u, deviceKey)
	if err != nil {
		return err
	}
	a.Status = statut
	a.LastModifiedAt = s.Horloge.Maintenant()
	return s.putObjet(kindAppareil, u.Sub+"|"+deviceKey, u.PoolID, a)
}

func (s *Service) ForgetDevice(accessToken, deviceKey string) error {
	u, _, err := s.ValiderAccessToken(accessToken)
	if err != nil {
		return err
	}
	if _, err := s.appareilUtilisateur(u, deviceKey); err != nil {
		return err
	}
	return s.Stockage.DeleteObjet(kindAppareil, u.Sub+"|"+deviceKey)
}

func (s *Service) AdminListDevices(poolID, username string, limite int, token string) ([]*Appareil, string, error) {
	u, err := s.AdminGetUser(poolID, username)
	if err != nil {
		return nil, "", err
	}
	return s.listerAppareils(u, limite, token)
}

func (s *Service) AdminGetDevice(poolID, username, deviceKey string) (*Appareil, error) {
	u, err := s.AdminGetUser(poolID, username)
	if err != nil {
		return nil, err
	}
	return s.appareilUtilisateur(u, deviceKey)
}

func (s *Service) AdminForgetDevice(poolID, username, deviceKey string) error {
	u, err := s.AdminGetUser(poolID, username)
	if err != nil {
		return err
	}
	if _, err := s.appareilUtilisateur(u, deviceKey); err != nil {
		return err
	}
	return s.Stockage.DeleteObjet(kindAppareil, u.Sub+"|"+deviceKey)
}

func (s *Service) AdminUpdateDeviceStatus(poolID, username, deviceKey, statut string) error {
	u, err := s.AdminGetUser(poolID, username)
	if err != nil {
		return err
	}
	return s.majStatutAppareil(u, deviceKey, statut)
}

// decoderGrandNombre accepte hexadécimal ou base64 (verifier d'appareil).
func decoderGrandNombre(v string) (*big.Int, bool) {
	v = strings.TrimSpace(v)
	if n, ok := new(big.Int).SetString(v, 16); ok {
		return n, true
	}
	if brut, err := base64.StdEncoding.DecodeString(v); err == nil && len(brut) > 0 {
		return new(big.Int).SetBytes(brut), true
	}
	if brut, err := hex.DecodeString(v); err == nil && len(brut) > 0 {
		return new(big.Int).SetBytes(brut), true
	}
	return nil, false
}

// --- Tags de ressources (ARN local du pool) ---

func (s *Service) ArnPool(pool *Pool) string {
	return "arn:aws:cognito-idp:" + pool.Region + ":000000000000:userpool/" + pool.ID
}

func (s *Service) poolParArn(arn string) (*Pool, error) {
	pools, err := s.Stockage.ListPools()
	if err != nil {
		return nil, err
	}
	for _, pool := range pools {
		if s.ArnPool(pool) == arn || pool.ID == arn {
			return pool, nil
		}
	}
	return nil, Err("ResourceNotFoundException", "Resource not found: "+arn)
}

func (s *Service) TagResource(arn string, tags map[string]string) error {
	pool, err := s.poolParArn(arn)
	if err != nil {
		return err
	}
	if pool.Tags == nil {
		pool.Tags = map[string]string{}
	}
	for k, v := range tags {
		pool.Tags[k] = v
	}
	pool.UpdatedAt = s.Horloge.Maintenant()
	return s.Stockage.PutPool(pool)
}

func (s *Service) UntagResource(arn string, cles []string) error {
	pool, err := s.poolParArn(arn)
	if err != nil {
		return err
	}
	for _, cle := range cles {
		delete(pool.Tags, cle)
	}
	pool.UpdatedAt = s.Horloge.Maintenant()
	return s.Stockage.PutPool(pool)
}

func (s *Service) ListTagsForResource(arn string) (map[string]string, error) {
	pool, err := s.poolParArn(arn)
	if err != nil {
		return nil, err
	}
	if pool.Tags == nil {
		return map[string]string{}, nil
	}
	return pool.Tags, nil
}

// --- Domaines, resource servers, identity providers simulés ---

type Domaine struct {
	PoolID    string    `json:"poolId"`
	Domain    string    `json:"domain"`
	Custom    bool      `json:"custom,omitempty"`
	Status    string    `json:"status"`
	Version   string    `json:"version,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

const kindDomaine = "domaine"

func (s *Service) CreateUserPoolDomain(poolID, domaine string, custom bool) (*Domaine, error) {
	if _, err := s.poolOuErreur(poolID); err != nil {
		return nil, err
	}
	domaine = strings.ToLower(strings.TrimSpace(domaine))
	if domaine == "" {
		return nil, ErrInvalidParam("Domain is required")
	}
	existant, _ := getObjet[Domaine](s, kindDomaine, domaine)
	if existant != nil {
		return nil, Err("InvalidParameterException", "Domain already exists: "+domaine)
	}
	maintenant := s.Horloge.Maintenant()
	d := &Domaine{PoolID: poolID, Domain: domaine, Custom: custom, Status: "ACTIVE",
		Version: "20200101", CreatedAt: maintenant, UpdatedAt: maintenant}
	return d, s.putObjet(kindDomaine, domaine, poolID, d)
}

func (s *Service) DescribeUserPoolDomain(domaine string) (*Domaine, error) {
	d, err := getObjet[Domaine](s, kindDomaine, strings.ToLower(strings.TrimSpace(domaine)))
	if err != nil {
		return nil, err
	}
	if d == nil {
		return nil, Err("ResourceNotFoundException", "Domain not found: "+domaine)
	}
	return d, nil
}

func (s *Service) UpdateUserPoolDomain(poolID, domaine string) (*Domaine, error) {
	d, err := s.DescribeUserPoolDomain(domaine)
	if err != nil {
		return nil, err
	}
	if d.PoolID != poolID {
		return nil, Err("ResourceNotFoundException", "Domain not found: "+domaine)
	}
	d.UpdatedAt = s.Horloge.Maintenant()
	return d, s.putObjet(kindDomaine, d.Domain, poolID, d)
}

func (s *Service) DeleteUserPoolDomain(poolID, domaine string) error {
	d, err := s.DescribeUserPoolDomain(domaine)
	if err != nil {
		return err
	}
	if d.PoolID != poolID {
		return Err("ResourceNotFoundException", "Domain not found: "+domaine)
	}
	return s.Stockage.DeleteObjet(kindDomaine, d.Domain)
}

func (s *Service) ListDomaines(poolID string) ([]*Domaine, error) {
	return listObjets[Domaine](s, kindDomaine, poolID)
}

type ScopeRS struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type ResourceServer struct {
	PoolID     string    `json:"poolId"`
	Identifier string    `json:"identifier"`
	Name       string    `json:"name"`
	Scopes     []ScopeRS `json:"scopes,omitempty"`
	CreatedAt  time.Time `json:"createdAt"`
	UpdatedAt  time.Time `json:"updatedAt"`
}

const kindResourceServer = "resource-server"

func (s *Service) CreateResourceServer(poolID, identifier, name string, scopes []ScopeRS) (*ResourceServer, error) {
	if _, err := s.poolOuErreur(poolID); err != nil {
		return nil, err
	}
	if identifier == "" || name == "" {
		return nil, ErrInvalidParam("Identifier and Name are required")
	}
	existant, _ := getObjet[ResourceServer](s, kindResourceServer, poolID+"|"+identifier)
	if existant != nil {
		return nil, ErrInvalidParam("Resource server already exists: " + identifier)
	}
	maintenant := s.Horloge.Maintenant()
	rs := &ResourceServer{PoolID: poolID, Identifier: identifier, Name: name,
		Scopes: scopes, CreatedAt: maintenant, UpdatedAt: maintenant}
	return rs, s.putObjet(kindResourceServer, poolID+"|"+identifier, poolID, rs)
}

func (s *Service) DescribeResourceServer(poolID, identifier string) (*ResourceServer, error) {
	if _, err := s.poolOuErreur(poolID); err != nil {
		return nil, err
	}
	rs, err := getObjet[ResourceServer](s, kindResourceServer, poolID+"|"+identifier)
	if err != nil {
		return nil, err
	}
	if rs == nil {
		return nil, Err("ResourceNotFoundException", "Resource server not found: "+identifier)
	}
	return rs, nil
}

func (s *Service) UpdateResourceServer(poolID, identifier, name string, scopes []ScopeRS) (*ResourceServer, error) {
	rs, err := s.DescribeResourceServer(poolID, identifier)
	if err != nil {
		return nil, err
	}
	if name != "" {
		rs.Name = name
	}
	if scopes != nil {
		rs.Scopes = scopes
	}
	rs.UpdatedAt = s.Horloge.Maintenant()
	return rs, s.putObjet(kindResourceServer, poolID+"|"+identifier, poolID, rs)
}

func (s *Service) DeleteResourceServer(poolID, identifier string) error {
	if _, err := s.DescribeResourceServer(poolID, identifier); err != nil {
		return err
	}
	return s.Stockage.DeleteObjet(kindResourceServer, poolID+"|"+identifier)
}

func (s *Service) ListResourceServers(poolID string, limite int, token string) ([]*ResourceServer, string, error) {
	if _, err := s.poolOuErreur(poolID); err != nil {
		return nil, "", err
	}
	liste, err := listObjets[ResourceServer](s, kindResourceServer, poolID)
	if err != nil {
		return nil, "", err
	}
	sort.Slice(liste, func(i, j int) bool { return liste[i].Identifier < liste[j].Identifier })
	return paginer(liste, limite, token)
}

type IdentityProvider struct {
	PoolID           string            `json:"poolId"`
	Name             string            `json:"name"`
	Type             string            `json:"type"`
	Details          map[string]string `json:"details,omitempty"`
	AttributeMapping map[string]string `json:"attributeMapping,omitempty"`
	IdpIdentifiers   []string          `json:"idpIdentifiers,omitempty"`
	CreatedAt        time.Time         `json:"createdAt"`
	UpdatedAt        time.Time         `json:"updatedAt"`
}

const kindIdP = "identity-provider"

func (s *Service) CreateIdentityProvider(poolID, name, typ string, details, mapping map[string]string, identifiants []string) (*IdentityProvider, error) {
	if _, err := s.poolOuErreur(poolID); err != nil {
		return nil, err
	}
	if name == "" || typ == "" {
		return nil, ErrInvalidParam("ProviderName and ProviderType are required")
	}
	existant, _ := getObjet[IdentityProvider](s, kindIdP, poolID+"|"+name)
	if existant != nil {
		return nil, Err("DuplicateProviderException", "Provider already exists: "+name)
	}
	maintenant := s.Horloge.Maintenant()
	idp := &IdentityProvider{PoolID: poolID, Name: name, Type: typ, Details: details,
		AttributeMapping: mapping, IdpIdentifiers: identifiants,
		CreatedAt: maintenant, UpdatedAt: maintenant}
	return idp, s.putObjet(kindIdP, poolID+"|"+name, poolID, idp)
}

func (s *Service) DescribeIdentityProvider(poolID, name string) (*IdentityProvider, error) {
	if _, err := s.poolOuErreur(poolID); err != nil {
		return nil, err
	}
	idp, err := getObjet[IdentityProvider](s, kindIdP, poolID+"|"+name)
	if err != nil {
		return nil, err
	}
	if idp == nil {
		return nil, Err("ResourceNotFoundException", "Identity provider not found: "+name)
	}
	return idp, nil
}

func (s *Service) UpdateIdentityProvider(poolID, name string, details, mapping map[string]string, identifiants []string) (*IdentityProvider, error) {
	idp, err := s.DescribeIdentityProvider(poolID, name)
	if err != nil {
		return nil, err
	}
	if details != nil {
		idp.Details = details
	}
	if mapping != nil {
		idp.AttributeMapping = mapping
	}
	if identifiants != nil {
		idp.IdpIdentifiers = identifiants
	}
	idp.UpdatedAt = s.Horloge.Maintenant()
	return idp, s.putObjet(kindIdP, poolID+"|"+name, poolID, idp)
}

func (s *Service) DeleteIdentityProvider(poolID, name string) error {
	if _, err := s.DescribeIdentityProvider(poolID, name); err != nil {
		return err
	}
	return s.Stockage.DeleteObjet(kindIdP, poolID+"|"+name)
}

func (s *Service) ListIdentityProviders(poolID string, limite int, token string) ([]*IdentityProvider, string, error) {
	if _, err := s.poolOuErreur(poolID); err != nil {
		return nil, "", err
	}
	liste, err := listObjets[IdentityProvider](s, kindIdP, poolID)
	if err != nil {
		return nil, "", err
	}
	sort.Slice(liste, func(i, j int) bool { return liste[i].Name < liste[j].Name })
	return paginer(liste, limite, token)
}

// --- Import d'utilisateurs CSV (S3 simulé localement) ---

type JobImport struct {
	ID           string    `json:"id"`
	PoolID       string    `json:"poolId"`
	Name         string    `json:"name"`
	Status       string    `json:"status"` // Pending|InProgress|Succeeded|Failed|Stopped
	CSVEnc       string    `json:"csvEnc,omitempty"`
	RoleArn      string    `json:"roleArn,omitempty"`
	Imported     int       `json:"imported"`
	Skipped      int       `json:"skipped"`
	Failed       int       `json:"failed"`
	Erreurs      []string  `json:"erreurs,omitempty"`
	CreatedAt    time.Time `json:"createdAt"`
	CompletionAt time.Time `json:"completionAt,omitempty"`
}

const kindJobImport = "job-import"

func (s *Service) GetCSVHeader(poolID string) ([]string, error) {
	pool, err := s.poolOuErreur(poolID)
	if err != nil {
		return nil, err
	}
	entetes := []string{"cognito:username", "name", "given_name", "family_name",
		"middle_name", "nickname", "preferred_username", "profile", "picture",
		"website", "email", "email_verified", "gender", "birthdate", "zoneinfo",
		"locale", "phone_number", "phone_number_verified", "address",
		"updated_at", "cognito:mfa_enabled"}
	for _, schema := range pool.CustomAttributes {
		entetes = append(entetes, "custom:"+schema.Name)
	}
	return entetes, nil
}

// CreateUserImportJob : le CSV peut être fourni directement (extension
// locale CsvContent) ou déposé ensuite sur l'URL pré-signée simulée
// (PUT /_local/import-upload/{jobId}) — aucun S3 réel.
func (s *Service) CreateUserImportJob(poolID, name, roleArn, csvContenu string) (*JobImport, string, error) {
	if _, err := s.poolOuErreur(poolID); err != nil {
		return nil, "", err
	}
	if strings.TrimSpace(name) == "" {
		return nil, "", ErrInvalidParam("JobName is required")
	}
	id, err := s.uuid()
	if err != nil {
		return nil, "", err
	}
	job := &JobImport{ID: id, PoolID: poolID, Name: name, Status: "Pending",
		RoleArn: roleArn, CreatedAt: s.Horloge.Maintenant()}
	if csvContenu != "" {
		if job.CSVEnc, err = s.Chiffreur.Chiffrer(s.Alea, csvContenu); err != nil {
			return nil, "", err
		}
	}
	if err := s.putObjet(kindJobImport, id, poolID, job); err != nil {
		return nil, "", err
	}
	url := strings.TrimSuffix(s.Endpoint, "/") + "/_local/import-upload/" + id
	return job, url, nil
}

func (s *Service) jobImport(poolID, jobID string) (*JobImport, error) {
	job, err := getObjet[JobImport](s, kindJobImport, jobID)
	if err != nil {
		return nil, err
	}
	if job == nil || (poolID != "" && job.PoolID != poolID) {
		return nil, Err("ResourceNotFoundException", "User import job not found: "+jobID)
	}
	return job, nil
}

func (s *Service) DescribeUserImportJob(poolID, jobID string) (*JobImport, error) {
	return s.jobImport(poolID, jobID)
}

func (s *Service) ListUserImportJobs(poolID string, limite int, token string) ([]*JobImport, string, error) {
	if _, err := s.poolOuErreur(poolID); err != nil {
		return nil, "", err
	}
	liste, err := listObjets[JobImport](s, kindJobImport, poolID)
	if err != nil {
		return nil, "", err
	}
	sort.Slice(liste, func(i, j int) bool { return liste[i].CreatedAt.Before(liste[j].CreatedAt) })
	return paginer(liste, limite, token)
}

// DeposerCSVImport reçoit le CSV sur l'URL pré-signée simulée.
func (s *Service) DeposerCSVImport(jobID, contenu string) error {
	job, err := s.jobImport("", jobID)
	if err != nil {
		return err
	}
	if job.Status != "Pending" {
		return ErrInvalidParam("User import job is not pending: " + job.Status)
	}
	if job.CSVEnc, err = s.Chiffreur.Chiffrer(s.Alea, contenu); err != nil {
		return err
	}
	return s.putObjet(kindJobImport, job.ID, job.PoolID, job)
}

func (s *Service) StopUserImportJob(poolID, jobID string) (*JobImport, error) {
	job, err := s.jobImport(poolID, jobID)
	if err != nil {
		return nil, err
	}
	if job.Status != "Pending" && job.Status != "InProgress" {
		return nil, ErrInvalidParam("User import job cannot be stopped in status " + job.Status)
	}
	job.Status = "Stopped"
	job.CompletionAt = s.Horloge.Maintenant()
	return job, s.putObjet(kindJobImport, job.ID, job.PoolID, job)
}

// StartUserImportJob traite le CSV de façon synchrone et locale : les
// utilisateurs importés sont en FORCE_CHANGE_PASSWORD avec invitation
// locale (mot de passe temporaire livré comme AdminCreateUser).
func (s *Service) StartUserImportJob(poolID, jobID string) (*JobImport, error) {
	job, err := s.jobImport(poolID, jobID)
	if err != nil {
		return nil, err
	}
	if job.Status != "Pending" {
		return nil, ErrInvalidParam("User import job cannot be started in status " + job.Status)
	}
	pool, err := s.poolOuErreur(job.PoolID)
	if err != nil {
		return nil, err
	}
	job.Status = "InProgress"
	_ = s.putObjet(kindJobImport, job.ID, job.PoolID, job)
	contenu := ""
	if job.CSVEnc != "" {
		if contenu, err = s.Chiffreur.Dechiffrer(job.CSVEnc); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(contenu) == "" {
		job.Status = "Failed"
		job.Erreurs = append(job.Erreurs, "aucun CSV déposé (CsvContent ou PUT sur l'URL pré-signée locale)")
		job.CompletionAt = s.Horloge.Maintenant()
		return job, s.putObjet(kindJobImport, job.ID, job.PoolID, job)
	}
	lecteur := csv.NewReader(strings.NewReader(contenu))
	lecteur.FieldsPerRecord = -1
	lecteur.TrimLeadingSpace = true
	lignes, err := lecteur.ReadAll()
	if err != nil || len(lignes) < 1 {
		job.Status = "Failed"
		job.Erreurs = append(job.Erreurs, fmt.Sprintf("CSV illisible : %v", err))
		job.CompletionAt = s.Horloge.Maintenant()
		return job, s.putObjet(kindJobImport, job.ID, job.PoolID, job)
	}
	entetes := lignes[0]
	for i, ligne := range lignes[1:] {
		numero := i + 2
		valeurs := map[string]string{}
		for j, entete := range entetes {
			if j < len(ligne) {
				valeurs[strings.TrimSpace(entete)] = strings.TrimSpace(ligne[j])
			}
		}
		username := valeurs["cognito:username"]
		if username == "" {
			// Repli email seulement si la colonne username est absente.
			aColonneUsername := false
			for _, entete := range entetes {
				if strings.TrimSpace(entete) == "cognito:username" {
					aColonneUsername = true
				}
			}
			if !aColonneUsername {
				username = valeurs["email"]
			}
		}
		if username == "" {
			job.Failed++
			job.Erreurs = append(job.Erreurs, fmt.Sprintf("ligne %d : cognito:username manquant", numero))
			continue
		}
		attributs := map[string]string{}
		for cle, valeur := range valeurs {
			if valeur == "" || strings.HasPrefix(cle, "cognito:") {
				continue
			}
			attributs[cle] = valeur
		}
		if err := ValiderAttributs(pool, attributs, nil); err != nil {
			job.Failed++
			job.Erreurs = append(job.Erreurs, fmt.Sprintf("ligne %d : %s", numero, err.(*Erreur).Message))
			continue
		}
		_, err := s.AdminCreateUser(job.PoolID, OptionsAdminCreateUser{
			Username:          username,
			TemporaryPassword: valeurs["cognito:temporary_password"],
			Attributes:        attributs,
		})
		if err != nil {
			if e, ok := err.(*Erreur); ok && e.Type == "UsernameExistsException" {
				job.Skipped++
				job.Erreurs = append(job.Erreurs, fmt.Sprintf("ligne %d : utilisateur déjà existant, ignoré", numero))
			} else {
				job.Failed++
				job.Erreurs = append(job.Erreurs, fmt.Sprintf("ligne %d : %s", numero, err.Error()))
			}
			continue
		}
		job.Imported++
	}
	job.Status = "Succeeded"
	if job.Imported == 0 && job.Failed > 0 {
		job.Status = "Failed"
	}
	job.CompletionAt = s.Horloge.Maintenant()
	job.CSVEnc = "" // le CSV n'est pas conservé après traitement
	return job, s.putObjet(kindJobImport, job.ID, job.PoolID, job)
}

// ReprendreJobsImport : après redémarrage, un job resté InProgress repasse
// Pending (reprenable) au lieu de rester bloqué.
func (s *Service) ReprendreJobsImport() error {
	jobs, err := listObjets[JobImport](s, kindJobImport, "")
	if err != nil {
		return err
	}
	for _, job := range jobs {
		if job.Status == "InProgress" {
			job.Status = "Pending"
			_ = s.putObjet(kindJobImport, job.ID, job.PoolID, job)
		}
	}
	return nil
}

// supprimerObjetsPool efface les objets génériques d'un pool (cascade).
func (s *Service) supprimerObjetsPool(kind, poolID string) {
	switch kind {
	case kindAppareil:
		if liste, err := listObjets[Appareil](s, kind, poolID); err == nil {
			for _, a := range liste {
				_ = s.Stockage.DeleteObjet(kind, a.Sub+"|"+a.DeviceKey)
			}
		}
	case kindJobImport:
		if liste, err := listObjets[JobImport](s, kind, poolID); err == nil {
			for _, j := range liste {
				_ = s.Stockage.DeleteObjet(kind, j.ID)
			}
		}
	case kindDomaine:
		if liste, err := listObjets[Domaine](s, kind, poolID); err == nil {
			for _, d := range liste {
				_ = s.Stockage.DeleteObjet(kind, d.Domain)
			}
		}
	case kindResourceServer:
		if liste, err := listObjets[ResourceServer](s, kind, poolID); err == nil {
			for _, rs := range liste {
				_ = s.Stockage.DeleteObjet(kind, poolID+"|"+rs.Identifier)
			}
		}
	case kindIdP:
		if liste, err := listObjets[IdentityProvider](s, kind, poolID); err == nil {
			for _, idp := range liste {
				_ = s.Stockage.DeleteObjet(kind, poolID+"|"+idp.Name)
			}
		}
	}
}
