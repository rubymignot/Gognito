package protocole

// Opérations phase 4 — extensions : liaison fédérée, identity pools
// (protocole cognito-identity sur le même port), WebAuthn, facteurs.

import (
	"encoding/json"
	"time"

	"github.com/nicolachoquet06250/Gognito/internal/domaine"
)

var operationsPhase4 = map[string]bool{
	"AdminLinkProviderForUser": true, "AdminDisableProviderForUser": true,
	"StartWebAuthnRegistration": true, "CompleteWebAuthnRegistration": true,
	"ListWebAuthnCredentials": true, "DeleteWebAuthnCredential": true,
	"GetUserAuthFactors": true, "SetUserAuthFactorPreference": true,
	// Identity Pools (AWSCognitoIdentityService.*)
	"CreateIdentityPool": true, "DescribeIdentityPool": true,
	"ListIdentityPools": true, "UpdateIdentityPool": true,
	"DeleteIdentityPool": true, "SetIdentityPoolRoles": true,
	"GetIdentityPoolRoles": true, "GetId": true, "GetOpenIdToken": true,
	"GetCredentialsForIdentity": true,
}

func fournisseursDe(req map[string]any) []domaine.FournisseurIdentityPool {
	var out []domaine.FournisseurIdentityPool
	liste, _ := req["CognitoIdentityProviders"].([]any)
	for _, item := range liste {
		m, _ := item.(map[string]any)
		if m == nil {
			continue
		}
		out = append(out, domaine.FournisseurIdentityPool{
			ProviderName: chaine(m, "ProviderName"), ClientID: chaine(m, "ClientId")})
	}
	return out
}

func reponseIdentityPool(ip *domaine.IdentityPool) map[string]any {
	fournisseurs := []map[string]any{}
	for _, p := range ip.Providers {
		fournisseurs = append(fournisseurs, map[string]any{
			"ProviderName": p.ProviderName, "ClientId": p.ClientID,
			"ServerSideTokenCheck": false})
	}
	return map[string]any{
		"IdentityPoolId": ip.ID, "IdentityPoolName": ip.Name,
		"AllowUnauthenticatedIdentities": ip.AllowUnauthenticated,
		"CognitoIdentityProviders":       fournisseurs,
	}
}

func reglesDe(req map[string]any) []domaine.RegleRole {
	// Format local simplifié : RoleRules [{Claim, Value, Role}] ou
	// RoleMappings AWS {provider: {RulesConfiguration: {Rules: [...]}}}.
	var out []domaine.RegleRole
	if liste, ok := req["RoleRules"].([]any); ok {
		for _, item := range liste {
			m, _ := item.(map[string]any)
			if m != nil {
				out = append(out, domaine.RegleRole{
					Claim: chaine(m, "Claim"), Value: chaine(m, "Value"), Role: chaine(m, "Role")})
			}
		}
		return out
	}
	if mappings, ok := req["RoleMappings"].(map[string]any); ok {
		for _, v := range mappings {
			m, _ := v.(map[string]any)
			config, _ := m["RulesConfiguration"].(map[string]any)
			regles, _ := config["Rules"].([]any)
			for _, item := range regles {
				r, _ := item.(map[string]any)
				if r != nil {
					out = append(out, domaine.RegleRole{
						Claim: chaine(r, "Claim"), Value: chaine(r, "Value"), Role: chaine(r, "RoleARN")})
				}
			}
		}
	}
	return out
}

func (s *Serveur) executerPhase4(operation string, req map[string]any) (map[string]any, error) {
	svc := s.Service
	poolID := chaine(req, "UserPoolId")
	switch operation {
	case "AdminLinkProviderForUser":
		source, _ := req["SourceUser"].(map[string]any)
		destination, _ := req["DestinationUser"].(map[string]any)
		err := svc.AdminLinkProviderForUser(poolID,
			chaine(destination, "ProviderAttributeValue"),
			chaine(source, "ProviderName"), chaine(source, "ProviderAttributeValue"))
		return map[string]any{}, err
	case "AdminDisableProviderForUser":
		user, _ := req["User"].(map[string]any)
		if externe := chaine(user, "ProviderName"); externe != "" && externe != "Cognito" {
			// Format AWS : User est l'identité externe à délier.
			return map[string]any{}, svc.DelierIdentite(poolID, externe, chaine(user, "ProviderAttributeValue"))
		}
		username := chaine(req, "Username")
		if username == "" {
			// Extension locale : User{ProviderName: Cognito, ProviderAttributeValue: username}
			// + l'identité à délier dans Provider/ProviderUserId.
			username = chaine(user, "ProviderAttributeValue")
		}
		provider := chaine(req, "ProviderName")
		providerUserID := chaine(req, "ProviderAttributeValue")
		if provider == "" || provider == "Cognito" {
			provider = chaine(req, "Provider")
			providerUserID = chaine(req, "ProviderUserId")
		}
		err := svc.AdminDisableProviderForUser(poolID, username, provider, providerUserID)
		return map[string]any{}, err
	case "StartWebAuthnRegistration":
		options, err := svc.StartWebAuthnRegistration(chaine(req, "AccessToken"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"CredentialCreationOptions": options}, nil
	case "CompleteWebAuthnRegistration":
		credential := chaine(req, "Credential")
		if credential == "" {
			if brut, err := json.Marshal(req["Credential"]); err == nil && string(brut) != "null" {
				credential = string(brut)
			}
		}
		cred, err := svc.CompleteWebAuthnRegistration(chaine(req, "AccessToken"), credential)
		if err != nil {
			return nil, err
		}
		return map[string]any{"CredentialId": cred.ID}, nil
	case "ListWebAuthnCredentials":
		u, err := svc.GetUser(chaine(req, "AccessToken"))
		if err != nil {
			return nil, err
		}
		creds, err := svc.ListWebAuthnCredentials(u)
		if err != nil {
			return nil, err
		}
		liste := []map[string]any{}
		for _, c := range creds {
			liste = append(liste, map[string]any{
				"CredentialId": c.ID, "FriendlyCredentialName": c.Name,
				"CreatedAt": epoch(c.CreatedAt), "SignCount": c.SignCount})
		}
		return map[string]any{"Credentials": liste}, nil
	case "DeleteWebAuthnCredential":
		err := svc.DeleteWebAuthnCredential(chaine(req, "AccessToken"), chaine(req, "CredentialId"))
		return map[string]any{}, err
	case "GetUserAuthFactors":
		u, facteurs, err := svc.GetUserAuthFactors(chaine(req, "AccessToken"))
		if err != nil {
			return nil, err
		}
		liste := []map[string]any{}
		for _, f := range facteurs {
			liste = append(liste, map[string]any{"FactorType": f})
		}
		reponse := map[string]any{"Factors": liste, "Username": u.Username}
		if u.FacteurPrefere != "" {
			reponse["PreferredFactor"] = u.FacteurPrefere
		}
		return reponse, nil
	case "SetUserAuthFactorPreference":
		// Extension locale documentée (pas d'équivalent AWS direct).
		err := svc.SetFacteurPrefere(chaine(req, "AccessToken"), chaine(req, "PreferredFactor"))
		return map[string]any{}, err
	case "CreateIdentityPool":
		ip, err := svc.CreateIdentityPool(chaine(req, "IdentityPoolName"),
			booleen(req, "AllowUnauthenticatedIdentities"), fournisseursDe(req))
		if err != nil {
			return nil, err
		}
		return reponseIdentityPool(ip), nil
	case "DescribeIdentityPool":
		ip, err := svc.DescribeIdentityPool(chaine(req, "IdentityPoolId"))
		if err != nil {
			return nil, err
		}
		return reponseIdentityPool(ip), nil
	case "ListIdentityPools":
		liste, suivant, err := svc.ListIdentityPools(nombre(req, "MaxResults"), chaine(req, "NextToken"))
		if err != nil {
			return nil, err
		}
		pools := []map[string]any{}
		for _, ip := range liste {
			pools = append(pools, map[string]any{
				"IdentityPoolId": ip.ID, "IdentityPoolName": ip.Name})
		}
		reponse := map[string]any{"IdentityPools": pools}
		if suivant != "" {
			reponse["NextToken"] = suivant
		}
		return reponse, nil
	case "UpdateIdentityPool":
		var allow *bool
		if v, ok := req["AllowUnauthenticatedIdentities"].(bool); ok {
			allow = &v
		}
		ip, err := svc.UpdateIdentityPool(chaine(req, "IdentityPoolId"),
			chaine(req, "IdentityPoolName"), allow, fournisseursDe(req))
		if err != nil {
			return nil, err
		}
		return reponseIdentityPool(ip), nil
	case "DeleteIdentityPool":
		return map[string]any{}, svc.DeleteIdentityPool(chaine(req, "IdentityPoolId"))
	case "SetIdentityPoolRoles":
		roles := paramsString(req, "Roles")
		ip, err := svc.SetIdentityPoolRoles(chaine(req, "IdentityPoolId"),
			roles["authenticated"], roles["unauthenticated"], reglesDe(req))
		if err != nil {
			return nil, err
		}
		return reponseRoles(ip), nil
	case "GetIdentityPoolRoles":
		ip, err := svc.DescribeIdentityPool(chaine(req, "IdentityPoolId"))
		if err != nil {
			return nil, err
		}
		return reponseRoles(ip), nil
	case "GetId":
		idn, err := svc.GetId(chaine(req, "IdentityPoolId"), paramsString(req, "Logins"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"IdentityId": idn.ID}, nil
	case "GetOpenIdToken":
		token, idn, err := svc.GetOpenIdToken(chaine(req, "IdentityId"), paramsString(req, "Logins"))
		if err != nil {
			return nil, err
		}
		return map[string]any{"IdentityId": idn.ID, "Token": token}, nil
	case "GetCredentialsForIdentity":
		creds, idn, err := svc.GetCredentialsForIdentity(chaine(req, "IdentityId"),
			paramsString(req, "Logins"), chaine(req, "CustomRoleArn"))
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"IdentityId": idn.ID,
			"Credentials": map[string]any{
				"AccessKeyId": creds.AccessKeyID, "SecretKey": creds.SecretKey,
				"SessionToken": creds.SessionToken,
				"Expiration":   float64(creds.Expiration.Unix()),
			},
			// Extension locale : rôle résolu, inspectable en test.
			"RoleArn": creds.Role,
		}, nil
	}
	return nil, domaine.Err("UnknownOperationException", "Opération "+operation+" non implémentée")
}

func reponseRoles(ip *domaine.IdentityPool) map[string]any {
	regles := []map[string]any{}
	for _, r := range ip.RoleRules {
		regles = append(regles, map[string]any{
			"Claim": r.Claim, "Value": r.Value, "Role": r.Role})
	}
	return map[string]any{
		"IdentityPoolId": ip.ID,
		"Roles": map[string]string{
			"authenticated": ip.AuthenticatedRole, "unauthenticated": ip.UnauthenticatedRole},
		"RoleRules": regles,
	}
}

var _ = time.Now
