// Conformité externe — aws-amplify v6 (Auth / Cognito)
//
// Parcours réel en Node contre Gognito, pool/client créés par le test via
// l'API Admin (client public sans secret, comme l'exige Amplify) :
//   signUp -> code via /_dev/codes -> confirmSignUp
//   signIn (SRP, flux par défaut d'Amplify) -> fetchAuthSession
//   setUpTOTP -> verifyTOTPSetup -> updateMFAPreference
//   signOut -> signIn -> challenge TOTP -> confirmSignIn
//
// Seule adaptation locale : `userPoolEndpoint` dans la config Amplify
// (prévu par Amplify pour les endpoints custom) pointe sur Gognito.
// Le serveur doit être lancé avec COGNITO_LOCAL_DEV_CODES=on.
// Variables : GOGNITO_ENDPOINT (défaut http://127.0.0.1:9229)
import { createHmac } from 'node:crypto';
import { Amplify } from 'aws-amplify';
import {
  confirmSignIn,
  confirmSignUp,
  fetchAuthSession,
  fetchUserAttributes,
  setUpTOTP,
  signIn,
  signOut,
  signUp,
  updateMFAPreference,
  verifyTOTPSetup,
} from 'aws-amplify/auth';

const endpoint = (process.env.GOGNITO_ENDPOINT ?? 'http://127.0.0.1:9229').replace(/\/$/, '');
const suffixe = Date.now().toString(36);
const email = `amplify-${suffixe}@exemple.fr`;
const motDePasse = 'Conformite!2026';

function assert(condition, message) {
  if (!condition) throw new Error(`ASSERTION ÉCHOUÉE : ${message}`);
  console.log(`  ok - ${message}`);
}

async function appelAdmin(operation, corps) {
  const reponse = await fetch(`${endpoint}/`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-amz-json-1.1',
      'X-Amz-Target': `AWSCognitoIdentityProviderService.${operation}`,
    },
    body: JSON.stringify(corps),
  });
  const json = await reponse.json().catch(() => ({}));
  if (!reponse.ok) throw new Error(`${operation} -> HTTP ${reponse.status} ${JSON.stringify(json)}`);
  return json;
}

async function codeConfirmation(username) {
  for (let i = 0; i < 20; i++) {
    const reponse = await fetch(
      `${endpoint}/_dev/codes?username=${encodeURIComponent(username)}`,
    );
    if (!reponse.ok) {
      throw new Error(
        `GET /_dev/codes -> HTTP ${reponse.status} (serveur lancé sans COGNITO_LOCAL_DEV_CODES=on ?)`,
      );
    }
    const { codes } = await reponse.json();
    const trouve = codes.find((c) => c.type === 'confirmation' && c.code);
    if (trouve) return trouve.code;
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`aucun code de confirmation pour ${username}`);
}

// TOTP RFC 6238 (SHA-1, 30 s, 6 chiffres) à partir du secret base32 Amplify.
function codeTOTP(secretBase32, quand = Date.now()) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let valeur = 0;
  const octets = [];
  for (const c of secretBase32.replace(/=+$/, '').toUpperCase()) {
    valeur = (valeur << 5) | alphabet.indexOf(c);
    bits += 5;
    if (bits >= 8) {
      octets.push((valeur >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  const compteur = Buffer.alloc(8);
  compteur.writeBigUInt64BE(BigInt(Math.floor(quand / 30000)));
  const hmac = createHmac('sha1', Buffer.from(octets)).update(compteur).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binaire =
    ((hmac[offset] & 0x7f) << 24) |
    (hmac[offset + 1] << 16) |
    (hmac[offset + 2] << 8) |
    hmac[offset + 3];
  return String(binaire % 1_000_000).padStart(6, '0');
}

// --- Provisioning (API Admin brute, hors Amplify) ---
console.log(`[amplify] endpoint=${endpoint} user=${email}`);
// Les suffixes d'ID de pool sont alphanumériques comme chez AWS
// (corrigé en phase 5 : un '_' dans le suffixe cassait SRP/Amplify).
const pool = await appelAdmin('CreateUserPool', {
  PoolName: `conformance-amplify-${suffixe}`,
  Policies: {
    PasswordPolicy: {
      MinimumLength: 8,
      RequireUppercase: true,
      RequireLowercase: true,
      RequireNumbers: true,
    },
  },
  AutoVerifiedAttributes: ['email'],
  UsernameAttributes: ['email'],
  MfaConfiguration: 'OPTIONAL',
});
const userPoolId = pool.UserPool.Id;
assert(/^[A-Za-z0-9]+$/.test(userPoolId.split('_').slice(1).join('_')),
  `suffixe de pool alphanumérique (${userPoolId})`);
const appClient = await appelAdmin('CreateUserPoolClient', {
  UserPoolId: userPoolId,
  ClientName: 'conformance-amplify',
  GenerateSecret: false,
  ExplicitAuthFlows: ['ALLOW_USER_SRP_AUTH', 'ALLOW_REFRESH_TOKEN_AUTH'],
});
const userPoolClientId = appClient.UserPoolClient.ClientId;
console.log(`  ok - pool=${userPoolId} client=${userPoolClientId} (public, SRP)`);

Amplify.configure({
  Auth: {
    Cognito: {
      userPoolId,
      userPoolClientId,
      userPoolEndpoint: endpoint,
      loginWith: { email: true },
    },
  },
});

// --- signUp / confirmSignUp ---
const inscription = await signUp({
  username: email,
  password: motDePasse,
  options: { userAttributes: { email } },
});
assert(
  inscription.nextStep.signUpStep === 'CONFIRM_SIGN_UP',
  `signUp -> nextStep=${inscription.nextStep.signUpStep}`,
);
const code = await codeConfirmation(email);
const confirmation = await confirmSignUp({ username: email, confirmationCode: code });
assert(confirmation.isSignUpComplete, 'confirmSignUp (code /_dev/codes) complet');

// --- signIn SRP + session ---
const connexion = await signIn({ username: email, password: motDePasse });
assert(connexion.isSignedIn, `signIn SRP -> isSignedIn (nextStep=${connexion.nextStep.signInStep})`);
const session = await fetchAuthSession();
assert(session.tokens?.idToken && session.tokens?.accessToken, 'fetchAuthSession : id+access tokens');
assert(session.userSub, `fetchAuthSession userSub=${session.userSub}`);
const attributs = await fetchUserAttributes();
assert(attributs.email === email, `fetchUserAttributes email=${attributs.email}`);

// --- MFA TOTP : enrôlement puis challenge au login suivant ---
const setup = await setUpTOTP();
const secret = setup.sharedSecret;
assert(secret, 'setUpTOTP : secret partagé reçu');
await verifyTOTPSetup({ code: codeTOTP(secret) });
console.log('  ok - verifyTOTPSetup accepté');
await updateMFAPreference({ totp: 'PREFERRED' });
console.log('  ok - updateMFAPreference totp=PREFERRED');

await signOut();
const reconnexion = await signIn({ username: email, password: motDePasse });
assert(
  reconnexion.nextStep.signInStep === 'CONFIRM_SIGN_IN_WITH_TOTP_CODE',
  `signIn avec MFA -> nextStep=${reconnexion.nextStep.signInStep}`,
);
// Un code ne sert qu'une fois, comme chez AWS : celui de l'enrôlement a servi, voici le suivant.
const defi = await confirmSignIn({ challengeResponse: codeTOTP(secret, Date.now() + 30_000) });
assert(defi.isSignedIn, 'confirmSignIn TOTP -> isSignedIn');
const session2 = await fetchAuthSession();
assert(session2.tokens?.accessToken, 'session après MFA : access token présent');

console.log('[amplify] SUCCÈS : signUp/confirm/signIn SRP/session + MFA TOTP de bout en bout');
