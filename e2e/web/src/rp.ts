// Client for the anycms-user relying-party server plus the browser WebAuthn
// calls. Binary fields travel as unpadded base64url strings, while
// `navigator.credentials.*` needs ArrayBuffers.
//
// Every page action produces an `Outcome`. Besides logging it on the page, the
// app publishes the latest one on `window.__rp.last`, which is what the
// end-to-end test waits for and asserts on.

export type ApiResult<T> = { success: boolean; message?: string; data?: T };

export interface Session {
  user_id: string;
  username: string;
  token: string;
}

export interface Factor {
  id: string;
  factor_type: string;
  name: string | null;
  status: string;
  created_time: number;
}

/** The `publicKey` member of the options objects returned by the server. */
export interface PublicKeyOptions {
  rp?: { id: string; name: string };
  user?: { id: string; name: string; displayName: string };
  challenge: string;
  timeout?: number;
  rpId?: string;
  allowCredentials?: { type: string; id: string; transports?: string[] }[];
  excludeCredentials?: { type: string; id: string; transports?: string[] }[];
  pubKeyCredParams?: { type: string; alg: number }[];
  authenticatorSelection?: Record<string, unknown>;
  attestation?: string;
  userVerification?: string;
  extensions?: Record<string, unknown>;
}

export type EnrollKind = 'passkey' | 'security_key' | 'discoverable';

/** Result of one page action. */
export interface Outcome {
  op: string;
  ok: boolean;
  /** Small, stable facts for assertions. */
  summary: Record<string, unknown>;
  /** The API responses (or error text) behind it, for the page log. */
  detail: unknown;
}

interface LoginResponse extends Partial<Session> {
  mfa_required?: boolean;
  mfa_challenge_id?: string;
  mfa_factor_types?: string[];
  mfa_challenge_data?: { publicKey: PublicKeyOptions } | null;
}

interface ChallengeResponse {
  challenge_id: string;
  challenge_type?: string;
  challenge_data: { publicKey: PublicKeyOptions } | null;
}

interface EnrollmentResponse {
  factor_id: string;
  factor_type: string;
  display_data: { publicKey: PublicKeyOptions };
}

const TOKEN_HEADER = 'anycms-token';

let token = '';

export function getSession(): Session | null {
  return token ? { user_id: '', username, token } : null;
}

let username = '';

function b64urlToBuf(s: string): ArrayBuffer {
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

function bufToB64url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function api<T = unknown>(path: string, body?: unknown, method = 'POST'): Promise<ApiResult<T>> {
  const init: RequestInit = {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { [TOKEN_HEADER]: token } : {}) },
  };
  if (method !== 'GET') init.body = JSON.stringify(body ?? {});
  return (await fetch(path, init)).json() as Promise<ApiResult<T>>;
}

/** Flags byte (offset 32) of an authenticatorData: UP=0x01, UV=0x04, AT=0x40. */
function flagsOf(authenticatorData: ArrayBuffer): number {
  return new Uint8Array(authenticatorData)[32] ?? 0;
}

function failure(op: string, stage: string, message: unknown, detail?: unknown): Outcome {
  return { op, ok: false, summary: { stage, message: String(message) }, detail };
}

/** `navigator.credentials.create()`; a browser refusal becomes an Outcome. */
async function createCredential(publicKey: PublicKeyOptions): Promise<
  | { ok: true; credential: Record<string, unknown>; attachment: string | null; transports: string[]; flags: number }
  | { ok: false; error: string; message: string }
> {
  try {
    const pk = structuredClone(publicKey);
    pk.challenge = b64urlToBuf(pk.challenge) as unknown as string;
    if (pk.user) pk.user.id = b64urlToBuf(pk.user.id) as unknown as string;
    pk.excludeCredentials = (pk.excludeCredentials ?? []).map((c) => ({ ...c, id: b64urlToBuf(c.id) as unknown as string }));
    const cred = (await navigator.credentials.create({
      publicKey: pk as unknown as PublicKeyCredentialCreationOptions,
    })) as PublicKeyCredential;
    const response = cred.response as AuthenticatorAttestationResponse;
    return {
      ok: true,
      credential: {
        id: cred.id,
        rawId: bufToB64url(cred.rawId),
        type: cred.type,
        clientExtensionResults: cred.getClientExtensionResults(),
        response: {
          attestationObject: bufToB64url(response.attestationObject),
          clientDataJSON: bufToB64url(response.clientDataJSON),
          transports: response.getTransports ? response.getTransports() : ['internal'],
        },
      },
      attachment: cred.authenticatorAttachment,
      transports: response.getTransports ? response.getTransports() : [],
      flags: flagsOf(response.getAuthenticatorData()),
    };
  } catch (e) {
    const err = e as DOMException;
    return { ok: false, error: err?.name ?? 'Error', message: err?.message ?? String(e) };
  }
}

/** `navigator.credentials.get()`; a browser refusal becomes an Outcome. */
async function getAssertion(publicKey: PublicKeyOptions): Promise<
  | { ok: true; assertion: Record<string, unknown>; flags: number; userHandle: string | null }
  | { ok: false; error: string; message: string }
> {
  try {
    const pk = structuredClone(publicKey);
    pk.challenge = b64urlToBuf(pk.challenge) as unknown as string;
    pk.allowCredentials = (pk.allowCredentials ?? []).map((c) => ({ ...c, id: b64urlToBuf(c.id) as unknown as string }));
    const cred = (await navigator.credentials.get({
      publicKey: pk as unknown as PublicKeyCredentialRequestOptions,
    })) as PublicKeyCredential;
    const response = cred.response as AuthenticatorAssertionResponse;
    const userHandle = response.userHandle ? bufToB64url(response.userHandle) : null;
    return {
      ok: true,
      assertion: {
        id: cred.id,
        rawId: bufToB64url(cred.rawId),
        type: cred.type,
        clientExtensionResults: cred.getClientExtensionResults(),
        response: {
          clientDataJSON: bufToB64url(response.clientDataJSON),
          authenticatorData: bufToB64url(response.authenticatorData),
          signature: bufToB64url(response.signature),
          userHandle,
        },
      },
      flags: flagsOf(response.authenticatorData),
      userHandle,
    };
  } catch (e) {
    const err = e as DOMException;
    return { ok: false, error: err?.name ?? 'Error', message: err?.message ?? String(e) };
  }
}

export const flows = {
  /** Password login; when MFA is required the second factor is the security key. */
  async passwordLogin(name: string, password: string): Promise<Outcome> {
    const op = 'password-login';
    const r1 = await api<LoginResponse>('/user/login', { username: name, password });
    if (!r1.success || !r1.data) return failure(op, 'login', r1.message ?? 'no data', r1);
    const first = r1.data;
    if (!first.mfa_required) {
      username = name;
      token = String(first.token);
      return { op, ok: true, summary: { mfa_required: false, username: first.username }, detail: r1 };
    }
    const options = first.mfa_challenge_data?.publicKey;
    if (!options) {
      return failure(op, 'mfa', `the challenge is not WebAuthn but ${JSON.stringify(first.mfa_factor_types)}`, r1);
    }
    const got = await getAssertion(options);
    if (!got.ok) return failure(op, 'get', `${got.error}: ${got.message}`, got);
    const r2 = await api<LoginResponse>('/user/login/mfa', { challenge_id: first.mfa_challenge_id, assertion: got.assertion });
    if (!r2.success || !r2.data?.token) return failure(op, 'mfa', r2.message ?? 'no token', { r1, r2 });
    username = name;
    token = String(r2.data.token);
    return {
      op,
      ok: true,
      summary: {
        mfa_required: true,
        username: r2.data.username,
        userVerification: options.userVerification,
        allowCredentials: options.allowCredentials?.length ?? 0,
        flags: got.flags,
      },
      detail: { r1, r2 },
    };
  },

  /** Bind a passkey / security key / discoverable passkey to the signed-in user. */
  async enroll(kind: EnrollKind, name: string): Promise<Outcome> {
    const op = `enroll:${kind}`;
    const body: Record<string, unknown> = { factor_type: 'webauthn', name };
    if (kind === 'security_key') body.authenticator = 'security_key';
    if (kind === 'discoverable') body.discoverable = true;
    const r1 = await api<EnrollmentResponse>('/mfa/enroll', body);
    if (!r1.success || !r1.data) return failure(op, 'options', r1.message ?? 'no data', r1);
    const options = r1.data.display_data.publicKey;
    const requested = {
      authenticatorSelection: options.authenticatorSelection ?? null,
      excludeCredentials: options.excludeCredentials?.length ?? 0,
    };
    const created = await createCredential(options);
    if (!created.ok) {
      return {
        op,
        ok: false,
        // `stage: create` means the browser (and with it the authenticator)
        // refused; the RP never saw a credential.
        summary: { stage: 'create', message: `${created.error}: ${created.message}`, ...requested },
        detail: { r1, browser: created },
      };
    }
    const r2 = await api<boolean>('/mfa/confirm-enrollment', { factor_id: r1.data.factor_id, credential: created.credential });
    return {
      op,
      ok: r2.success === true && r2.data === true,
      summary: {
        stage: 'confirm',
        factor_id: r1.data.factor_id,
        message: r2.success ? undefined : r2.message,
        ...requested,
        attachment: created.attachment,
        transports: created.transports,
        flags: created.flags,
      },
      detail: { r1, r2, browser: created },
    };
  },

  async listFactors(): Promise<Outcome> {
    const op = 'list-factors';
    const r = await api<Factor[]>('/mfa/factors', undefined, 'GET');
    return {
      op,
      ok: r.success === true,
      summary: { factors: r.data ?? [] },
      detail: r,
    };
  },

  async unenrollFirst(): Promise<Outcome> {
    const op = 'unenroll';
    const listed = await api<Factor[]>('/mfa/factors', undefined, 'GET');
    const factor = listed.data?.find((f) => f.factor_type === 'webauthn');
    if (!listed.success || !factor) return failure(op, 'factors', listed.message ?? 'no webauthn factor', listed);
    const r = await api('/mfa/unenroll', { factor_id: factor.id });
    return { op, ok: r.success === true, summary: { factor_id: factor.id, message: r.message }, detail: r };
  },

  /** Passkey sign-in with the username (allowCredentials is non-empty). */
  async passkeyLogin(name: string): Promise<Outcome> {
    const op = 'passkey-login';
    token = '';
    const r1 = await api<ChallengeResponse>('/user/login/webauthn/options', { username: name });
    if (!r1.success || !r1.data) return failure(op, 'options', r1.message ?? 'no data', r1);
    const options = r1.data.challenge_data?.publicKey;
    if (!options) return failure(op, 'options', 'missing challenge_data', r1);
    const got = await getAssertion(options);
    if (!got.ok) return failure(op, 'get', `${got.error}: ${got.message}`, got);
    const r2 = await api<LoginResponse>('/user/login/webauthn/verify', { challenge_id: r1.data.challenge_id, assertion: got.assertion });
    if (!r2.success || !r2.data?.token) return failure(op, 'verify', r2.message ?? 'no token', { r1, r2 });
    username = r2.data.username ?? name;
    token = String(r2.data.token);
    return {
      op,
      ok: true,
      summary: {
        username: username,
        userVerification: options.userVerification,
        allowCredentials: options.allowCredentials?.length ?? 0,
        flags: got.flags,
      },
      detail: { r1, r2 },
    };
  },

  /** Sign-in without a username: the browser lists the site's discoverable passkeys. */
  async discoverableLogin(): Promise<Outcome> {
    const op = 'discoverable-login';
    token = '';
    const r1 = await api<ChallengeResponse>('/user/login/webauthn/discoverable/options', {});
    if (!r1.success || !r1.data) return failure(op, 'options', r1.message ?? 'no data', r1);
    const options = r1.data.challenge_data?.publicKey;
    if (!options) return failure(op, 'options', 'missing challenge_data', r1);
    const got = await getAssertion(options);
    if (!got.ok) return failure(op, 'get', `${got.error}: ${got.message}`, got);
    const r2 = await api<LoginResponse>('/user/login/webauthn/discoverable/verify', {
      challenge_id: r1.data.challenge_id,
      assertion: got.assertion,
    });
    if (!r2.success || !r2.data?.token) return failure(op, 'verify', r2.message ?? 'no token', { r1, r2 });
    username = r2.data.username ?? '';
    token = String(r2.data.token);
    return {
      op,
      ok: true,
      summary: { username, userVerification: options.userVerification, allowCredentials: 0, flags: got.flags, userHandle: got.userHandle },
      detail: { r1, r2 },
    };
  },

  async me(): Promise<Outcome> {
    const op = 'me';
    const r = await api<{ username: string }>('/user/me', undefined, 'GET');
    return { op, ok: r.success === true, summary: { username: r.data?.username, message: r.message }, detail: r };
  },

  async logout(): Promise<Outcome> {
    const op = 'logout';
    const r = token ? await api('/user/logout') : { success: true };
    token = '';
    return { op, ok: true, summary: { signedOut: Boolean(r.success) }, detail: r };
  },
};
