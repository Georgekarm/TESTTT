import { api } from "./api";
import type { AuthUser } from "./types";

function base64UrlToUint8Array(base64url: string): Uint8Array<ArrayBuffer> {
  const normalized = base64url.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  const raw = atob(normalized + pad);
  const buffer = new ArrayBuffer(raw.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < raw.length; i++) {
    bytes[i] = raw.charCodeAt(i);
  }
  return bytes;
}

function arrayBufferToBase64Url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.PublicKeyCredential !== "undefined" &&
    typeof navigator !== "undefined" &&
    typeof navigator.credentials !== "undefined"
  );
}

/**
 * Registers a real W3C WebAuthn Passkey (Windows Hello / TouchID / YubiKey)
 * against Sanad's server-issued challenge and persists the credential on the server.
 */
export async function registerBrowserPasskey(label?: string): Promise<{
  credential: { id: string; credentialId: string; label: string; createdAtUtc: string };
  user: AuthUser;
}> {
  if (!isWebAuthnSupported()) {
    throw new Error("المتصفح الحالي لا يدعم WebAuthn Passkeys.");
  }

  const options = await api.getWebAuthnRegisterOptions();

  const publicKey: PublicKeyCredentialCreationOptions = {
    challenge: base64UrlToUint8Array(options.challenge),
    rp: {
      name: options.rp.name,
      id: window.location.hostname || options.rp.id,
    },
    user: {
      id: base64UrlToUint8Array(options.user.id),
      name: options.user.name,
      displayName: options.user.displayName,
    },
    pubKeyCredParams: options.pubKeyCredParams.map((p) => ({
      type: "public-key",
      alg: p.alg,
    })),
    authenticatorSelection: {
      residentKey: options.authenticatorSelection.residentKey,
      userVerification: options.authenticatorSelection.userVerification,
    },
    timeout: options.timeout,
    attestation: options.attestation,
    excludeCredentials: options.excludeCredentials.map((c) => ({
      id: base64UrlToUint8Array(c.id),
      type: "public-key",
    })),
  };

  const created = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
  if (!created) {
    throw new Error("تم إلغاء عملية تسجيل مفتاح المرور (Passkey).");
  }

  const attestation = created.response as AuthenticatorAttestationResponse;
  const credentialId = arrayBufferToBase64Url(created.rawId);
  const clientDataJSON = arrayBufferToBase64Url(attestation.clientDataJSON);

  let publicKeySpki: string | null = null;
  if (typeof attestation.getPublicKey === "function") {
    const spkiBuf = attestation.getPublicKey();
    if (spkiBuf) {
      publicKeySpki = arrayBufferToBase64Url(spkiBuf);
    }
  }

  return api.verifyWebAuthnRegister({
    credentialId,
    clientDataJSON,
    publicKeySpki,
    label: label || "Windows Hello / Device Passkey",
  });
}

/**
 * Prompts the browser's native WebAuthn authenticator (Windows Hello / TouchID / Security Key)
 * to sign a server-issued single-use challenge bound to an approval action.
 */
export async function signWithBrowserPasskey(approvalId: string): Promise<{
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
}> {
  if (!isWebAuthnSupported()) {
    throw new Error("المتصفح الحالي لا يدعم التوقيع عبر WebAuthn Passkey.");
  }

  const options = await api.getWebAuthnAssertionOptions(approvalId);
  if (!options.allowCredentials || options.allowCredentials.length === 0) {
    throw new Error("لا يوجد مفتاح Passkey مسجّل لحسابك بعد. سجّل مفتاحك أولاً من صفحة «تأمين الحساب (2FA)».");
  }

  const publicKey: PublicKeyCredentialRequestOptions = {
    challenge: base64UrlToUint8Array(options.challenge),
    rpId: window.location.hostname || options.rpId,
    timeout: options.timeout,
    userVerification: options.userVerification,
    allowCredentials: options.allowCredentials.map((c) => ({
      id: base64UrlToUint8Array(c.id),
      type: "public-key",
    })),
  };

  const assertion = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
  if (!assertion) {
    throw new Error("تم إلغاء التوقيع ببصمة الجهاز.");
  }

  const response = assertion.response as AuthenticatorAssertionResponse;
  return {
    credentialId: arrayBufferToBase64Url(assertion.rawId),
    clientDataJSON: arrayBufferToBase64Url(response.clientDataJSON),
    authenticatorData: arrayBufferToBase64Url(response.authenticatorData),
    signature: arrayBufferToBase64Url(response.signature),
  };
}
