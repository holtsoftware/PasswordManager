// Offers the app's passkeys to pages, by standing in front of the browser's own passkey functions.
// Runs in the page itself, so nothing here is trusted: the extension and app check every request.
"use strict";
(() => {
  if (!window.PublicKeyCredential || !window.CredentialsContainer || window.top !== window) return;
  const original = { create: CredentialsContainer.prototype.create, get: CredentialsContainer.prototype.get };

  const bytes = (source) => ArrayBuffer.isView(source) ? new Uint8Array(source.buffer, source.byteOffset, source.byteLength) : new Uint8Array(source);
  const encode = (source) => btoa(Array.from(bytes(source), (b) => String.fromCharCode(b)).join("")).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const decode = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)).buffer;

  function ask(action, request, signal) {
    return new Promise((resolve, reject) => {
      signal?.throwIfAborted();
      const token = crypto.randomUUID();
      const stop = () => { removeEventListener("message", onReply); signal?.removeEventListener("abort", onAbort); };
      const onAbort = () => { stop(); reject(signal.reason); };
      const onReply = (event) => {
        if (event.source !== window || event.data?.pmPasskey !== "reply" || event.data.token !== token) return;
        stop();
        resolve(event.data.reply);
      };
      addEventListener("message", onReply);
      signal?.addEventListener("abort", onAbort);
      postMessage({ pmPasskey: "request", token, action, request }, location.origin);
    });
  }

  const define = (object, values) => {
    for (const [name, value] of Object.entries(values)) Object.defineProperty(object, name, { value, enumerable: true });
    return object;
  };
  function credential(reply, response, json) {
    return define(Object.create(PublicKeyCredential.prototype), {
      id: reply.credentialId,
      rawId: decode(reply.credentialId),
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({ id: reply.credentialId, rawId: reply.credentialId, type: "public-key", authenticatorAttachment: "platform", clientExtensionResults: {}, response: json }),
    });
  }
  // True if the browser should handle it: nothing here fits, or the app isn't available.
  function useBrowser(reply) {
    if (!reply?.error) return false;
    if (reply.error === "denied") throw new DOMException("The request was denied.", "NotAllowedError");
    if (reply.error === "exists") throw new DOMException("A passkey for this account already exists.", "InvalidStateError");
    return true;
  }

  CredentialsContainer.prototype.create = async function create(options) {
    const o = options?.publicKey;
    if (!o || !o.challenge || !o.user) return original.create.apply(this, arguments);
    const reply = await ask("passkeyCreate", {
      rpId: o.rp?.id,
      rpName: o.rp?.name ?? "",
      challenge: encode(o.challenge),
      userId: encode(o.user.id),
      userName: o.user.name ?? "",
      displayName: o.user.displayName ?? "",
      algorithms: (o.pubKeyCredParams ?? []).map((p) => p.alg),
      credentials: (o.excludeCredentials ?? []).map((c) => encode(c.id)),
      userVerification: o.authenticatorSelection?.userVerification ?? "preferred",
    }, options.signal);
    if (useBrowser(reply)) return original.create.apply(this, arguments);
    const json = { clientDataJSON: reply.clientDataJSON, attestationObject: reply.attestationObject, authenticatorData: reply.authenticatorData, publicKey: reply.publicKey, publicKeyAlgorithm: -7, transports: ["internal"] };
    return credential(reply, define(Object.create(AuthenticatorAttestationResponse.prototype), {
      clientDataJSON: decode(reply.clientDataJSON),
      attestationObject: decode(reply.attestationObject),
      getAuthenticatorData: () => decode(reply.authenticatorData),
      getPublicKey: () => decode(reply.publicKey),
      getPublicKeyAlgorithm: () => -7,
      getTransports: () => ["internal"],
    }), json);
  };

  CredentialsContainer.prototype.get = async function get(options) {
    const o = options?.publicKey;
    // "conditional" waits quietly for the user to pick from a text field, which only the browser can do.
    if (!o || !o.challenge || options.mediation === "conditional") return original.get.apply(this, arguments);
    const reply = await ask("passkeyGet", {
      rpId: o.rpId,
      challenge: encode(o.challenge),
      credentials: (o.allowCredentials ?? []).map((c) => encode(c.id)),
      userVerification: o.userVerification ?? "preferred",
    }, options.signal);
    if (useBrowser(reply)) return original.get.apply(this, arguments);
    const json = { clientDataJSON: reply.clientDataJSON, authenticatorData: reply.authenticatorData, signature: reply.signature, userHandle: reply.userId };
    return credential(reply, define(Object.create(AuthenticatorAssertionResponse.prototype), {
      clientDataJSON: decode(reply.clientDataJSON),
      authenticatorData: decode(reply.authenticatorData),
      signature: decode(reply.signature),
      userHandle: decode(reply.userId),
    }), json);
  };
})();
