// Passes passkey requests from the page (webauthn.js) to the extension, and the answers back.
"use strict";
addEventListener("message", async (event) => {
  if (event.source !== window || event.data?.pmPasskey !== "request") return;
  const { token, action, request } = event.data;
  let reply;
  try {
    reply = await chrome.runtime.sendMessage({ action, request });
  } catch {
    reply = { error: "fallback" }; // the extension was updated or turned off
  }
  postMessage({ pmPasskey: "reply", token, reply }, location.origin);
});
