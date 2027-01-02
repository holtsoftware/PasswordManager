// Talks to the app through its native messaging host. Decides which site a request is for, from what the
// browser says and never from what a page says.
"use strict";

const HOST = "io.github.holtsoftware.passwordmanager";
let port = null;
let nextId = 1;
const waiting = new Map();

function send(message) {
  return new Promise((resolve) => {
    if (!port) {
      port = chrome.runtime.connectNative(HOST);
      port.onMessage.addListener((reply) => {
        waiting.get(reply.id)?.(reply);
        waiting.delete(reply.id);
      });
      port.onDisconnect.addListener(() => {
        void chrome.runtime.lastError;
        port = null;
        for (const done of waiting.values()) done({ error: "not_running" });
        waiting.clear();
      });
    }
    const id = nextId++;
    waiting.set(id, resolve);
    port.postMessage({ ...message, id });
  });
}

// Runs in the page. Checks the origin again, as the tab can have moved on meanwhile.
function fillPage(origin, login) {
  if (location.origin !== origin) return false;
  const visible = (e) => e.getClientRects().length > 0 && !e.disabled && !e.readOnly;
  const set = (e, value) => {
    e.focus();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(e, value);
    e.dispatchEvent(new Event("input", { bubbles: true }));
    e.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const inputs = [...document.querySelectorAll("input")].filter(visible);
  const password = inputs.find((e) => e.type === "password" && e.autocomplete !== "new-password");
  const isText = (e) => ["text", "email", "tel", ""].includes(e.type);
  const otp = inputs.find((e) => e.autocomplete === "one-time-code");
  const before = password ? inputs.slice(0, inputs.indexOf(password)) : inputs;
  const user = inputs.find((e) => /\b(username|email)\b/.test(e.autocomplete) && isText(e))
    ?? (password ? before.filter(isText).pop() : before.find((e) => e.type === "email" || /user|login|email/i.test(e.name + " " + e.id)));
  if (user && user !== otp && login.username) set(user, login.username);
  if (password && login.password) set(password, login.password);
  if (otp && login.otp) set(otp, login.otp);
  return Boolean(user || password || otp);
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab?.url ? { id: tab.id, origin: new URL(tab.url).origin } : null;
}

async function handle(message, sender) {
  // From a page, through relay.js: only passkeys, and only for the page's own site.
  if (sender.tab) {
    if (message.action !== "passkeyCreate" && message.action !== "passkeyGet") return { error: "fallback" };
    if (sender.frameId !== 0 || !sender.url) return { error: "fallback" };
    const { origin, hostname } = new URL(sender.url);
    return send({ ...message.request, action: message.action, origin, rpId: message.request.rpId ?? hostname });
  }
  // From our own popup.
  const tab = await activeTab();
  switch (message.action) {
    case "logins":
      return tab ? send({ action: "logins", origin: tab.origin }) : { logins: [] };
    case "fill": {
      if (!tab) return { error: "no_page" };
      const login = await send({ action: "fill", origin: tab.origin, entry: message.entry });
      if (login.error) return login;
      const [result] = await chrome.scripting.executeScript({ target: { tabId: tab.id }, func: fillPage, args: [tab.origin, login] });
      return result?.result ? { ok: true } : { error: "no_form" };
    }
    case "show":
      return send({ action: "show" });
  }
  return { error: "unknown" };
}

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  if (sender.id !== chrome.runtime.id) return false;
  handle(message, sender).then(reply, () => reply({ error: "failed" }));
  return true; // answers later
});
