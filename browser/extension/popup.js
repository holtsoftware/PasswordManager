"use strict";
const list = document.getElementById("list");
const message = document.getElementById("message");
const show = document.getElementById("show");
const texts = {
  not_running: "Start the Password Manager app first.",
  locked: "The vault is locked. Unlock it in the app.",
  denied: "The app didn't allow it.",
  no_form: "There is no login form on this page.",
};
const say = (text) => { message.textContent = text; message.hidden = !text; };
const fail = (error) => { say(texts[error] ?? "That didn't work."); show.hidden = error !== "locked"; };

show.addEventListener("click", async () => { await chrome.runtime.sendMessage({ action: "show" }); close(); });

(async () => {
  const reply = await chrome.runtime.sendMessage({ action: "logins" });
  if (reply.error) return fail(reply.error);
  say(reply.logins.length ? "" : "No logins for this site.");
  for (const login of reply.logins) {
    const button = document.createElement("button");
    const user = document.createElement("small");
    button.textContent = login.title;
    user.textContent = login.username;
    button.append(user);
    button.addEventListener("click", async () => {
      const result = await chrome.runtime.sendMessage({ action: "fill", entry: login.entry });
      if (result.error) fail(result.error); else close();
    });
    list.append(button);
  }
  list.querySelector("button")?.focus();
})();
