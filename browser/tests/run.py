#!/usr/bin/env python3
"""Loads the extension in a real Chromium-based browser, with a new profile, and uses it on a test page.

Usage: run.py BROWSER BUILD_FOLDER
"""
import contextlib, http.server, json, os, pathlib, signal, subprocess, sys, tempfile, threading, time

browser, build = sys.argv[1], pathlib.Path(sys.argv[2]).resolve()
source = pathlib.Path(__file__).resolve().parent.parent
PAGE = b"""<!DOCTYPE html><title>Test</title><form>
<input name="search"><input name="user" id="user"><input type="password" id="password"></form>"""

PASSKEYS = r"""(async () => {
  const random = () => crypto.getRandomValues(new Uint8Array(32));
  const check = (ok, what) => { if (!ok) throw new Error("failed: " + what); };
  const challenge = random();
  const made = await navigator.credentials.create({ publicKey: {
    challenge, rp: { name: "Test" }, user: { id: new Uint8Array([1, 2, 3]), name: "adam", displayName: "Adam" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    authenticatorSelection: { userVerification: "required" } } });
  check(made instanceof PublicKeyCredential && made.response instanceof AuthenticatorAttestationResponse, "types");
  const data = JSON.parse(new TextDecoder().decode(made.response.clientDataJSON));
  check(data.origin === location.origin && data.type === "webauthn.create", "client data");
  check(made.toJSON().id === made.id && made.rawId.byteLength === 32, "id");
  const key = await crypto.subtle.importKey("spki", made.response.getPublicKey(), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);

  const again = random();
  const login = await navigator.credentials.get({ publicKey: { challenge: again, allowCredentials: [{ type: "public-key", id: made.rawId }], userVerification: "discouraged" } });
  check(login.id === made.id && login.response instanceof AuthenticatorAssertionResponse, "login types");
  check(new Uint8Array(login.response.userHandle).join() === "1,2,3", "user");
  const client = JSON.parse(new TextDecoder().decode(login.response.clientDataJSON));
  check(client.challenge === btoa(String.fromCharCode(...again)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, ""), "challenge");
  const auth = new Uint8Array(login.response.authenticatorData);
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", login.response.clientDataJSON));
  const rp = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("localhost")));
  check(rp.every((b, i) => b === auth[i]), "rp hash");
  // From DER to the two plain 32-byte numbers that browsers check.
  const der = new Uint8Array(login.response.signature), raw = new Uint8Array(64);
  for (let i = 2, n = 0; n < 2; ++n) { const v = der.slice(i + 2, i + 2 + der[i + 1]); i += 2 + der[i + 1]; const t = v.slice(-32); raw.set(t, 32 * (n + 1) - t.length); }
  check(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, raw, new Uint8Array([...auth, ...hash])), "signature");
  try {
    await navigator.credentials.create({ publicKey: { challenge, rp: { name: "Test" }, user: { id: new Uint8Array([1]), name: "a", displayName: "" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }], excludeCredentials: [{ type: "public-key", id: made.rawId }] } });
    check(false, "excluded passkey");
  } catch (e) { check(e.name === "InvalidStateError", "excluded passkey: " + e); }
  return "ok";
})()"""


class Browser:
    """Speaks the DevTools protocol over a pipe, so that no debugging port is opened."""

    def __init__(self, profile, env):
        to_read, self.out = os.pipe()
        self.inp, to_write = os.pipe()

        def setup():
            a, b = os.dup(to_read), os.dup(to_write)
            os.dup2(a, 3), os.dup2(b, 4)

        self.process = subprocess.Popen(
            [browser, "--headless=new", f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check", "--disable-sync",
             "--disable-background-networking", "--remote-debugging-pipe", "--enable-unsafe-extension-debugging", "about:blank"],
            env=env, preexec_fn=setup, close_fds=False, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(to_read), os.close(to_write)
        self.id, self.buffer = 0, b""

    def call(self, method, session=None, **params):
        self.id += 1
        message = {"id": self.id, "method": method, "params": params} | ({"sessionId": session} if session else {})
        os.write(self.out, json.dumps(message).encode() + b"\0")
        while True:
            while b"\0" not in self.buffer:
                part = os.read(self.inp, 65536)
                if not part:
                    sys.exit("the browser closed")
                self.buffer += part
            text, self.buffer = self.buffer.split(b"\0", 1)
            reply = json.loads(text)
            if reply.get("id") == self.id:
                if "error" in reply:
                    raise RuntimeError(f"{method}: {reply['error']}")
                return reply["result"]

    def run(self, session, code):
        r = self.call("Runtime.evaluate", session, expression=code, awaitPromise=True, returnByValue=True, userGesture=True)
        if "exceptionDetails" in r:
            raise RuntimeError(r["exceptionDetails"].get("exception", {}).get("description", r["exceptionDetails"]))
        return r["result"].get("value")

    def attach(self, target):
        return self.call("Target.attachToTarget", targetId=target, flatten=True)["sessionId"]

    def close(self):
        with contextlib.suppress(ProcessLookupError):
            os.killpg(self.process.pid, signal.SIGKILL)  # only the group that we started
        self.process.wait()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(PAGE)

    def log_message(self, *args):
        pass


signal.alarm(120)
with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
    tmp = pathlib.Path(tmp)
    env = os.environ | {f"XDG_{n}": str(tmp / n) for n in ("DATA_HOME", "CONFIG_HOME", "CACHE_HOME", "RUNTIME_DIR")}
    env["QT_QPA_PLATFORM"] = "offscreen"
    (tmp / "RUNTIME_DIR").mkdir(mode=0o700)
    hosts = tmp / "profile" / "NativeMessagingHosts"
    hosts.mkdir(parents=True)
    name = "io.github.holtsoftware.passwordmanager.json"
    host = json.loads((source / "hosts/chromium.json.in").read_text()) | {"path": str(build / "browser/passwordmanager-browser")}
    (hosts / name).write_text(json.dumps(host))

    web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    site = f"http://localhost:{web.server_port}"
    app = subprocess.Popen([build / "browser/passwordmanager-browser-test-server", site], env=env, stdout=subprocess.PIPE, text=True)
    b = None
    try:
        ready = app.stdout.readline().split()
        assert ready and ready[0] == "ready", "the test app didn't start"
        b = Browser(tmp / "profile", env)
        extension = b.call("Extensions.loadUnpacked", path=str(source / "extension"))["id"]
        assert f"chrome-extension://{extension}/" in host["allowed_origins"], "the extension ID doesn't match the host file"
        print("extension loaded:", extension)
        target = b.call("Target.createTarget", url=site)["targetId"]
        page = b.attach(target)
        time.sleep(1)
        assert b.run(page, "navigator.credentials.create.toString().includes('passkeyCreate')"), "the page script isn't there"
        print("passkeys:", b.run(page, PASSKEYS))

        # The parts behind the toolbar button.
        tabs = b.call("Target.getTargets", filter=[{"type": "tab"}])["targetInfos"]
        tab = next(t["targetId"] for t in tabs if t["url"].startswith(site))
        b.call("Target.activateTarget", targetId=target)
        b.call("Extensions.triggerAction", id=extension, targetId=tab)
        time.sleep(1)
        worker = next(t for t in b.call("Target.getTargets")["targetInfos"] if t["type"] == "service_worker" and extension in t["url"])
        background = b.attach(worker["targetId"])
        own = "{ id: chrome.runtime.id }"
        logins = b.run(background, f"handle({{ action: 'logins' }}, {own})")
        assert [x["username"] for x in logins["logins"]] == ["adam"], logins  # not the passkey's own entry, which is for https
        filled = b.run(background, f"handle({{ action: 'fill', entry: '{ready[1]}' }}, {own})")
        assert filled == {"ok": True}, filled
        values = b.run(page, "[...document.querySelectorAll('input')].map((e) => e.value)")
        assert values == ["", "adam", 'p"w<1>'], values
        print("filled in:", values)

        # Other kinds of login page, given the same login.
        fill = b.run(background, "fillPage.toString()")
        login = json.dumps({"username": "adam", "password": "pw", "otp": "123456"})
        text, password = '<input name="email" type="email">', '<input type="password">'
        for what, html, origin, expected in [
            ("only a username", text, site, ["adam"]),
            ("only a password", password, site, ["pw"]),
            ("a 2FA code", '<input autocomplete="one-time-code">', site, ["123456"]),
            ("a new password is left alone", '<input type="password" autocomplete="new-password">', site, [""]),
            ("hidden and locked fields", '<input type="password" style="display:none"><input type="password" readonly>', site, ["", ""]),
            ("a marked username before another field", '<input autocomplete="username"><input name="company">' + password, site, ["adam", "", "pw"]),
            ("no login form", '<input name="search">', site, [""]),
            ("a page from another site", text + password, "https://evil.example", ["", ""]),
        ]:
            values = b.run(page, f"""document.body.innerHTML = {json.dumps(html)};
                ({fill})({json.dumps(origin)}, {login}); [...document.querySelectorAll('input')].map((e) => e.value)""")
            assert values == expected, (what, values)
            print("form ok:", what)
    finally:
        if b:
            b.close()
        app.kill()
        print("app was asked:", [line.strip() for line in app.stdout])
        web.shutdown()
print("all passed")
