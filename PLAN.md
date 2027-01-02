# Password Manager Plan

A password manager for Linux (KDE Plasma first), Windows, Android and iOS.

## Decisions

- **Platforms: Linux, Windows, Android and iOS.** iOS comes last.
- **Sync: vaults sync through an abstracted file system**, with backends such as OneDrive. The vault
  format is designed for this from the start.
- **One file per entry, plus a metadata file for the vault.**
- **Secret key**: opening a vault on a new device needs both the master password and a random secret key
  that is never uploaded.
- **Fingerprint and face unlock** as a quicker way to reopen a vault. On Linux, use polkit.
- **Trash bin**: deleted entries can be restored for 30 days, then their contents are erased.
- **Two layers of encryption**: every entry file is encrypted as a whole, and the entry's secret fields are
  encrypted again inside it.
- **Fuzzy search index** over titles, usernames and URLs, updated only when entries change. Saved as an
  encrypted temporary file on each device, and never synced.
- **C API: the core library is usable from other languages**, such as C# and Rust, through a C interface.
- **Crypto library: OpenSSL**, 3.5 or newer.
  - Linux: use the system package from Ubuntu 26.04 (currently 3.5.5). Security fixes come through `apt`.
  - Newer releases (3.6 to 4.1) add nothing this app needs. Use only non-deprecated `EVP` APIs, so
    moving to 4.x later stays easy.

## Design

### App

- C++20 and Qt 6, with Kirigami (QML) for a UI that works on desktop and phones
- Keep other KDE Frameworks optional and Linux-only, such as for Plasma integration
- CMake with Extra CMake Modules
- Vault, crypto and sync code in its own portable core library, with no UI or platform dependencies.
  It doesn't use Qt either, so other languages don't have to ship Qt to use it.
- Platform features (autofill, biometrics, secure key storage) behind small per-platform interfaces
- Windows, Android and iOS: bundle the latest OpenSSL 3.5.x (long-term support), and release an app
  update when it has a relevant security fix

### C API

The core is written in C++, with a C interface on top as its only public API. Our own app uses the
same interface, through a thin C++ wrapper, so it stays complete and tested.

- Built as a shared library, with one public C header. Only the C functions are exported.
- Opaque handles (such as `pm_vault*`), with matching create and free functions.
- Every function that can fail returns an error code. C++ exceptions never cross the boundary.
- Only C types: fixed-width integers, UTF-8 text with explicit lengths, and plain structs.
- Memory allocated by the library is freed by the library. Buffers holding secrets are wiped when freed.
- Secrets are only returned by functions that ask for one specific secret, never as part of a list.
- Storage backends can be supplied as callbacks, so a C# or Rust program can add its own.
- Document the threading rules. Slow calls (unlock, sync) block, and callers run them in the background.
- Provide a version function. Once 1.0 is out, don't break existing functions, only add new ones.

### Vault encryption

- Encrypt the whole vault, not just usernames and passwords.
- Encrypt with AES-256-GCM. All keys come from a random 256-bit vault key.
- Encrypt the vault key with an unlock key, made from both the master password and the secret key:
  1. Run the master password through Argon2id.
  2. Combine the result with the secret key and vault ID using HKDF-SHA-512.
- Use a new key for every encryption. Each time, generate a random 256-bit salt, and use HKDF-SHA-512 to
  derive a one-time key from the vault key, the salt and the purpose (such as entry, fields or index).
  Store the salt with the data. Also use a new random nonce. Reusing a key and nonce together would
  break AES-GCM, and this makes that practically impossible.
- Derive a 256-bit check value along with each one-time key, store it, and compare it in constant time
  before decrypting. This ties each file to exactly one key, which AES-GCM alone doesn't guarantee.
- If any check fails, reject the data and never show or use partly decrypted contents.
- Get all keys, salts and nonces from OpenSSL's secure random generator, and check for failure.
- Don't write our own ciphers or stack several together. Test against published test vectors.
- Store a format version, the salt and the Argon2id parameters in the file, and authenticate them.
- Never store the master password or a hash of it.
- Post-quantum: this uses only symmetric crypto with 256-bit keys, so no public-key algorithm is exposed.
- Use one vault file format on every platform.
- Choose Argon2id memory use that works on phones. iOS limits memory tightly in autofill extensions,
  so test there before settling on a default (start at 64 MiB, 3 passes, 4 lanes).
- Never accept Argon2id settings below that minimum from `vault.meta`, so nobody can weaken them by
  changing the file. Set a maximum too, so a bad file can't use up all memory.
- Let users raise the Argon2id settings, if all their devices can handle it.
- Require a strong master password when creating a vault, and offer to generate a passphrase.

### Secret key

- A random 256-bit key, generated when the vault is created and required for every vault.
- Protects vaults in cloud storage: without it, stolen files can't be cracked by guessing passwords.
- Never written to the vault folder, sent to a storage backend or logged.
- Each device keeps it in the operating system's secure storage (KWallet or another Secret Service on
  Linux, DPAPI on Windows, Keystore on Android, Keychain on iOS, excluded from iCloud sync). Daily
  unlocking then only needs the master password.
- Shown as text in groups, with a version prefix and a checksum to catch typing mistakes.
- Adding a device: scan a QR code from an unlocked device, or type the key in.
- Creating a vault offers a recovery sheet to print or save, with the secret key and vault ID but not the
  master password. Ask the user to confirm they have saved it, and warn against keeping it in the same
  cloud storage as the vault.
- An unlocked device can show the key again, after asking for the master password.
- The key can be replaced. This encrypts the vault key again, and other devices then need the new key.
- There is no way to recover a vault if every copy of the key is lost. Say so clearly.
- It doesn't protect against someone who controls a device that already has the key.
- In the C API, the calling program supplies the secret key and is responsible for storing it.

### Fingerprint and face unlock

A fingerprint isn't an encryption key. Where the platform allows it, a match releases a key held by secure
hardware, which decrypts a copy of the vault key stored only on that device.

- Android: `BiometricPrompt` with a Keystore key that requires a strong biometric for each use.
- iOS: a Keychain item limited to this device and the currently enrolled Face ID or Touch ID.
- Windows: Windows Hello, deriving a key from its signature over a random challenge, made for each vault
  when this is turned on. That key encrypts a copy of the vault key, which is saved with DPAPI and works
  after a restart. Windows Hello also accepts a PIN. If Hello can only confirm the user and not sign, it
  works like Linux below: only until the app closes.
- Linux: polkit, through the `polkit-qt6-1` library. KDE shows its standard authentication popup, which
  accepts a fingerprint if the system is set up for it.
  - Install a policy file with our own unlock action in `/usr/share/polkit-1/actions/`. Use `auth_self`
    for active sessions and `no` for all others. Don't use `auth_self_keep`, which would skip the popup
    for a few minutes after each approval.
  - The popup also accepts the user's login password, so anyone who knows it can reopen a locked vault.
  - Polkit only gives a yes or no and can't protect a key. So the vault key stays in protected memory
    while the vault is locked, and is never saved to disk.
  - The master password is needed after every app start. Polkit only reopens a vault that was unlocked
    since then.
  - If polkit, its popup or our policy file is missing, hide the option and use the master password.
  - Possible later: FIDO2 security keys (`hmac-secret`) or the TPM, for stronger protection.

Rules for every platform:

- Off by default, and turned on separately for each device. The master password always works too.
- Ask for the master password at least every 14 days, and after 5 failed attempts in a row.
- On Android and iOS, turn it off if the enrolled fingerprints or faces change.
- Always ask for the master password to show or replace the secret key, or to change the master password.
- On Linux, explain when turning it on that the login password can reopen the vault too, and that a locked
  vault is less protected, as its key stays in memory.
- The biometric code lives in the platform code. The core only offers C functions to export the vault key
  for this purpose, and to unlock with it.

### Vault data

A vault is a folder:

```
MyVault/
  vault.meta                      vault metadata
  entries/
    <entry-id>.<device-id>        one entry, as last saved by that device
```

`vault.meta`:

```
format version, vault ID, salt, Argon2id parameters,
encrypted vault key                                            readable, but authenticated
encrypted CBOR: vault name, description, settings              AES-256-GCM
```

Each entry file holds one entry as CBOR (a compact binary format similar to JSON):

```
magic, format version, vault ID, entry ID, device ID,
key ID, salt, check value, nonce                               readable, but authenticated
encrypted CBOR: the entry                                      layer 1, AES-256-GCM
authentication tag
```

The entry inside the encrypted CBOR:

```
type, modified time (UTC, milliseconds), modified by (device ID),
state (active, deleted or erased)
title, usernames, URLs, tags, sites with passkeys              readable once unlocked, for searching
fields    password, notes, passkeys, 2FA codes...              layer 2, AES-256-GCM
history   older versions of the entry                          layer 2, AES-256-GCM
```

- The core has its own small, strict CBOR reader and writer, so decrypted passwords stay in memory that is
  wiped.
- Each vault gets its own folder in one place per user and system: `Vaults` in the app's data folder (on
  Linux, `~/.local/share/holtsoftware/passwordmanager/Vaults/`). Creating a vault never asks for a folder.
  - The folder is named after the vault, so the vault's name is readable there. Its contents aren't.
  - An existing vault can still be used from another folder, such as one that Nextcloud syncs.
  - The app can have up to 10 vaults. They can be shown one at a time or all together.
  - One is the main vault. It keeps the vault keys of the others, so unlocking it opens them all. It stores
    keys and not passwords, so changing another vault's password doesn't affect it.
  - This means whoever can open the main vault can open the others, so it needs the strongest password.
  - The others still have their own password and secret key, for other devices and if the main vault is lost.
  - With all vaults shown, categories with the same name in the same place are shown as one.
  - Filling in logins and passkeys uses every open vault.
  - An item can be moved to another open vault, with its history. It is encrypted again with that vault's key, and
    only then erased from the first one. It doesn't go to the trash there.
- Entry and device IDs are random, so file names reveal nothing about their contents.
- Storage can still see roughly how many entries there are and when each one changes. Pad entries to
  fixed size steps, so file sizes reveal less.
- Don't put an entry list, or anything else that changes with each edit, in `vault.meta`. It would cause
  a conflict on nearly every sync.
- Layer 1 protects everything if someone gets the file. Layer 2 keeps fields encrypted in memory while
  the vault is unlocked. An entry's fields are only decrypted when needed, then wiped.
- The two layers use separate one-time keys (see Vault encryption).
- Authenticate the vault ID, entry ID and whether it is `fields` or `history` with each layer 2 block, so
  blocks can't be swapped between entries.
- Fields are a flexible list (ID, kind, label, value, secret flag), so new kinds don't need a new format.
  Entries open read-only, and every value can be copied. After choosing Edit,
  the user can add, name, order and remove fields. The first password is the one that is filled in.
- Keep unknown data when saving, so an older app version doesn't delete data from a newer one.
- Layer 2 doesn't stop malware that can read the app's memory, as the key is there while unlocked.

### 2FA codes

- Stored as an encrypted (layer 2) field in the login's own entry file. No separate file or second
  password: with the same vault key, a separate file would add almost no security.
- Store the full `otpauth://` details (secret, algorithm, digits, period), not just the secret, so sites
  with unusual settings work.
- Support time-based codes (TOTP), and counter-based codes (HOTP) for the few sites that use them.
- Add one by scanning a QR code or pasting the link or setup key. The app scans, the core reads the link.
- Recovery codes are a normal secret field.
- Tell users that keeping passwords and 2FA codes together means anyone who opens the vault has both.

### Categories and templates

- Each item is in one category or none, and categories can be inside others. Tags stay for anything that
  cuts across them.
- Categories and templates are entry files too, with their own type. They sync, merge and keep a history
  like the rest, and renaming or moving a category only changes one file.
- An item keeps the ID of its category. If that category is gone, the item has none.
- If two devices each move one category into the other, the one with the lowest ID goes to the top.
- Removing a category moves what is in it to the category around it. No items are deleted.
- A template has fields, tags, a category and optional default values. Making one from an item leaves out
  the item's values, 2FA codes and passkeys. Changing a template doesn't change items made from it.

### Trash bin

- Deleting an entry keeps its contents and history, so it can be restored. Restoring is a normal edit
  that sets the state back to active.
- Trashed entries are left out of normal search and autofill.
- After 30 days, or when the user empties the trash, the next device to sync erases the entry:
  1. Write its own file for the entry as an erased marker: the ID, deletion time and state, no contents.
  2. Then delete other devices' files for that entry, if they are no newer than the deletion.
- This is the one case where a device removes another device's files. If that device had just made a
  newer edit, it still has a local copy, so it uploads the file again and the entry is restored.
- For the same deletion time, erased beats deleted. Devices that see the marker erase their local copy.
- Keep erased markers for good. They are tiny, and stop a device that was offline for months from
  bringing the entry back.
- The storage service may keep its own old versions or recycle bin, which the app can't always clear.
  Tell the user this when they empty the trash. Those copies are still encrypted.

### Search index

- Covers titles, usernames and URLs. Never passwords, notes or other layer 2 data.
- Saved as `<vault-id>.index` in the app's local cache folder (on Linux, under `~/.cache`). Not in the
  vault folder, so it never syncs, and not in a shared temp folder such as `/tmp`.
- Encrypted the same way as entries, with a one-time key for the index purpose. Only ever
  decrypted into memory, and wiped from memory when the vault locks.
- Disposable: if it's missing, damaged or from another format version, rebuild it from the entries. It is
  safe to delete at any time. Delete it when the vault is removed from the device.
- Records the version of each entry it was built from. At unlock, load it and update only the entries
  that differ, so a crash can't leave it out of date.
- Write to a new file, then swap it in, and group quick changes into one write.
- After that, it only changes when entries do:
  - Adding, editing or deleting an entry updates just that entry in the index.
  - A sync updates just the entries the merge added, changed or deleted. The merge reports which ones.
  - A sync that brings in nothing new doesn't touch the index.
- Changes that don't affect a title, username or URL (such as a new password) don't touch it either.
- Apply a sync's changes all at once, so a search never sees a half-updated index.
- Matching ignores case and tolerates typos (`gihtub` finds GitHub). Exact matches rank first, then
  partial, then close ones.
- Start simple: a list of case-folded text per entry, scanned for matches. Only add something more
  complex if measurements show it's needed.
- Autofill doesn't use this search. It needs a separate, strict lookup by website host, because a loose
  match could give a password to the wrong site.
- On Android, a login that the user types in another app or browser can be saved. If the vault has another
  password for that user and website, the app asks before changing it. A login typed in an app other than
  a known browser always becomes a new item, as any app can choose its name.
  If the vault is locked, the login waits in memory for up to 10 minutes until it is unlocked.
- On Android, only known browsers are believed about which website they show. In other apps, the user
  searches for the login and is told which app will get it.

### Sync

Each device only ever writes entry files with its own device ID in the name. Two devices then never
overwrite each other's changes, even on storage with no locking. An entry only gets a second file once a
second device edits it.

- To sync: list the files, download the ones that changed, and upload this device's changed files.
- If an entry has several files, the newest version wins. Its modified time is its version. If the times
  are equal, the higher device ID wins, so every device picks the same one.
- When saving an edit, set the modified time to the current time, or to 1 ms after the version being
  edited if that is later. An edit then always beats the version it replaced, even if a clock is wrong.
- Merging combines the history from both sides and adds the losing version to it, without duplicates.
  Keep the newest 10 versions of each entry.
- A deletion is a version too: the device saves the entry with its state set to deleted. A newer edit on
  another device restores the entry.
- A missing file never counts as a deletion. Keep the local copy and warn the user, unless the entry has
  an erased marker (see Trash bin).
- Warn the user if a synced modified time is well in the future, as a device's clock is probably wrong.
- Only `vault.meta` is shared. It changes rarely (such as a new master password), so handle conflicts there
  explicitly.
- Each device remembers the newest version it saw of each file, and warns if storage returns an older one.
- Keep a full encrypted local copy, so the app works offline.
- Changing the master password doesn't protect old copies in cloud version history. Offer to replace
  the vault key too, if the old password may be compromised. Entry files name the key they use, and
  `vault.meta` keeps older keys encrypted with the new one, so files from other devices stay readable.

Storage backends implement a small interface: list, read, write (replacing the whole file) and delete.
Listing returns a change tag for each file (such as an ETag, or size and time), to find what changed.
They only ever see encrypted files.

1. Local folder, which also covers Syncthing, Nextcloud and other desktop sync clients
2. OneDrive, through Microsoft Graph, limited to the app's own folder
3. Others later, such as WebDAV, Google Drive and Dropbox

Keep cloud sign-in tokens in the operating system's secure storage, not in the vault folder.

### Importing from Enpass

- Read the JSON file that Enpass's desktop app exports. Don't read Enpass's own encrypted vault, as its
  internal format could change with any update.
- Confirm the export format using a test vault with made-up items. Never commit a real export to the repo.
- Map titles, usernames, emails, websites, passwords, 2FA codes, notes and custom fields. Cards,
  identities and secure notes become their own entry types.
- Preview before importing. Skip trashed items unless the user asks for them.
- Warn about likely duplicates, so importing twice doesn't silently double every entry.
- Afterwards, list everything that couldn't be imported (such as attachments, if we don't support them).
  Never drop data silently.
- The export is unencrypted. Make no other copies of it, don't log its contents, and wipe it from memory
  after use. Remind the user to delete the file and to keep it out of synced folders.
- The importer lives in the core, so every app can use it. Treat the file as untrusted input and fuzz the
  parser. Keep it separate from the vault code, so other password managers can be added later.

### Passkeys

- ES256 (P-256) first, as it is the most widely accepted by websites.
- Store an algorithm ID with each passkey, so ML-DSA can be added as websites adopt it.
- Linux: a browser extension talks to the app through a small native messaging host and a local socket that
  only the user's own account can open.
  - The extension takes the site from the browser, never from the page. The app checks it again, and refuses
    domains that many owners share, such as `co.uk`.
  - The app asks before a browser gets any access, until the vault locks, and again for every passkey.
  - Only tell a site that the user was verified after checking the fingerprint or master password.
  - If the vault is locked or has no matching passkey, the browser's own passkeys are used.
  - Not supported: passkey suggestions inside text fields, and pages inside frames.
- Windows, Android and iOS: use the system passkey provider APIs where the OS version supports them.
  - Android 14 and newer: done. Only known browsers are believed about which website asks. Any other app
    must be listed by the website itself, in its `/.well-known/assetlinks.json`.
  - iOS 17 and newer: done, through autofill. iOS checks which website or app asks. A new passkey is only given to the
    website once it is stored in the vault's folder.
  - Windows 11 (24H2 and 25H2, with recent updates): a small program of ours gets Windows' requests, checks Windows'
    signature on them, and asks the app over the same connection as browsers. Windows only accepts it from a signed
    package, so it needs a certificate before the installer can include it.
- We don't tell iOS or Windows which accounts are in the vault. They therefore can't suggest logins or passkeys by
  themselves, and the user has to choose our app first.

## Status

| Milestone | State |
|---|---|
| 1. Skeleton | Done. GitHub builds and tests the app on Linux and Windows |
| 2. Core library | Built and tested on Linux and Windows |
| 3. Basic UI | Built. Not yet tried with real KWallet and polkit. No QR code scanning |
| 4. Enpass import | Built. The format hasn't been checked against a real export |
| 5. Windows | App and installer built by GitHub, and tests run there. Windows Hello, locking and the browser connection haven't been tried on a real PC. The installer isn't signed |
| 6. OneDrive | Built. Tested only against a fake server. Needs a Microsoft client ID |
| 7. Android | Built. Creating, unlocking and locking a vault, fingerprint unlock, autofill in another app, saving a login that was typed there, turning the app on in Android's settings, and opening and changing an existing vault in a folder on the phone, are tested in an emulator. So are creating a passkey and signing in with it on Android 14, from an app that plays a browser, and refusing an app that the website doesn't list. Not tried: real phones, browsers and websites, the question before a saved password is changed, apps that a website does list, and folders of sync apps such as Nextcloud. No signed release yet |
| 8. Passkeys and extension | Built for Linux, tested in Edge on a local page. Not tried in Firefox or on real sites. Windows 11's passkeys are built: on GitHub's Windows Server, the package installs and Windows starts our program. Server has no passkey providers, so creating a passkey and signing in haven't been tried. That needs a Windows 11 PC |
| 9. iOS | Started: the core library passes its tests in an iPhone simulator. In a simulator, the app creates, locks and reopens a vault, and Face ID unlocks it while a wrong face does not. Autofill unlocks with Face ID, finds a login by searching, and fills it in another app. In Safari, on a page on the same computer, it creates a passkey and signs in with it. From a field's AutoFill menu, it gives iOS a 2FA code or other text, but in the simulator iOS often never puts it in the field (with the list that asks what to insert, it arrived in 8 of 20 tries). The cause isn't known. Not tried: a real iPhone, where autofill gets less memory than in a simulator, unlocking autofill with the master password, and real websites. Autofill has no suggestions above the keyboard or vaults on OneDrive yet |

Before a first release, the encryption code needs a review by someone independent.

## Milestones

1. Project skeleton on Linux, with CI builds for Linux and Windows
2. Core library: create, unlock, save, merge and change master password, using the local folder backend.
   Includes the secret key and the C API, with tests that call it from C and a small C# sample
3. Basic UI: unlock, list, add, edit, delete and copy entries. Then fingerprint unlock on Linux,
   through polkit
4. Enpass import
5. Windows release: bundled OpenSSL, installer and Windows Hello
6. OneDrive backend
7. Android app, with autofill and fingerprint unlock
8. Passkeys and browser extension
9. iOS app, with autofill and Face ID / Touch ID

## Open questions

- Which storage backends come after OneDrive?
- How do we package the Linux app? The polkit policy file suits a `.deb`, but Flatpak and AppImage can't
  normally install one.
- Do we support attachments? Tags are supported, but attachments are only listed as not imported.
- What are the minimum Windows, Android and iOS versions?
