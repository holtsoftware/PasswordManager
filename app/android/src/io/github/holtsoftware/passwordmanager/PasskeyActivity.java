package io.github.holtsoftware.passwordmanager;

import android.annotation.TargetApi;
import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import androidx.credentials.CreateCredentialRequest;
import androidx.credentials.CreatePublicKeyCredentialRequest;
import androidx.credentials.CreatePublicKeyCredentialResponse;
import androidx.credentials.CredentialOption;
import androidx.credentials.GetCredentialResponse;
import androidx.credentials.GetPublicKeyCredentialOption;
import androidx.credentials.PublicKeyCredential;
import androidx.credentials.exceptions.CreateCredentialCancellationException;
import androidx.credentials.exceptions.GetCredentialCancellationException;
import androidx.credentials.provider.BeginGetCredentialRequest;
import androidx.credentials.provider.CallingAppInfo;
import androidx.credentials.provider.PendingIntentHandler;
import androidx.credentials.provider.ProviderCreateCredentialRequest;
import androidx.credentials.provider.ProviderGetCredentialRequest;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.security.MessageDigest;
import org.json.JSONArray;
import org.json.JSONObject;

/** A small window over another app: checks who asks for a passkey, asks the user, and hands over the answer. */
@TargetApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
public final class PasskeyActivity extends Activity {
    static final String GET = "get", CREATE = "create", UNLOCK = "unlock"; // the intent's action
    static final String ENTRY = "entry";

    private TextView message;
    private Button button;
    private CancellationSignal prompt;

    private boolean creating, busy = false;
    private String json, origin, app, entry;
    private byte[] hash;
    private byte[][] certificates;
    private int request = 0; // for Passkeys, once it is known what to ask

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (!Device.allowScreenshots)
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        setTitle(R.string.passkey_account);
        int gap = Math.round(16 * getResources().getDisplayMetrics().density);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(gap, gap / 2, gap, gap / 2);
        message = new TextView(this);
        layout.addView(message);
        button = new Button(this);
        layout.addView(button);
        setContentView(layout);
        cancelled();
        if (!UNLOCK.equals(getIntent().getAction()) && !read())
            stop(getString(R.string.passkey_invalid));
    }

    @Override protected void onResume() {
        super.onResume();
        if (busy)
            return;
        if (UNLOCK.equals(getIntent().getAction()))
            listAgain();
        else if (json != null && request == 0)
            check();
    }

    @Override protected void onDestroy() {
        if (prompt != null)
            prompt.cancel();
        if (request != 0)
            Passkeys.drop(request);
        super.onDestroy();
    }

    // ---------- Who asks, and for what. All of it comes from Android. ----------

    private boolean read() {
        creating = CREATE.equals(getIntent().getAction());
        entry = getIntent().getStringExtra(ENTRY);
        CallingAppInfo caller;
        if (creating) {
            ProviderCreateCredentialRequest all = PendingIntentHandler.retrieveProviderCreateCredentialRequest(getIntent());
            CreateCredentialRequest wanted = all == null ? null : all.getCallingRequest();
            if (!(wanted instanceof CreatePublicKeyCredentialRequest))
                return false;
            caller = all.getCallingAppInfo();
            json = ((CreatePublicKeyCredentialRequest) wanted).getRequestJson();
            hash = ((CreatePublicKeyCredentialRequest) wanted).getClientDataHash();
        } else {
            ProviderGetCredentialRequest all = PendingIntentHandler.retrieveProviderGetCredentialRequest(getIntent());
            if (all == null || entry == null)
                return false;
            caller = all.getCallingAppInfo();
            for (CredentialOption option : all.getCredentialOptions())
                if (option instanceof GetPublicKeyCredentialOption && json == null) {
                    json = ((GetPublicKeyCredentialOption) option).getRequestJson();
                    hash = ((GetPublicKeyCredentialOption) option).getClientDataHash();
                }
            if (json == null)
                return false;
        }
        app = caller.getPackageName();
        try {
            SigningInfo signing = caller.getSigningInfo();
            if (signing.hasMultipleSigners())
                return false; // it has no single key to be known by
            Signature[] signers = signing.getApkContentsSigners();
            certificates = new byte[signers.length][];
            for (int i = 0; i < signers.length; ++i)
                certificates[i] = MessageDigest.getInstance("SHA-256").digest(signers[i].toByteArray());
            if (caller.isOriginPopulated())
                origin = caller.getOrigin(browsers()); // throws if it isn't in the list with this key
        } catch (IllegalStateException e) {
            json = null;
            stop(getString(R.string.passkey_untrusted, label()));
            return true;
        } catch (Exception e) {
            return false;
        }
        if (origin == null)
            hash = null; // only browsers may have something signed that we can't see
        return true;
    }

    private String browsers() throws Exception {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        try (InputStream in = getResources().openRawResource(R.raw.trusted_browsers)) {
            byte[] part = new byte[8192];
            for (int n; (n = in.read(part)) > 0;)
                all.write(part, 0, n);
        }
        JSONObject list = new JSONObject(all.toString("UTF-8"));
        if (Device.allowScreenshots && app.equals("test.passkey")) { // only in test builds: the app that plays the browser
            StringBuilder print = new StringBuilder();
            for (byte b : certificates[0])
                print.append(print.length() > 0 ? ":" : "").append(String.format("%02X", b));
            JSONObject signature = new JSONObject().put("build", "release").put("cert_fingerprint_sha256", print.toString());
            list.getJSONArray("apps").put(new JSONObject().put("type", "android").put("info",
                new JSONObject().put("package_name", app).put("signatures", new JSONArray().put(signature))));
        }
        return list.toString();
    }

    private String label() {
        try {
            PackageManager manager = getPackageManager();
            return manager.getApplicationLabel(manager.getApplicationInfo(app, 0)) + " (" + app + ")";
        } catch (PackageManager.NameNotFoundException e) {
            return app;
        }
    }

    // ---------- Asking ----------

    private void show(String text, int label, Runnable action) {
        message.setText(text);
        button.setVisibility(action == null ? Button.GONE : Button.VISIBLE);
        if (action != null) {
            button.setText(label);
            button.setOnClickListener(v -> action.run());
        }
    }

    private void stop(String why) { show(why, R.string.passkey_close, this::finish); }

    private void showLocked() {
        show(getString(R.string.fill_locked), R.string.fill_open,
            () -> startActivity(getPackageManager().getLaunchIntentForPackage(getPackageName())));
    }

    private void check() {
        busy = true;
        show(getString(R.string.passkey_checking), 0, null);
        Passkeys.find(creating, json, origin, hash, origin == null ? app : null, certificates, (id, q) -> {
            busy = false;
            if (isDestroyed() || q.problem != Passkeys.NONE)
                Passkeys.drop(id);
            if (isDestroyed())
                return;
            switch (q.problem) {
            case Passkeys.NONE: request = id; ask(q); break;
            case Passkeys.LOCKED: showLocked(); break; // and again in onResume()
            case Passkeys.EXISTS: stop(getString(R.string.passkey_exists)); break;
            case Passkeys.NOT_FOUND: stop(getString(R.string.passkey_none)); break;
            case Passkeys.REFUSED: stop(getString(R.string.passkey_refused, label(), q.site)); break;
            default: stop(getString(R.string.passkey_invalid));
            }
        });
    }

    private void ask(Passkeys.Question q) {
        if (creating)
            entry = q.entries.length == 1 ? q.entries[0] : "";
        String question = getString(creating ? R.string.passkey_create : R.string.passkey_get, q.site);
        String who = getString(R.string.passkey_asks, label());
        KeyguardManager keyguard = getSystemService(KeyguardManager.class);
        if (keyguard != null && keyguard.isDeviceSecure())
            show(question + "\n" + who, R.string.passkey_continue, () -> verify(question, who));
        else if (q.mustVerify)
            stop(getString(R.string.passkey_no_lock));
        else
            show(question + "\n" + who, R.string.passkey_continue, () -> answer(false));
        if (keyguard != null && keyguard.isDeviceSecure())
            verify(question, who); // at once: agreeing and proving who you are is one step
    }

    private void verify(String question, String who) {
        prompt = new CancellationSignal();
        new BiometricPrompt.Builder(this)
            .setTitle(question)
            .setDescription(who)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG | BiometricManager.Authenticators.DEVICE_CREDENTIAL)
            .build()
            .authenticate(prompt, getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) { answer(true); }
                // After an error, the button is still there to try again.
            });
    }

    // ---------- Answering ----------

    private void answer(boolean verified) {
        if (busy || isDestroyed())
            return;
        busy = true;
        button.setEnabled(false);
        Passkeys.answer(request, entry, verified, result -> {
            if (isDestroyed())
                return;
            if (result.isEmpty()) {
                button.setEnabled(true);
                stop(getString(R.string.passkey_failed));
                return;
            }
            Intent data = new Intent();
            if (creating)
                PendingIntentHandler.setCreateCredentialResponse(data, new CreatePublicKeyCredentialResponse(result));
            else
                PendingIntentHandler.setGetCredentialResponse(data, new GetCredentialResponse(new PublicKeyCredential(result)));
            setResult(RESULT_OK, data);
            finish();
        });
    }

    /** What the other app hears unless there is an answer. Not why, which is only for the user. */
    private void cancelled() {
        Intent data = new Intent();
        if (CREATE.equals(getIntent().getAction()))
            PendingIntentHandler.setCreateCredentialException(data, new CreateCredentialCancellationException());
        else if (GET.equals(getIntent().getAction()))
            PendingIntentHandler.setGetCredentialException(data, new GetCredentialCancellationException());
        else
            return;
        setResult(RESULT_OK, data);
    }

    /** The vault was locked when Android asked for the list. */
    private void listAgain() {
        BeginGetCredentialRequest again = PendingIntentHandler.retrieveBeginGetCredentialRequest(getIntent());
        if (again == null) {
            stop(getString(R.string.passkey_invalid));
            return;
        }
        busy = true;
        PasskeyService.list(this, again, response -> {
            busy = false;
            if (isDestroyed())
                return;
            if (response == null) {
                showLocked();
                return;
            }
            Intent data = new Intent();
            PendingIntentHandler.setBeginGetCredentialResponse(data, response);
            setResult(RESULT_OK, data);
            finish();
        });
    }
}
