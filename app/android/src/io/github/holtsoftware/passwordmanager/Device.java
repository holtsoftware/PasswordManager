package io.github.holtsoftware.passwordmanager;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Build;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.provider.Settings;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyPermanentlyInvalidatedException;
import android.security.keystore.KeyProperties;
import android.util.Log;
import android.view.WindowManager;
import java.security.Key;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;

/** What the app needs from Android. Called from platform_android.cpp. */
public final class Device {
    private static final String STORE = "AndroidKeyStore";
    private static final String SECRETS = "secrets";
    private static final String UNLOCK = "unlock";
    private static final int NONCE = 12;

    static volatile boolean allowScreenshots = false; // only in test builds
    static volatile boolean ready = false; // whether the C++ part is there to be called

    private Device() {}

    /** For the emulator tests: what happened, and never what is in the vault or was typed. */
    static void note(String what) {
        if (allowScreenshots)
            Log.i("PasswordManagerTest", what);
    }

    static void onMain(Runnable work) { new Handler(Looper.getMainLooper()).post(work); }

    static native void signed(long request, byte[] signature);
    static native void screenOff();

    private static KeyStore store() throws Exception {
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        return store;
    }

    // ---------- Secrets, encrypted with a key that never leaves the Keystore ----------

    private static Key secretsKey(boolean create) throws Exception {
        Key key = store().getKey(SECRETS, null);
        if (key != null || !create)
            return key;
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        generator.init(new KeyGenParameterSpec.Builder(SECRETS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .build());
        return generator.generateKey();
    }

    /** Null on failure. The name is mixed in, so that files can't be swapped. */
    static byte[] encrypt(byte[] value, byte[] name) {
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, secretsKey(true)); // the Keystore picks a random nonce
            cipher.updateAAD(name);
            byte[] text = cipher.doFinal(value), nonce = cipher.getIV();
            byte[] all = Arrays.copyOf(nonce, nonce.length + text.length);
            System.arraycopy(text, 0, all, nonce.length, text.length);
            return nonce.length == NONCE ? all : null;
        } catch (Exception e) {
            return null;
        }
    }

    static byte[] decrypt(byte[] sealed, byte[] name) {
        try {
            Key key = secretsKey(false);
            if (key == null || sealed.length <= NONCE)
                return null;
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, sealed, 0, NONCE));
            cipher.updateAAD(name);
            return cipher.doFinal(sealed, NONCE, sealed.length - NONCE);
        } catch (Exception e) {
            return null;
        }
    }

    // ---------- Fingerprint and face unlock ----------

    /** Only strong biometrics can unlock a key. Needs Android 11. */
    static boolean canSign(Context context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R)
            return false;
        BiometricManager manager = context.getSystemService(BiometricManager.class);
        return manager != null
            && manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS;
    }

    private static Key newUnlockKey() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, STORE);
        generator.init(new KeyGenParameterSpec.Builder(UNLOCK, KeyProperties.PURPOSE_SIGN)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG) // asks for every use
            .setInvalidatedByBiometricEnrollment(true) // gone if a fingerprint or face is added
            .build());
        return generator.generateKey();
    }

    /** Null if the key is gone, unless `create`. */
    private static Mac unlockMac(boolean create) throws Exception {
        Key key = store().getKey(UNLOCK, null);
        if (key == null) {
            if (!create)
                return null;
            key = newUnlockKey();
        }
        Mac mac = Mac.getInstance("HmacSHA256");
        try {
            mac.init(key);
        } catch (KeyPermanentlyInvalidatedException e) {
            store().deleteEntry(UNLOCK);
            if (!create)
                return null;
            mac.init(newUnlockKey());
        }
        return mac;
    }

    /** Asks for a fingerprint or face, then reports a signature to signed(). It's empty if that failed. */
    static void sign(Activity activity, long request, byte[] challenge, boolean create, String title, String cancel) {
        activity.runOnUiThread(() -> {
            try {
                Mac mac = unlockMac(create);
                if (mac == null) {
                    // A signature that doesn't fit, so the app discards what was made with the lost key.
                    byte[] other = new byte[32];
                    new SecureRandom().nextBytes(other);
                    signed(request, other);
                    return;
                }
                new BiometricPrompt.Builder(activity)
                    .setTitle(title)
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .setNegativeButton(cancel, activity.getMainExecutor(), (dialog, which) -> signed(request, new byte[0]))
                    .build()
                    .authenticate(new BiometricPrompt.CryptoObject(mac), new CancellationSignal(), activity.getMainExecutor(),
                        new BiometricPrompt.AuthenticationCallback() {
                            @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                                byte[] signature = new byte[0];
                                try {
                                    signature = result.getCryptoObject().getMac().doFinal(challenge);
                                } catch (RuntimeException e) {
                                    // reported as a failure
                                }
                                signed(request, signature);
                            }
                            @Override public void onAuthenticationError(int code, CharSequence message) {
                                signed(request, new byte[0]);
                            }
                        });
            } catch (Exception e) {
                signed(request, new byte[0]);
            }
        });
    }

    // ---------- Screen and clipboard ----------

    /** Keeps the app out of screenshots and the list of recent apps, and reports when the screen turns off. */
    static void watch(Activity activity, boolean allow) {
        allowScreenshots = allow;
        activity.runOnUiThread(() -> {
            if (!allow)
                activity.getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
            activity.getApplicationContext().registerReceiver(new BroadcastReceiver() {
                @Override public void onReceive(Context context, Intent intent) { screenOff(); }
            }, new IntentFilter(Intent.ACTION_SCREEN_OFF));
        });
    }

    /** The settings page where the user picks the app that fills in logins. Since Android 14, it is also about passkeys. */
    static void openFillSettings(Activity activity) {
        activity.runOnUiThread(() -> {
            Uri us = Uri.parse("package:" + activity.getPackageName());
            Intent[] pages = {
                Build.VERSION.SDK_INT >= 34 ? new Intent(Settings.ACTION_CREDENTIAL_PROVIDER, us) : null,
                new Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, us),
                new Intent(Settings.ACTION_SETTINGS),
            };
            for (Intent page : pages) {
                if (page == null)
                    continue;
                try {
                    activity.startActivity(page);
                    return;
                } catch (ActivityNotFoundException | SecurityException e) {
                    // this phone doesn't have that page
                }
            }
        });
    }

    static void copySecret(Context context, String text) {
        ClipData clip = ClipData.newPlainText("", text);
        PersistableBundle extras = new PersistableBundle();
        extras.putBoolean("android.content.extra.IS_SENSITIVE", true); // Android 13 then hides it in its preview
        clip.getDescription().setExtras(extras);
        context.getSystemService(ClipboardManager.class).setPrimaryClip(clip);
    }

    static void clearClipboard(Context context) {
        context.getSystemService(ClipboardManager.class).clearPrimaryClip();
    }
}
