package io.github.holtsoftware.passwordmanager;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Handler;
import android.os.Looper;
import android.widget.Toast;
import java.util.HashMap;
import java.util.Map;

/**
 * Saves logins that were typed in other apps, after Android has asked the user. A new one needs no window. SaveActivity
 * is for a locked vault, and to ask before changing a password. Only used on the main thread.
 */
final class Saving {
    static final class Login {
        final String app, origin, username, password;

        Login(String app, String origin, String username, String password) {
            this.app = app == null ? "" : app;
            this.origin = origin == null ? "" : origin;
            this.username = username;
            this.password = password;
        }
    }
    /** The states are those of VaultController::compareLogin(), or LOCKED, or empty if it can't be saved. */
    interface Compared { void done(String state, String entry, String title); }
    interface Saved { void done(boolean ok); }

    static final String NEW = "new", KNOWN = "known", CHANGED = "changed", LOCKED = "locked";
    private static final long KEEP_MILLISECONDS = 10 * 60 * 1000;

    private static int last = 0;
    private static final Map<Integer, Compared> comparing = new HashMap<>();
    private static final Map<Integer, Saved> saving = new HashMap<>();
    private static final Handler handler = new Handler(Looper.getMainLooper());

    // The one that needs the user. Android 14 may refuse to open a window for it, and then it waits for appReady().
    private static Login waiting;

    private Saving() {}

    private static native void compare(int request, String origin, String name, String username, String password);
    /** `entry` is the one to change, or empty for a new one. */
    private static native void save(int request, String origin, String name, String username, String password, String entry);

    /** Saves it if that needs no question, and otherwise opens a window with `open`. */
    static void start(Context context, Login login, Runnable open, Runnable finished) {
        compare(context, login, (state, entry, title) -> {
            Device.note("save: " + state);
            if (state.equals(NEW)) {
                store(context, login, "", ok -> {
                    if (!ok)
                        keep(login); // tried again once the app is open
                    finished.run();
                });
            } else if (state.equals(LOCKED) || state.equals(CHANGED)) {
                keep(login);
                open.run();
            } else {
                finished.run(); // there is nothing to do
            }
        });
    }

    static void compare(Context context, Login login, Compared done) {
        if (!Device.ready) { // the app isn't running, so the vault can't be unlocked
            done.done(LOCKED, "", "");
            return;
        }
        comparing.put(++last, done);
        compare(last, login.origin, name(context, login), login.username, login.password);
    }

    static void store(Context context, Login login, String entry, Saved done) {
        saving.put(++last, done);
        save(last, login.origin, name(context, login), login.username, login.password, entry);
    }

    static Login waiting() { return waiting; }

    static void keep(Login login) {
        waiting = login;
        handler.postDelayed(() -> forget(login), KEEP_MILLISECONDS);
    }

    static void forget(Login login) {
        if (waiting == login)
            waiting = null;
    }

    static void tell(Context context, int text) { Toast.makeText(context.getApplicationContext(), text, Toast.LENGTH_LONG).show(); }

    /** What to call it, in an app. */
    private static String name(Context context, Login login) {
        try {
            PackageManager manager = context.getPackageManager();
            return manager.getApplicationLabel(manager.getApplicationInfo(login.app, 0)).toString();
        } catch (PackageManager.NameNotFoundException e) {
            return login.app;
        }
    }

    // ---------- Called by platform_android.cpp, on another thread ----------

    /** The app is open and the vault is unlocked. */
    static void appReady(Context context) {
        Device.onMain(() -> {
            Login login = waiting;
            if (login == null)
                return;
            waiting = null;
            compare(context, login, (state, entry, title) -> {
                Device.note("save later: " + state);
                if (state.equals(NEW)) {
                    store(context, login, "", ok -> tell(context, ok ? R.string.save_done : R.string.save_failed));
                } else if (state.equals(CHANGED)) {
                    keep(login);
                    context.startActivity(SaveActivity.intent(context).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                } else if (state.equals(LOCKED)) {
                    keep(login);
                }
            });
        });
    }

    static void compared(int request, String state, String entry, String title) {
        Device.onMain(() -> {
            Compared done = comparing.remove(request);
            if (done != null)
                done.done(state, entry, title);
        });
    }

    static void saved(int request, boolean ok) {
        Device.onMain(() -> {
            Device.note("save: saved " + ok);
            Saved done = saving.remove(request);
            if (done != null)
                done.done(ok);
        });
    }
}
