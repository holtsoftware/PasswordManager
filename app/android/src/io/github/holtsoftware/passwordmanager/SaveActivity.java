package io.github.holtsoftware.passwordmanager;

import android.app.Activity;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

/** Saves a login that was typed in another app, after Android has asked the user. Asks only before changing a password. */
public final class SaveActivity extends Activity {
    static final String NUMBER = "number";

    static final class Login {
        final String app, origin, username, password;

        Login(String app, String origin, String username, String password) {
            this.app = app;
            this.origin = origin == null ? "" : origin;
            this.username = username;
            this.password = password;
        }
    }

    // All only used on the main thread.
    private static SaveActivity current;
    private static Login kept; // the last one, until its window is closed
    private static int number = 0, asked = 0;

    private Login login;
    private TextView message;
    private Button button;
    private int request = 0;

    /** Answered through compared(). */
    private static native void compare(int request, String origin, String name, String username, String password);
    /** Answered through saved(). `entry` is the one to change, or empty for a new one. */
    private static native void save(int request, String origin, String name, String username, String password, String entry);

    static int keep(Login login) {
        kept = login;
        return ++number;
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (!Device.allowScreenshots)
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        setTitle(R.string.fill_from);
        login = getIntent().getIntExtra(NUMBER, 0) == number ? kept : null;
        Device.note("save: window, login " + (login != null));
        if (login == null || login.app == null) { // another one came after it, or the app was ended
            finish();
            return;
        }
        int gap = Math.round(16 * getResources().getDisplayMetrics().density);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(gap, gap / 2, gap, gap / 2);
        message = new TextView(this);
        layout.addView(message);
        button = new Button(this);
        layout.addView(button);
        setContentView(layout);
        showLocked();
    }

    @Override protected void onResume() {
        super.onResume();
        current = this;
        if (login != null && Device.ready) // otherwise, the app isn't running, so the vault can't be unlocked
            compare(request = ++asked, login.origin, name(), login.username, login.password);
    }

    @Override protected void onDestroy() {
        if (current == this)
            current = null;
        if (isFinishing() && kept == login)
            kept = null;
        super.onDestroy();
    }

    /** What to call it, in an app. */
    private String name() {
        try {
            PackageManager manager = getPackageManager();
            return manager.getApplicationLabel(manager.getApplicationInfo(login.app, 0)).toString();
        } catch (PackageManager.NameNotFoundException e) {
            return login.app;
        }
    }

    private void showLocked() {
        message.setText(R.string.fill_locked);
        button.setText(R.string.fill_open);
        button.setOnClickListener(v -> startActivity(getPackageManager().getLaunchIntentForPackage(getPackageName())));
    }

    private void store(String entry) {
        button.setEnabled(false);
        save(request = ++asked, login.origin, name(), login.username, login.password, entry);
    }

    private void done(int text) {
        Toast.makeText(getApplicationContext(), text, Toast.LENGTH_LONG).show();
        finish();
    }

    // Called by platform_android.cpp, on another thread. The states are those of VaultController::compareLogin(), or
    // "locked", or empty.
    static void compared(int id, String state, String entry, String title) {
        Device.onMain(() -> {
            Device.note("save: compared, " + state);
            if (current == null || id != current.request)
                return;
            switch (state) {
            case "locked": current.showLocked(); break;
            case "new": current.store(""); break;
            case "known": current.done(R.string.save_known); break;
            case "changed":
                current.message.setText(current.getString(R.string.save_change, title, current.login.username));
                current.button.setText(R.string.save_change_button);
                current.button.setOnClickListener(v -> current.store(entry));
                break;
            default: current.done(R.string.save_failed);
            }
        });
    }

    static void saved(int id, boolean ok) {
        Device.onMain(() -> {
            Device.note("save: saved " + ok);
            if (current != null && id == current.request)
                current.done(ok ? R.string.save_done : R.string.save_failed);
        });
    }
}
