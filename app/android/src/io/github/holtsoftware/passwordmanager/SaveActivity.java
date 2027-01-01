package io.github.holtsoftware.passwordmanager;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

/** Asks before a typed password replaces one in the vault, or to unlock the vault first. See Saving. */
public final class SaveActivity extends Activity {
    private Saving.Login login;
    private TextView message;
    private Button button;

    static Intent intent(Context context) { return new Intent(context, SaveActivity.class); }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (!Device.allowScreenshots)
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        setTitle(R.string.fill_from);
        login = Saving.waiting(); // not in the intent, so the password stays in this process
        Device.note("save: window, login " + (login != null));
        if (login == null) { // it took too long, or the app was ended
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

    // There is only one of this window. Another login takes the place of the one it was about.
    @Override protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        if (Saving.waiting() != null) {
            login = Saving.waiting();
            button.setEnabled(true);
        }
    }

    @Override protected void onResume() {
        super.onResume();
        if (login == null)
            return;
        Saving.compare(this, login, (state, entry, title) -> {
            if (isDestroyed() || isFinishing())
                return;
            switch (state) {
            case Saving.LOCKED: showLocked(); break;
            case Saving.NEW: store(""); break;
            case Saving.KNOWN: done(R.string.save_known); break;
            case Saving.CHANGED:
                message.setText(getString(R.string.save_change, title, login.username));
                button.setText(R.string.save_change_button);
                button.setOnClickListener(v -> store(entry));
                break;
            default: done(R.string.save_failed);
            }
        });
    }

    @Override protected void onDestroy() {
        if (isFinishing() && login != null)
            Saving.forget(login);
        super.onDestroy();
    }

    private void showLocked() {
        message.setText(R.string.save_locked);
        button.setText(R.string.fill_open);
        button.setOnClickListener(v -> {
            startActivity(getPackageManager().getLaunchIntentForPackage(getPackageName()));
            login = null; // Saving keeps it until the vault is open
            finish();
        });
    }

    private void store(String entry) {
        button.setEnabled(false);
        Saving.store(this, login, entry, ok -> done(ok ? R.string.save_done : R.string.save_failed));
    }

    private void done(int text) {
        Saving.tell(this, text);
        finish();
    }
}
