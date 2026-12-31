package io.github.holtsoftware.passwordmanager;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.service.autofill.Dataset;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.View;
import android.view.WindowManager;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillManager;
import android.view.autofill.AutofillValue;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ListView;
import android.widget.RemoteViews;
import android.widget.TextView;
import java.util.ArrayList;
import java.util.List;

/** A small window over another app, to pick the login to fill in. The vault has to be unlocked in the app. */
public final class FillActivity extends Activity {
    static final String APP = "app", ORIGIN = "origin", USERNAMES = "usernames", PASSWORDS = "passwords";

    private static FillActivity current; // only used on the main thread

    private String origin;
    private TextView message;
    private EditText search;
    private ListView list;
    private Button open;
    private final List<String> entries = new ArrayList<>();
    private int asked = 0;

    /** Answered through logins(). `origin` is a website, or empty to search for `text` instead. */
    private static native void find(int request, String origin, String text);
    /** Answered through login(). */
    private static native void get(int request, String entry, String origin);

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (!Device.allowScreenshots)
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        setTitle(R.string.fill_from);
        origin = getIntent().getStringExtra(ORIGIN);
        String app = getIntent().getStringExtra(APP);
        if (origin == null || app == null) {
            finish();
            return;
        }
        int gap = Math.round(16 * getResources().getDisplayMetrics().density);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(gap, gap / 2, gap, gap / 2);
        message = new TextView(this);
        message.setText(origin.isEmpty() ? getString(R.string.fill_app, label(app)) : getString(R.string.fill_site, origin));
        layout.addView(message);
        search = new EditText(this);
        search.setHint(R.string.fill_search);
        search.setSingleLine(true);
        search.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        search.setVisibility(origin.isEmpty() ? View.VISIBLE : View.GONE);
        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) { refresh(); }
        });
        layout.addView(search);
        list = new ListView(this);
        list.setOnItemClickListener((parent, view, position, id) -> get(++asked, entries.get(position), origin));
        layout.addView(list, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, 14 * gap));
        open = new Button(this);
        open.setText(R.string.fill_open);
        open.setVisibility(View.GONE);
        open.setOnClickListener(v -> startActivity(getPackageManager().getLaunchIntentForPackage(getPackageName())));
        layout.addView(open);
        setContentView(layout);
    }

    @Override protected void onResume() {
        super.onResume();
        current = this;
        refresh();
    }

    @Override protected void onDestroy() {
        if (current == this)
            current = null;
        super.onDestroy();
    }

    private String label(String app) {
        try {
            PackageManager manager = getPackageManager();
            return manager.getApplicationLabel(manager.getApplicationInfo(app, 0)) + " (" + app + ")";
        } catch (PackageManager.NameNotFoundException e) {
            return app;
        }
    }

    private void refresh() {
        if (!Device.ready) { // the app isn't running, so the vault can't be unlocked
            show(null, null);
            return;
        }
        find(++asked, origin, search.getText().toString());
    }

    private void show(String[] ids, String[] titles) {
        boolean locked = ids == null;
        open.setVisibility(locked ? View.VISIBLE : View.GONE);
        list.setVisibility(locked ? View.GONE : View.VISIBLE);
        entries.clear();
        if (locked) {
            message.setText(R.string.fill_locked);
            return;
        }
        for (String id : ids)
            entries.add(id);
        list.setAdapter(new ArrayAdapter<>(this, android.R.layout.simple_list_item_1, titles));
        if (entries.isEmpty() && !origin.isEmpty())
            message.setText(getString(R.string.fill_none, origin));
    }

    // Called by platform_android.cpp, on another thread. Null arrays mean that the vault is locked.
    static void logins(int request, String[] ids, String[] titles) {
        Device.onMain(() -> {
            if (current != null && request == current.asked)
                current.show(ids, titles);
        });
    }

    static void login(int request, String username, String password) {
        Device.onMain(() -> {
            if (current != null && request == current.asked)
                current.fill(username, password);
        });
    }

    private void fill(String username, String password) {
        RemoteViews label = new RemoteViews(getPackageName(), android.R.layout.simple_list_item_1);
        label.setTextViewText(android.R.id.text1, getString(R.string.fill_from));
        Dataset.Builder data = new Dataset.Builder(label);
        boolean any = add(data, USERNAMES, username);
        any |= add(data, PASSWORDS, password);
        if (any)
            setResult(RESULT_OK, new Intent()
                .putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, data.build())
                // Android 14 then forgets it, and asks us again the next time.
                .putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true));
        finish();
    }

    @SuppressWarnings("deprecation") // the replacement needs Android 13
    private boolean add(Dataset.Builder data, String extra, String value) {
        ArrayList<AutofillId> ids = getIntent().getParcelableArrayListExtra(extra);
        if (ids == null || value.isEmpty())
            return false;
        for (AutofillId id : ids)
            data.setValue(id, AutofillValue.forText(value));
        return !ids.isEmpty();
    }
}
