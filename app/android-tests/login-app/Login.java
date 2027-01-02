package test.login;

import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.util.Log;
import android.view.autofill.AutofillManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;

/** A login page for trying autofill in the emulator. Logs what was filled in. */
public final class Login extends Activity {
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(40, 300, 40, 0);
        EditText user = new EditText(this), password = new EditText(this);
        user.setHint("User");
        user.setInputType(InputType.TYPE_CLASS_TEXT);
        password.setHint("Password");
        password.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        Button ok = new Button(this);
        ok.setText("Log in");
        ok.setOnClickListener(v -> {
            Log.i("TestLogin", "user=" + user.getText() + " password=" + password.getText());
            getSystemService(AutofillManager.class).commit(); // the form is sent, so Android may ask to save it
        });
        layout.addView(user, LinearLayout.LayoutParams.MATCH_PARENT, 160);
        layout.addView(password, LinearLayout.LayoutParams.MATCH_PARENT, 160);
        layout.addView(ok, LinearLayout.LayoutParams.MATCH_PARENT, 160);
        setContentView(layout);
    }
}
