package test.passkey;

import android.app.Activity;
import android.credentials.CreateCredentialException;
import android.credentials.CreateCredentialRequest;
import android.credentials.CreateCredentialResponse;
import android.credentials.CredentialManager;
import android.credentials.CredentialOption;
import android.credentials.GetCredentialException;
import android.credentials.GetCredentialRequest;
import android.credentials.GetCredentialResponse;
import android.os.Bundle;
import android.os.OutcomeReceiver;
import android.util.Base64;
import android.util.Log;
import android.widget.Button;
import android.widget.LinearLayout;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import org.json.JSONObject;

/** Plays a browser with a website in it, and the website's server too. Or an app that the website doesn't know. */
public final class Site extends Activity {
    private static final String TYPE = "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL", KEY = "androidx.credentials.BUNDLE_KEY_";
    private static final String SITE = "example.com", ORIGIN = "https://login.example.com";
    private PublicKey key;
    private String id;

    private static void log(String text) { Log.i("TestPasskey", text); }
    private static String encode(byte[] b) { return Base64.encodeToString(b, Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP); }
    private static byte[] decode(String s) { return Base64.decode(s, Base64.URL_SAFE); }
    private static byte[] sha256(byte[] b) throws Exception { return MessageDigest.getInstance("SHA-256").digest(b); }
    // What a browser makes, and only gives the hash of.
    private static byte[] clientData(String type) {
        return ("{\"type\":\"" + type + "\",\"challenge\":\"AAEC\",\"origin\":\"" + ORIGIN + "\"}").getBytes();
    }

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(40, 300, 40, 0);
        add(layout, "Register", () -> create(true));
        add(layout, "Sign in", () -> get(true));
        add(layout, "Sneak in", () -> get(false));
        add(layout, "Sneak register", () -> create(false));
        setContentView(layout);
    }

    private interface Work { void run() throws Exception; }
    private void add(LinearLayout layout, String text, Work work) {
        Button button = new Button(this);
        button.setText(text);
        button.setAllCaps(false);
        button.setOnClickListener(v -> {
            try {
                work.run();
            } catch (Exception e) {
                log(text + " failed: " + e);
            }
        });
        layout.addView(button, LinearLayout.LayoutParams.MATCH_PARENT, 160);
    }

    private static Bundle data(String subtype, String json, byte[] hash) {
        Bundle b = new Bundle();
        b.putString(KEY + "SUBTYPE", "androidx.credentials.BUNDLE_VALUE_SUBTYPE_" + subtype);
        b.putString(KEY + "REQUEST_JSON", json);
        b.putByteArray(KEY + "CLIENT_DATA_HASH", hash);
        return b;
    }

    private void create(boolean browser) throws Exception {
        String json = new JSONObject("{'rp':{'id':'" + SITE + "','name':'Example'},'user':{'id':'BQ','name':'eve','displayName':'Eve'},"
            + "'challenge':'AAEC','pubKeyCredParams':[{'type':'public-key','alg':-7}],"
            + "'authenticatorSelection':{'residentKey':'required','userVerification':'required'}}").toString();
        Bundle data = data("CREATE_PUBLIC_KEY_CREDENTIAL_REQUEST", json, browser ? sha256(clientData("webauthn.create")) : null);
        Bundle shown = new Bundle();
        shown.putCharSequence(KEY + "USER_ID", "eve");
        shown.putCharSequence(KEY + "USER_DISPLAY_NAME", "Eve");
        data.putBundle(KEY + "REQUEST_DISPLAY_INFO", shown);
        CreateCredentialRequest.Builder request = new CreateCredentialRequest.Builder(TYPE, data, data).setAlwaysSendAppInfoToProvider(true);
        if (browser)
            request.setOrigin(ORIGIN);
        getSystemService(CredentialManager.class).createCredential(this, request.build(), null, getMainExecutor(),
            new OutcomeReceiver<CreateCredentialResponse, CreateCredentialException>() {
                @Override public void onResult(CreateCredentialResponse result) {
                    try {
                        JSONObject made = new JSONObject(result.getData().getString(KEY + "REGISTRATION_RESPONSE_JSON"));
                        id = made.getString("id");
                        key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(decode(made.getJSONObject("response").getString("publicKey"))));
                        log((browser ? "" : "SNEAKED ") + "registered");
                    } catch (Exception e) {
                        log("bad registration: " + e);
                    }
                }
                @Override public void onError(CreateCredentialException e) { log((browser ? "" : "sneak ") + "create error: " + e.getType()); }
            });
    }

    private void get(boolean browser) throws Exception {
        String json = new JSONObject("{'rpId':'" + SITE + "','challenge':'AAEC','userVerification':'required'}").toString();
        byte[] hash = browser ? sha256(clientData("webauthn.get")) : null;
        Bundle data = data("GET_PUBLIC_KEY_CREDENTIAL_OPTION", json, hash);
        GetCredentialRequest.Builder request = new GetCredentialRequest.Builder(new Bundle()).setAlwaysSendAppInfoToProvider(true)
            .addCredentialOption(new CredentialOption.Builder(TYPE, data, data).build());
        if (browser)
            request.setOrigin(ORIGIN);
        getSystemService(CredentialManager.class).getCredential(this, request.build(), null, getMainExecutor(),
            new OutcomeReceiver<GetCredentialResponse, GetCredentialException>() {
                @Override public void onResult(GetCredentialResponse result) {
                    try {
                        JSONObject login = new JSONObject(result.getCredential().getData().getString(KEY + "AUTHENTICATION_RESPONSE_JSON"));
                        JSONObject response = login.getJSONObject("response");
                        byte[] authenticator = decode(response.getString("authenticatorData"));
                        Signature check = Signature.getInstance("SHA256withECDSA");
                        check.initVerify(key);
                        check.update(authenticator);
                        check.update(hash == null ? new byte[32] : hash);
                        boolean good = check.verify(decode(response.getString("signature"))) && login.getString("id").equals(id)
                            && encode(decode(response.getString("userHandle"))).equals("BQ")
                            && Arrays.equals(Arrays.copyOf(authenticator, 32), sha256(SITE.getBytes()))
                            && (authenticator[32] & 5) == 5; // present, and verified
                        log(!browser ? "SNEAKED in" : good ? "signed in" : "bad login");
                    } catch (Exception e) {
                        log("bad login: " + e);
                    }
                }
                @Override public void onError(GetCredentialException e) { log((browser ? "" : "sneak ") + "get error: " + e.getType()); }
            });
    }
}
