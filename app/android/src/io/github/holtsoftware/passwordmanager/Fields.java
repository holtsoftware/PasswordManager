package io.github.holtsoftware.passwordmanager;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Decides what may be filled in where. Uses nothing from Android, so it can be tested anywhere. */
final class Fields {
    enum Kind { NONE, TEXT, USERNAME, PASSWORD }

    /** One input field on the screen. */
    static final class Field {
        final Kind kind;
        final String origin; // the website it's on, or "" in an app
        final boolean focused;

        Field(Kind kind, String origin, boolean focused) {
            this.kind = kind;
            this.origin = origin;
            this.focused = focused;
        }
    }

    // Only these are believed about which website they show. Any other app could claim to be showing your bank.
    private static final Set<String> BROWSERS = new HashSet<>(Arrays.asList(
        "com.android.chrome", "com.chrome.beta", "com.chrome.dev", "org.chromium.chrome", "com.microsoft.emmx",
        "org.mozilla.firefox", "org.mozilla.firefox_beta", "org.mozilla.fenix", "org.mozilla.focus",
        "com.brave.browser", "com.opera.browser", "com.vivaldi.browser", "com.duckduckgo.mobile.android",
        "com.sec.android.app.sbrowser"));

    private static final int CLASS = 0x0f, VARIATION = 0xff0, CLASS_TEXT = 1, CLASS_NUMBER = 2; // android.text.InputType

    private Fields() {}

    static boolean isBrowser(String app) { return BROWSERS.contains(app); }

    /** The website, or "" if there is none or the app isn't trusted to say so. */
    static String origin(String app, String scheme, String domain) {
        if (!isBrowser(app) || domain == null || domain.isEmpty())
            return "";
        return (scheme == null || scheme.isEmpty() ? "https" : scheme) + "://" + domain;
    }

    /** `hints` are the app's or website's own names for the field. `htmlType` is null outside websites. */
    static Kind kind(String[] hints, int inputType, String htmlType, String htmlAutocomplete) {
        StringBuilder all = new StringBuilder();
        if (hints != null)
            for (String h : hints)
                all.append(' ').append(h);
        if (htmlAutocomplete != null)
            all.append(' ').append(htmlAutocomplete);
        boolean username = false, password = false;
        for (String h : all.toString().toLowerCase(Locale.ROOT).trim().split("\\s+")) {
            switch (h) {
            case "new-password": case "newpassword": case "one-time-code": case "smsotpcode": case "2faappotpcode":
                return Kind.NONE; // an old password doesn't belong there
            case "password": case "current-password":
                password = true;
                break;
            case "username": case "email": case "emailaddress":
                username = true;
                break;
            default:
            }
        }
        if (password)
            return Kind.PASSWORD;
        if (htmlType != null) {
            switch (htmlType.toLowerCase(Locale.ROOT)) {
            case "password": return Kind.PASSWORD;
            case "email": return Kind.USERNAME;
            case "text": case "tel": case "": return username ? Kind.USERNAME : Kind.TEXT;
            default: return Kind.NONE;
            }
        }
        int variation = inputType & VARIATION;
        if ((inputType & CLASS) == CLASS_TEXT) {
            if (variation == 0x80 || variation == 0x90 || variation == 0xe0) // password, visible password, web password
                return Kind.PASSWORD;
            if (variation == 0x20 || variation == 0xd0) // e-mail address
                return Kind.USERNAME;
            return username ? Kind.USERNAME : Kind.TEXT;
        }
        if ((inputType & CLASS) == CLASS_NUMBER && variation == 0x10)
            return Kind.NONE; // a PIN
        return username ? Kind.USERNAME : Kind.NONE;
    }

    /**
     * What to fill, in the order of `fields`: USERNAME, PASSWORD or NONE for each. Only fields of the same website
     * as the one the user is in, as a page can contain frames from others.
     */
    static Kind[] choose(List<Field> fields) {
        Kind[] out = new Kind[fields.size()];
        Arrays.fill(out, Kind.NONE);
        String origin = null;
        for (Field f : fields)
            if (f.focused)
                origin = f.origin;
        if (origin == null)
            return out;
        boolean username = false;
        int firstPassword = -1;
        for (int i = 0; i < out.length; ++i) {
            Field f = fields.get(i);
            if (!f.origin.equals(origin) || (f.kind != Kind.USERNAME && f.kind != Kind.PASSWORD))
                continue;
            out[i] = f.kind;
            username |= f.kind == Kind.USERNAME;
            if (f.kind == Kind.PASSWORD && firstPassword < 0)
                firstPassword = i;
        }
        // Without a marked username field, it's the text field just before the password.
        for (int i = firstPassword - 1; !username && i >= 0; --i) {
            if (fields.get(i).kind == Kind.TEXT && fields.get(i).origin.equals(origin)) {
                out[i] = Kind.USERNAME;
                break;
            }
        }
        return out;
    }
}
