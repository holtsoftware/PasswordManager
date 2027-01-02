package io.github.holtsoftware.passwordmanager;

import io.github.holtsoftware.passwordmanager.Fields.Field;
import io.github.holtsoftware.passwordmanager.Fields.Kind;
import java.util.Arrays;
import java.util.Collections;

/** Plain Java, so it runs without Android: see packaging/android/test-java.sh */
public final class FieldsTest {
    private static int checks = 0;

    private static void same(Object expected, Object actual) {
        ++checks;
        if (!expected.equals(actual))
            throw new AssertionError("expected " + expected + ", got " + actual);
    }
    private static void chosen(String expected, Field... fields) {
        same(expected, Arrays.toString(Fields.choose(Arrays.asList(fields))));
    }
    private static void saved(String expected, String... typed) {
        same(expected, Fields.toSave(Arrays.asList(typed), Collections.emptyList()));
    }
    private static Field field(Kind kind, String origin) { return new Field(kind, origin, false); }
    private static Field focused(Kind kind, String origin) { return new Field(kind, origin, true); }

    public static void main(String[] args) {
        // Only browsers are believed about the website.
        same("https://example.com", Fields.origin("com.android.chrome", "https", "example.com"));
        same("http://example.com", Fields.origin("org.mozilla.firefox", "http", "example.com"));
        same("https://example.com", Fields.origin("com.android.chrome", null, "example.com"));
        same("", Fields.origin("com.evil.app", "https", "bank.com"));
        same("", Fields.origin("com.android.chrome.evil", "https", "bank.com"));
        same("", Fields.origin("com.android.chrome", "https", null));

        String[] none = null;
        same(Kind.PASSWORD, Fields.kind(new String[] {"password"}, 0, null, null));
        same(Kind.USERNAME, Fields.kind(new String[] {"emailAddress"}, 0x01, null, null));
        same(Kind.PASSWORD, Fields.kind(none, 0x81, null, null));
        same(Kind.PASSWORD, Fields.kind(none, 0x91, null, null));
        same(Kind.PASSWORD, Fields.kind(none, 0xe1, null, null));
        same(Kind.USERNAME, Fields.kind(none, 0x21, null, null));
        same(Kind.TEXT, Fields.kind(none, 0x01, null, null));
        same(Kind.NONE, Fields.kind(none, 0x12, null, null)); // a PIN
        same(Kind.NONE, Fields.kind(none, 0x03, null, null)); // a phone number
        same(Kind.PASSWORD, Fields.kind(none, 0, "password", null));
        same(Kind.PASSWORD, Fields.kind(none, 0, "password", "section-a current-password"));
        same(Kind.USERNAME, Fields.kind(none, 0, "text", "username webauthn"));
        same(Kind.USERNAME, Fields.kind(none, 0, "EMAIL", null));
        same(Kind.NONE, Fields.kind(none, 0, "checkbox", null));
        same(Kind.NEW_PASSWORD, Fields.kind(none, 0, "password", "new-password")); // choosing a new one
        same(Kind.NEW_PASSWORD, Fields.kind(new String[] {"newPassword"}, 0x81, null, null));
        same(Kind.NONE, Fields.kind(none, 0, "text", "one-time-code"));

        String a = "https://a.com", b = "https://b.com";
        chosen("[USERNAME, PASSWORD]", focused(Kind.USERNAME, a), field(Kind.PASSWORD, a));
        chosen("[NONE, USERNAME, PASSWORD]", field(Kind.TEXT, a), field(Kind.TEXT, a), focused(Kind.PASSWORD, a));
        chosen("[NONE, USERNAME, PASSWORD]", field(Kind.TEXT, a), field(Kind.USERNAME, a), focused(Kind.PASSWORD, a));
        chosen("[USERNAME]", focused(Kind.USERNAME, a)); // sign-in pages that ask for the password later
        chosen("[NONE]", focused(Kind.TEXT, a)); // such as a search box
        chosen("[NONE, NONE]", field(Kind.USERNAME, a), field(Kind.PASSWORD, a)); // the user is somewhere else
        // Never into a frame from another website.
        chosen("[USERNAME, PASSWORD, NONE, NONE]", focused(Kind.USERNAME, a), field(Kind.PASSWORD, a),
            field(Kind.USERNAME, b), field(Kind.PASSWORD, b));
        chosen("[NONE, PASSWORD]", field(Kind.TEXT, b), focused(Kind.PASSWORD, a));
        // A new account, and changing a password.
        chosen("[USERNAME, NEW_PASSWORD, NEW_PASSWORD]", focused(Kind.TEXT, a), field(Kind.NEW_PASSWORD, a), field(Kind.NEW_PASSWORD, a));
        chosen("[PASSWORD, NEW_PASSWORD, NONE]", focused(Kind.PASSWORD, a), field(Kind.NEW_PASSWORD, a), field(Kind.NEW_PASSWORD, b));
        saved("one", "one");
        saved("new", "new", "new");
        saved("new", "old", "new", "new");
        saved("", "old", "new"); // or the other way round?
        saved("", "old", "new", "typo");
        saved("");
        saved("", "", "");
        same("new", Fields.toSave(Arrays.asList("old"), Arrays.asList("new", "")));
        same("", Fields.toSave(Arrays.asList("old"), Arrays.asList("", ""))); // not the old one
        same("[]", Arrays.toString(Fields.choose(Collections.emptyList())));
        System.out.println("All " + checks + " checks passed");
    }
}
