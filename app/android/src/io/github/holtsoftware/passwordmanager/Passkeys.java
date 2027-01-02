package io.github.holtsoftware.passwordmanager;

import java.util.HashMap;
import java.util.Map;

/** The way to the vault's passkeys in platform_android.cpp. Only used on the main thread. */
final class Passkeys {
    // The same as PasskeyQuestion::Problem, and then REFUSED: the website doesn't list the app.
    static final int NONE = 0, LOCKED = 1, INVALID = 2, EXISTS = 3, NOT_FOUND = 4, REFUSED = 5;

    static final class Question {
        int problem;
        String site = "", user = "";
        boolean mustVerify;
        String[] entries = {}, titles = {}, usernames = {};
    }
    interface Asked { void done(int request, Question question); }
    interface Answered { void done(String json); } // empty if it failed

    private static int last = 0;
    private static final Map<Integer, Asked> asked = new HashMap<>();
    private static final Map<Integer, Answered> answered = new HashMap<>();

    private Passkeys() {}

    /**
     * Who asks: a website, from a browser we trust (`origin`, and maybe `hash`), or an app (`app` and its `certificates`),
     * which is then checked with the website. With neither, it only lists what there is, and can't be answered.
     */
    private static native void find(int request, boolean creating, String json, String origin, byte[] hash, String app, byte[][] certificates);
    private static native void answer(int request, String entry, boolean verified);
    private static native void forget(int request);

    static void find(boolean creating, String json, String origin, byte[] hash, String app, byte[][] certificates, Asked done) {
        int request = ++last;
        if (!Device.ready) { // the app isn't running, so the vault can't be unlocked
            Question locked = new Question();
            locked.problem = LOCKED;
            done.done(request, locked);
            return;
        }
        asked.put(request, done);
        find(request, creating, json, origin, hash, app, certificates);
    }

    static void answer(int request, String entry, boolean verified, Answered done) {
        answered.put(request, done);
        answer(request, entry, verified);
    }

    static void drop(int request) {
        asked.remove(request);
        answered.remove(request);
        if (Device.ready)
            forget(request);
    }

    // Called by platform_android.cpp, on another thread.
    static void found(int request, int problem, String site, String user, boolean mustVerify, String[] entries, String[] titles, String[] usernames) {
        Question q = new Question();
        q.problem = problem;
        q.site = site;
        q.user = user;
        q.mustVerify = mustVerify;
        q.entries = entries;
        q.titles = titles;
        q.usernames = usernames;
        Device.onMain(() -> {
            Asked done = asked.remove(request);
            if (done != null)
                done.done(request, q);
        });
    }

    static void made(int request, String json) {
        Device.onMain(() -> {
            Answered done = answered.remove(request);
            if (done != null)
                done.done(json);
        });
    }
}
