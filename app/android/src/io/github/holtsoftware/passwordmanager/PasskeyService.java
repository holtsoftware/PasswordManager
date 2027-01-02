package io.github.holtsoftware.passwordmanager;

import android.annotation.TargetApi;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.Build;
import android.os.CancellationSignal;
import android.os.OutcomeReceiver;
import androidx.credentials.exceptions.ClearCredentialException;
import androidx.credentials.exceptions.CreateCredentialException;
import androidx.credentials.exceptions.CreateCredentialUnknownException;
import androidx.credentials.exceptions.GetCredentialException;
import androidx.credentials.provider.AuthenticationAction;
import androidx.credentials.provider.BeginCreateCredentialRequest;
import androidx.credentials.provider.BeginCreateCredentialResponse;
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest;
import androidx.credentials.provider.BeginGetCredentialOption;
import androidx.credentials.provider.BeginGetCredentialRequest;
import androidx.credentials.provider.BeginGetCredentialResponse;
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption;
import androidx.credentials.provider.CreateEntry;
import androidx.credentials.provider.CredentialEntry;
import androidx.credentials.provider.CredentialProviderService;
import androidx.credentials.provider.ProviderClearCredentialStateRequest;
import androidx.credentials.provider.PublicKeyCredentialEntry;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** Tells Android which passkeys there are. Android shows them, and opens PasskeyActivity for the one that is chosen. */
@TargetApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
public final class PasskeyService extends CredentialProviderService {
    private static int lastRequest = 0;

    interface Listed { void done(BeginGetCredentialResponse response); } // null if the vault is locked

    private static PendingIntent open(Context context, String action, String entry) {
        Intent intent = new Intent(context, PasskeyActivity.class).setAction(action).putExtra(PasskeyActivity.ENTRY, entry);
        // Android adds the request to it. It names our own activity, so nobody can redirect it.
        return PendingIntent.getActivity(context, ++lastRequest, intent, PendingIntent.FLAG_MUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
    }

    /** The passkeys for a request. The app that asks doesn't see them, only Android's own window. */
    static void list(Context context, BeginGetCredentialRequest request, Listed listed) {
        List<BeginGetPublicKeyCredentialOption> options = new ArrayList<>();
        for (BeginGetCredentialOption option : request.getBeginGetCredentialOptions())
            if (option instanceof BeginGetPublicKeyCredentialOption)
                options.add((BeginGetPublicKeyCredentialOption) option);
        next(context, options, new ArrayList<>(), listed);
    }

    private static void next(Context context, List<BeginGetPublicKeyCredentialOption> options, List<CredentialEntry> found, Listed listed) {
        if (options.isEmpty()) {
            listed.done(new BeginGetCredentialResponse.Builder().setCredentialEntries(found).build());
            return;
        }
        BeginGetPublicKeyCredentialOption option = options.remove(0);
        Passkeys.find(false, option.getRequestJson(), null, null, null, null, (request, q) -> {
            Passkeys.drop(request);
            if (q.problem == Passkeys.LOCKED) {
                listed.done(null);
                return;
            }
            for (int i = 0; i < q.entries.length; ++i) {
                String user = q.usernames[i].isEmpty() ? q.titles[i] : q.usernames[i];
                found.add(new PublicKeyCredentialEntry.Builder(context, user, open(context, PasskeyActivity.GET, q.entries[i]), option)
                    .setDisplayName(q.titles[i])
                    .setAutoSelectAllowed(false)
                    .build());
            }
            next(context, options, found, listed);
        });
    }

    @Override public void onBeginGetCredentialRequest(BeginGetCredentialRequest request, CancellationSignal cancel,
            OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException> callback) {
        Device.onMain(() -> list(this, request, response -> {
            if (!cancel.isCanceled())
                callback.onResult(response != null ? response : new BeginGetCredentialResponse.Builder()
                    .setAuthenticationActions(Collections.singletonList(
                        new AuthenticationAction(getString(R.string.passkey_unlock), open(this, PasskeyActivity.UNLOCK, ""))))
                    .build());
        }));
    }

    @Override public void onBeginCreateCredentialRequest(BeginCreateCredentialRequest request, CancellationSignal cancel,
            OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException> callback) {
        if (!(request instanceof BeginCreatePublicKeyCredentialRequest)) {
            callback.onError(new CreateCredentialUnknownException());
            return;
        }
        Device.onMain(() -> callback.onResult(new BeginCreateCredentialResponse.Builder()
            .addCreateEntry(new CreateEntry.Builder(getString(R.string.passkey_account), open(this, PasskeyActivity.CREATE, "")).build())
            .build()));
    }

    @Override public void onClearCredentialStateRequest(ProviderClearCredentialStateRequest request, CancellationSignal cancel,
            OutcomeReceiver<Void, ClearCredentialException> callback) {
        callback.onResult(null); // nothing is remembered
    }
}
