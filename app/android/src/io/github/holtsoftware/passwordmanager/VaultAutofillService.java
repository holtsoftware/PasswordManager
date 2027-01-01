package io.github.holtsoftware.passwordmanager;

import android.app.PendingIntent;
import android.app.assist.AssistStructure;
import android.content.Intent;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.service.autofill.AutofillService;
import android.service.autofill.Dataset;
import android.service.autofill.FillCallback;
import android.service.autofill.FillContext;
import android.service.autofill.FillRequest;
import android.service.autofill.FillResponse;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveInfo;
import android.service.autofill.SaveRequest;
import android.util.Pair;
import android.view.View;
import android.view.ViewStructure;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillValue;
import android.widget.RemoteViews;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Finds login fields in other apps. Offers to open FillActivity, which has the logins; this has none. */
public final class VaultAutofillService extends AutofillService {
    private static final String NEW_PASSWORDS = "new_passwords";
    private static int lastRequest = 0;

    @Override public void onFillRequest(FillRequest request, CancellationSignal cancel, FillCallback callback) {
        List<FillContext> contexts = request.getFillContexts();
        AssistStructure structure = contexts.get(contexts.size() - 1).getStructure();
        String app = structure.getActivityComponent().getPackageName(); // from the system, so it can't be faked
        if (app.equals(getPackageName())) {
            callback.onSuccess(null);
            return;
        }
        List<Fields.Field> fields = new ArrayList<>();
        List<AutofillId> ids = new ArrayList<>();
        for (int i = 0; i < structure.getWindowNodeCount(); ++i)
            collect(structure.getWindowNodeAt(i).getRootViewNode(), app, "", fields, ids);

        ArrayList<AutofillId> usernames = new ArrayList<>(), passwords = new ArrayList<>(), newPasswords = new ArrayList<>(), all = new ArrayList<>();
        String origin = "";
        Fields.Kind[] kinds = Fields.choose(fields);
        for (int i = 0; i < kinds.length; ++i) {
            if (kinds[i] == Fields.Kind.NONE)
                continue;
            (kinds[i] == Fields.Kind.PASSWORD ? passwords : kinds[i] == Fields.Kind.USERNAME ? usernames : newPasswords).add(ids.get(i));
            all.add(ids.get(i));
            origin = fields.get(i).origin; // the same for all of them
        }
        if (all.isEmpty()) {
            callback.onSuccess(null);
            return;
        }
        FillResponse.Builder response = new FillResponse.Builder();
        if (!passwords.isEmpty() || !newPasswords.isEmpty())
            offerToSave(response, app, origin, usernames, passwords, newPasswords);
        if (passwords.isEmpty() && !newPasswords.isEmpty()) { // a new account: there is nothing to fill in yet
            callback.onSuccess(response.build());
            return;
        }
        all.removeAll(newPasswords); // an old password doesn't belong there
        Intent intent = new Intent(this, FillActivity.class)
            .putExtra(FillActivity.APP, app)
            .putExtra(FillActivity.ORIGIN, origin)
            .putParcelableArrayListExtra(FillActivity.USERNAMES, usernames)
            .putParcelableArrayListExtra(FillActivity.PASSWORDS, passwords);
        int flags = PendingIntent.FLAG_CANCEL_CURRENT;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S)
            flags |= PendingIntent.FLAG_MUTABLE; // Android adds to it. It names our own activity, so nobody can redirect it.
        PendingIntent open = PendingIntent.getActivity(this, ++lastRequest, intent, flags);
        RemoteViews label = new RemoteViews(getPackageName(), android.R.layout.simple_list_item_1);
        label.setTextViewText(android.R.id.text1, getString(R.string.fill_from));
        // The item asks, and not the whole response: Android only fills in a single login for an item.
        Dataset.Builder item = new Dataset.Builder(label).setAuthentication(open.getIntentSender());
        for (AutofillId id : all)
            item.setValue(id, null); // FillActivity has the values
        callback.onSuccess(response.addDataset(item.build()).build());
    }

    @Override public void onSaveRequest(SaveRequest request, SaveCallback callback) {
        Bundle state = request.getClientState(); // from offerToSave()
        List<FillContext> contexts = request.getFillContexts();
        Device.note("save: state " + (state != null) + ", contexts " + contexts.size());
        if (state == null || contexts.isEmpty()) {
            callback.onSuccess();
            return;
        }
        Map<AutofillId, String> typed = new HashMap<>();
        for (FillContext context : contexts) // the newest is last
            for (int i = 0; i < context.getStructure().getWindowNodeCount(); ++i)
                values(context.getStructure().getWindowNodeAt(i).getRootViewNode(), typed);
        List<String> usernames = typed(state, FillActivity.USERNAMES, typed);
        usernames.removeIf(String::isEmpty);
        String password = Fields.toSave(typed(state, FillActivity.PASSWORDS, typed), typed(state, NEW_PASSWORDS, typed));
        Device.note("save: texts " + typed.size() + ", usernames " + usernames.size() + ", password " + !password.isEmpty());
        if (password.isEmpty()) {
            callback.onFailure(getString(R.string.save_unclear));
            return;
        }
        Saving.Login login = new Saving.Login(state.getString(FillActivity.APP), state.getString(FillActivity.ORIGIN),
            usernames.isEmpty() ? "" : usernames.get(0), password);
        Saving.start(this, login, () -> openWindow(callback), callback::onSuccess);
    }

    private void openWindow(SaveCallback callback) {
        Intent intent = SaveActivity.intent(this);
        if (Build.VERSION.SDK_INT != 34) {
            PendingIntent open = PendingIntent.getActivity(this, ++lastRequest, intent, PendingIntent.FLAG_CANCEL_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            callback.onSuccess(open.getIntentSender());
            return;
        }
        // Android 14 lets the other app open it, and then blocks that, as it forgets to allow it. This service may be
        // allowed to. If not, the login waits in Saving until the app is opened.
        startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        callback.onSuccess();
    }

    /** Android then asks the user, once the form is sent, unless what is in it was filled in by us. */
    private static void offerToSave(FillResponse.Builder response, String app, String origin, ArrayList<AutofillId> usernames,
                                    ArrayList<AutofillId> passwords, ArrayList<AutofillId> newPasswords) {
        AutofillId needed = (newPasswords.isEmpty() ? passwords : newPasswords).get(0);
        ArrayList<AutofillId> others = new ArrayList<>(usernames);
        others.addAll(passwords);
        others.addAll(newPasswords);
        others.remove(needed);
        int type = SaveInfo.SAVE_DATA_TYPE_PASSWORD | (usernames.isEmpty() ? 0 : SaveInfo.SAVE_DATA_TYPE_USERNAME);
        SaveInfo.Builder save = new SaveInfo.Builder(type, new AutofillId[] {needed}).setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE);
        if (!others.isEmpty())
            save.setOptionalIds(others.toArray(new AutofillId[0]));
        Bundle state = new Bundle();
        state.putString(FillActivity.APP, app);
        state.putString(FillActivity.ORIGIN, origin);
        state.putParcelableArrayList(FillActivity.USERNAMES, usernames);
        state.putParcelableArrayList(FillActivity.PASSWORDS, passwords);
        state.putParcelableArrayList(NEW_PASSWORDS, newPasswords);
        response.setSaveInfo(save.build()).setClientState(state);
    }

    private static void values(AssistStructure.ViewNode node, Map<AutofillId, String> out) {
        AutofillValue value = node.getAutofillValue();
        if (node.getAutofillId() != null && value != null && value.isText())
            out.put(node.getAutofillId(), value.getTextValue().toString());
        for (int i = 0; i < node.getChildCount(); ++i)
            values(node.getChildAt(i), out);
    }

    @SuppressWarnings("deprecation") // the replacement needs Android 13
    private static List<String> typed(Bundle state, String name, Map<AutofillId, String> values) {
        List<String> out = new ArrayList<>();
        ArrayList<AutofillId> ids = state.getParcelableArrayList(name);
        if (ids != null)
            for (AutofillId id : ids)
                out.add(values.getOrDefault(id, ""));
        return out;
    }

    private static void collect(AssistStructure.ViewNode node, String app, String origin, List<Fields.Field> fields, List<AutofillId> ids) {
        if (node.getVisibility() != View.VISIBLE)
            return;
        if (node.getWebDomain() != null)
            origin = Fields.origin(app, node.getWebScheme(), node.getWebDomain());
        if (node.getAutofillType() == View.AUTOFILL_TYPE_TEXT && node.getAutofillId() != null) {
            String type = null, autocomplete = null;
            ViewStructure.HtmlInfo html = node.getHtmlInfo();
            if (html != null && html.getAttributes() != null) {
                type = "";
                for (Pair<String, String> a : html.getAttributes()) {
                    if ("type".equals(a.first))
                        type = a.second == null ? "" : a.second;
                    else if ("autocomplete".equals(a.first))
                        autocomplete = a.second;
                }
            }
            fields.add(new Fields.Field(Fields.kind(node.getAutofillHints(), node.getInputType(), type, autocomplete), origin, node.isFocused()));
            ids.add(node.getAutofillId());
        }
        for (int i = 0; i < node.getChildCount(); ++i)
            collect(node.getChildAt(i), app, origin, fields, ids);
    }
}
