package io.github.holtsoftware.passwordmanager;

import android.app.PendingIntent;
import android.app.assist.AssistStructure;
import android.content.Intent;
import android.os.Build;
import android.os.CancellationSignal;
import android.service.autofill.AutofillService;
import android.service.autofill.Dataset;
import android.service.autofill.FillCallback;
import android.service.autofill.FillContext;
import android.service.autofill.FillRequest;
import android.service.autofill.FillResponse;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveRequest;
import android.util.Pair;
import android.view.View;
import android.view.ViewStructure;
import android.view.autofill.AutofillId;
import android.widget.RemoteViews;
import java.util.ArrayList;
import java.util.List;

/** Finds login fields in other apps. Offers to open FillActivity, which has the logins; this has none. */
public final class VaultAutofillService extends AutofillService {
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

        ArrayList<AutofillId> usernames = new ArrayList<>(), passwords = new ArrayList<>(), all = new ArrayList<>();
        String origin = "";
        Fields.Kind[] kinds = Fields.choose(fields);
        for (int i = 0; i < kinds.length; ++i) {
            if (kinds[i] == Fields.Kind.NONE)
                continue;
            (kinds[i] == Fields.Kind.PASSWORD ? passwords : usernames).add(ids.get(i));
            all.add(ids.get(i));
            origin = fields.get(i).origin; // the same for all of them
        }
        if (all.isEmpty()) {
            callback.onSuccess(null);
            return;
        }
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
        callback.onSuccess(new FillResponse.Builder().addDataset(item.build()).build());
    }

    @Override public void onSaveRequest(SaveRequest request, SaveCallback callback) {
        callback.onSuccess(); // never asked for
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
