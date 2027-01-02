package io.github.holtsoftware.passwordmanager;

import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;
import android.provider.DocumentsContract;
import android.provider.DocumentsContract.Document;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;

/**
 * A folder that the user chose in Android's own picker, for vaults that another app syncs. Called from
 * platform_android.cpp, in the background. Everything returns null or false on failure.
 */
final class Folder {
    private static final int MAX_FILE = 64 << 20;
    private static final String[] COLUMNS = {Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE,
        Document.COLUMN_SIZE, Document.COLUMN_LAST_MODIFIED};

    private Folder() {}

    /** Keeps the access after a restart. The address to use from now on, or null without permission to write. */
    static String keep(Context context, String address) {
        try {
            Uri uri = Uri.parse(address);
            uri = DocumentsContract.buildTreeDocumentUri(uri.getAuthority(), DocumentsContract.getTreeDocumentId(uri));
            context.getContentResolver().takePersistableUriPermission(uri,
                Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
            return uri.toString();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static Uri document(Uri tree, String id) {
        return DocumentsContract.buildDocumentUriUsingTree(tree, id.isEmpty() ? DocumentsContract.getTreeDocumentId(tree) : id);
    }

    /** For each file: its ID, name, "folder" or "", size, and time. */
    static String[] list(Context context, String address, String folder) {
        try {
            Uri tree = Uri.parse(address);
            Uri children = DocumentsContract.buildChildDocumentsUriUsingTree(tree,
                folder.isEmpty() ? DocumentsContract.getTreeDocumentId(tree) : folder);
            for (int attempt = 0; attempt < 10; ++attempt) {
                try (Cursor c = context.getContentResolver().query(children, COLUMNS, null, null, null)) {
                    if (c == null)
                        return null;
                    Bundle extras = c.getExtras();
                    if (extras != null && extras.getString(DocumentsContract.EXTRA_ERROR) != null)
                        return null;
                    if (extras == null || !extras.getBoolean(DocumentsContract.EXTRA_LOADING)) {
                        ArrayList<String> out = new ArrayList<>();
                        while (c.moveToNext()) {
                            out.add(c.getString(0));
                            out.add(c.getString(1) == null ? "" : c.getString(1));
                            out.add(Document.MIME_TYPE_DIR.equals(c.getString(2)) ? "folder" : "");
                            out.add(Long.toString(c.isNull(3) ? 0 : c.getLong(3)));
                            out.add(Long.toString(c.isNull(4) ? 0 : c.getLong(4)));
                        }
                        return out.toArray(new String[0]);
                    }
                }
                Thread.sleep(500); // it only has a part of the list so far
            }
        } catch (Exception e) {
            if (e instanceof InterruptedException)
                Thread.currentThread().interrupt();
        }
        return null;
    }

    static byte[] read(Context context, String address, String id) {
        try (InputStream in = context.getContentResolver().openInputStream(document(Uri.parse(address), id))) {
            if (in == null)
                return null;
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[16384];
            for (int n; (n = in.read(buffer)) > 0; ) {
                out.write(buffer, 0, n);
                if (out.size() > MAX_FILE)
                    return null;
            }
            return out.toByteArray();
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    static boolean write(Context context, String address, String id, byte[] data) {
        ContentResolver resolver = context.getContentResolver();
        try (ParcelFileDescriptor file = resolver.openFileDescriptor(document(Uri.parse(address), id), "wt")) {
            if (file == null)
                return false;
            try (OutputStream out = new ParcelFileDescriptor.AutoCloseOutputStream(file)) {
                out.write(data);
                out.flush();
                try {
                    file.getFileDescriptor().sync();
                } catch (IOException e) {
                    // not every app that offers folders can do this
                }
            }
            return true;
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    static String create(Context context, String address, String folder, String name, boolean isFolder) {
        try {
            Uri made = DocumentsContract.createDocument(context.getContentResolver(), document(Uri.parse(address), folder),
                isFolder ? Document.MIME_TYPE_DIR : "application/octet-stream", name);
            return made == null ? null : DocumentsContract.getDocumentId(made);
        } catch (IOException | RuntimeException e) {
            return null;
        }
    }

    static boolean remove(Context context, String address, String id) {
        try {
            return DocumentsContract.deleteDocument(context.getContentResolver(), document(Uri.parse(address), id));
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }
}
