package io.github.holtsoftware.passwordmanager;

import android.app.Activity;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.ParcelFileDescriptor;
import android.print.PageRange;
import android.print.PrintAttributes;
import android.print.PrintDocumentAdapter;
import android.print.PrintDocumentInfo;
import android.print.PrintManager;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.Arrays;

/** Hands a finished PDF to Android's print screen. It stays in memory on our side. */
final class Printing extends PrintDocumentAdapter {
    private final byte[] pdf;
    private final String name;

    private Printing(byte[] pdf, String name) {
        this.pdf = pdf;
        this.name = name;
    }

    /** Called from platform_android.cpp. */
    static void print(Activity activity, byte[] pdf, String name) {
        Device.onMain(() -> {
            PrintManager manager = activity.getSystemService(PrintManager.class);
            if (manager != null)
                manager.print(name, new Printing(pdf, name), new PrintAttributes.Builder()
                        .setMediaSize(PrintAttributes.MediaSize.ISO_A4).build());
        });
    }

    @Override public void onLayout(PrintAttributes before, PrintAttributes now, CancellationSignal cancel,
            LayoutResultCallback callback, Bundle extras) {
        if (cancel.isCanceled()) {
            callback.onLayoutCancelled();
            return;
        }
        callback.onLayoutFinished(new PrintDocumentInfo.Builder(name + ".pdf")
                .setContentType(PrintDocumentInfo.CONTENT_TYPE_DOCUMENT).setPageCount(1).build(), false);
    }

    @Override public void onWrite(PageRange[] pages, ParcelFileDescriptor destination, CancellationSignal cancel,
            WriteResultCallback callback) {
        try (FileOutputStream out = new FileOutputStream(destination.getFileDescriptor())) {
            out.write(pdf);
            callback.onWriteFinished(new PageRange[] {PageRange.ALL_PAGES});
        } catch (IOException e) {
            callback.onWriteFailed(null);
        }
    }

    @Override public void onFinish() { Arrays.fill(pdf, (byte) 0); }
}
