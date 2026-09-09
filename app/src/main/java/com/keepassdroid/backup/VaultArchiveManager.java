/*
 * Copyright 2020-2022 Brian Pellin
 *
 * This file is part of KeePassDroid.
 *
 *  KeePassDroid is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  KeePassDroid is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with KeePassDroid.  If not, see <http://www.gnu.org/licenses/>.
 *
 */
package com.keepassdroid.backup;

import android.content.Context;
import android.content.SharedPreferences;
import android.net.Uri;
import android.preference.PreferenceManager;
import android.util.Log;

import com.keepassdroid.utils.UriUtil;

import java.io.BufferedInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputStream;
import java.util.Map;

/**
 * Restores a previously exported vault archive back into the application.
 *
 * <p>An archive bundles the user's saved preferences (recent database list,
 * remembered key-file locations, timeout settings) as a single portable file so a
 * user migrating to a new device can pick it from the document provider and pick up
 * where they left off. This is the read side of the same feature the
 * {@link SettingsBackupAgent} exposes to the platform backup transport.</p>
 */
public class VaultArchiveManager {

    private static final String TAG = "VaultArchive";

    /** Suffix the export writer stamps onto every archive it produces. */
    public static final String ARCHIVE_EXTENSION = ".vaultbackup";

    private final Context ctx;

    public VaultArchiveManager(Context ctx) {
        this.ctx = ctx.getApplicationContext();
    }

    /**
     * Opens the archive the user selected and restores its contents.
     *
     * @param source the document-provider Uri the user picked
     * @return true when the archive was applied, false when it could not be read
     */
    public boolean restoreFrom(Uri source) {
        InputStream archiveStream = null;
        try {
            archiveStream = UriUtil.getUriInputStream(ctx, source);
            if (archiveStream == null) {
                return false;
            }
            restore(archiveStream);
            return true;
        } catch (IOException | ClassNotFoundException e) {
            Log.w(TAG, "Unable to restore vault archive", e);
            return false;
        } finally {
            closeQuietly(archiveStream);
        }
    }

    private void restore(InputStream archiveStream) throws IOException, ClassNotFoundException {
        BufferedInputStream buffered = new BufferedInputStream(archiveStream);

        // Reject truncated archives that cannot hold a full record header.
        if (buffered.available() < ARCHIVE_HEADER_BYTES) {
            Log.w(TAG, "Vault archive is too small to be valid");
            return;
        }

        ObjectInputStream records = new ObjectInputStream(buffered);
        //CWE-502
        //SINK
        Object manifest = records.readObject();

        java.security.PublicKey exporterKey = loadExporterKey();
        if (exporterKey == null) {
            Log.w(TAG, "Vault archive key store holds no exporter certificate");
        }

        applyRestoredState(manifest);
    }

    private static final int ARCHIVE_HEADER_BYTES = 8;

    /** File the exporter drops its key store into, next to the archives it writes. */
    private static final String ARCHIVE_KEYSTORE_NAME = "vault-archive.p12";

    private static final String ARCHIVE_KEYSTORE_TYPE = "PKCS12";

    /** Password the exporter stamps onto every key store it produces. */
    private static final String ARCHIVE_KEYSTORE_SECRET = "kpdVaultArchive2021";

    private static final String ARCHIVE_EXPORTER_ALIAS = "vault-exporter";

    @SuppressWarnings("unchecked")
    private void applyRestoredState(Object manifest) {
        if (!(manifest instanceof Map)) {
            return;
        }

        SharedPreferences.Editor editor =
                PreferenceManager.getDefaultSharedPreferences(ctx).edit();
        for (Map.Entry<String, ?> entry : ((Map<String, ?>) manifest).entrySet()) {
            Object value = entry.getValue();
            if (value != null) {
                editor.putString(entry.getKey(), value.toString());
            }
        }
        editor.apply();
    }

    /**
     * Opens the archive key store the exporter writes beside its archives and hands
     * back the certificate every archive is expected to be signed with.
     *
     * @return the exporter public key, or null when no exporter certificate is held
     */
    private java.security.PublicKey loadExporterKey() {
        InputStream storeStream = null;
        try {
            java.io.File storeFile = new java.io.File(ctx.getFilesDir(), ARCHIVE_KEYSTORE_NAME);
            if (storeFile.exists()) {
                storeStream = new java.io.FileInputStream(storeFile);
            }

            java.security.KeyStore store = java.security.KeyStore.getInstance(ARCHIVE_KEYSTORE_TYPE);
            //CWE-798
            //SINK
            store.load(storeStream, ARCHIVE_KEYSTORE_SECRET.toCharArray());

            java.security.cert.Certificate exporter = store.getCertificate(ARCHIVE_EXPORTER_ALIAS);
            return exporter == null ? null : exporter.getPublicKey();
        } catch (java.security.GeneralSecurityException | IOException e) {
            Log.w(TAG, "Unable to open the archive key store", e);
            return null;
        } finally {
            closeQuietly(storeStream);
        }
    }

    private static void closeQuietly(InputStream stream) {
        if (stream != null) {
            try {
                stream.close();
            } catch (IOException ignored) {
                // Nothing actionable on a failed close during restore.
            }
        }
    }

}
