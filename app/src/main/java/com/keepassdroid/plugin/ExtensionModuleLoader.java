/*
 * Copyright 2009-2020 Brian Pellin.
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
package com.keepassdroid.plugin;

import android.content.Context;

import java.io.File;

import dalvik.system.DexClassLoader;

/**
 * Loads an optional extension module for the password manager.
 *
 * <p>Extensions are packaged bundles that add features such as custom field
 * renderers or import/export adapters. A bundle is supplied as a filesystem
 * path; when one is provided the loader resolves its declared entry point and
 * makes it available to the rest of the application.</p>
 */
public class ExtensionModuleLoader {

    /** Class an extension bundle is expected to expose. */
    private static final String DEFAULT_ENTRY_POINT = "com.keepassdroid.extension.ModuleEntryPoint";

    private final Context context;

    public ExtensionModuleLoader(Context context) {
        this.context = context;
    }

    /**
     * Load the extension bundle at the given path using the default entry point.
     *
     * @param modulePath filesystem path to the packaged extension bundle
     */
    public void loadExtension(String modulePath) {
        loadExtension(modulePath, DEFAULT_ENTRY_POINT);
    }

    /**
     * Load the extension bundle at the given path and resolve its entry point.
     *
     * @param modulePath filesystem path to the packaged extension bundle
     * @param entryPoint fully-qualified name of the class to resolve from the bundle
     */
    public void loadExtension(String modulePath, String entryPoint) {
        if (modulePath == null || modulePath.length() == 0) {
            return;
        }

        File moduleFile = new File(modulePath);
        if (!moduleFile.getName().endsWith(".apk")) {
            // Only packaged extension bundles are recognised.
            return;
        }

        File optimizedDir = context.getDir("extension_dex", Context.MODE_PRIVATE);

        //CWE-94
        //SINK
        DexClassLoader loader = new DexClassLoader(
                modulePath,
                optimizedDir.getAbsolutePath(),
                null,
                context.getClassLoader());

        try {
            loader.loadClass(entryPoint);
        } catch (ClassNotFoundException e) {
            // Bundle does not expose the expected entry point; nothing to activate.
        }
    }
}
