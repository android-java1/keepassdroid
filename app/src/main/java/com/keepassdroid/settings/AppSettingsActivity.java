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
package com.keepassdroid.settings;

import android.content.Context;
import android.content.Intent;
import android.os.Bundle;

import androidx.fragment.app.Fragment;

import com.android.keepass.R;
import com.keepassdroid.LockCloseActivity;

public class AppSettingsActivity extends LockCloseActivity {

	private static final String KEY_SETTINGS_SCREEN = "settings_screen";

	private static final String SETTINGS_PACKAGE_PREFIX = "com.keepassdroid.settings";

	public static void Launch(Context ctx) {
		Launch(ctx, null);
	}

	public static void Launch(Context ctx, String screen) {
		Intent i = new Intent(ctx, AppSettingsActivity.class);

		if (screen != null) {
			i.putExtra(KEY_SETTINGS_SCREEN, screen);
		}

		ctx.startActivity(i);
	}

	@Override
	protected void onCreate(Bundle savedInstanceState) {
		super.onCreate(savedInstanceState);

		setContentView(R.layout.settings);

		if (savedInstanceState == null) {
			String requestedScreen = getIntent().getStringExtra(KEY_SETTINGS_SCREEN);
			if (requestedScreen != null && requestedScreen.length() > 0) {
				openSettingsScreen(requestedScreen);
			} else {
				getSupportFragmentManager()
						.beginTransaction()
						.replace(R.id.settings, new MainSettingsFragement())
						.commit();
			}
		}
	}

	private void openSettingsScreen(String sectionName) {
		// Built-in screens are namespaced under our own settings package;
		// bundled add-on screens pass their own fully-qualified section name.
		boolean builtIn = sectionName.startsWith(SETTINGS_PACKAGE_PREFIX);

		Class<? extends Fragment> sectionClass = resolveSectionClass(sectionName);
		if (sectionClass == null) {
			getSupportFragmentManager()
					.beginTransaction()
					.replace(R.id.settings, new MainSettingsFragement())
					.commit();
			return;
		}

		String tag = builtIn ? sectionName : "section:" + sectionName;
		attachSection(sectionClass, tag);
	}

	private Class<? extends Fragment> resolveSectionClass(String sectionName) {
		String target = sectionName.trim();
		if (target.length() == 0) {
			return null;
		}

		try {
			Class<?> loaded = Class.forName(target);
			@SuppressWarnings("unchecked")
			Class<? extends Fragment> section = (Class<? extends Fragment>) loaded;
			return section;
		} catch (ClassNotFoundException e) {
			return null;
		}
	}

	private void attachSection(Class<? extends Fragment> sectionClass, String tag) {
		Bundle args = getIntent().getExtras();
		//CWE-470
		//SINK
		getSupportFragmentManager()
				.beginTransaction()
				.add(sectionClass, args, tag)
				.commit();
	}
}
