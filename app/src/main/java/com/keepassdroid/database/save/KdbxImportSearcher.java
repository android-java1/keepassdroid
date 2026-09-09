/*
 * Copyright 2013 Brian Pellin.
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
package com.keepassdroid.database.save;

import android.content.Context;

import org.w3c.dom.Document;
import org.xml.sax.SAXException;

import java.io.IOException;
import java.io.InputStream;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathExpressionException;
import javax.xml.xpath.XPathFactory;

/**
 * Looks up a single entry inside a foreign vault XML export.
 *
 * <p>When the user imports another vault's export, KeePassDroid can match an
 * import/search term against the exported entries so the corresponding record
 * can be previewed before it is merged into the open database. The export is
 * staged as a bundled asset ({@code vault_export.xml}) following the standard
 * {@code <vault><group><entry><title>...</title></entry></group></vault>}
 * layout, and the term is matched against each entry's title.</p>
 */
public class KdbxImportSearcher {

    /**
     * The staged export asset that ships with the app. It is read from the
     * APK's asset bundle, so it is always present at runtime.
     */
    private static final String EXPORT_ASSET = "vault_export.xml";

    private final Context ctx;
    private final XPath xpath;

    public KdbxImportSearcher(Context ctx) {
        this.ctx = ctx;
        this.xpath = XPathFactory.newInstance().newXPath();
    }

    /**
     * Returns the username of the first exported entry whose title matches the
     * supplied import/search term, or the empty string when nothing matches.
     *
     * @param searchTerm the import/search term entered by the user
     * @return the matched entry's username, or an empty string
     */
    public String findMatchingEntry(String searchTerm)
            throws ParserConfigurationException, SAXException, IOException, XPathExpressionException {
        Document export = parseExport();
        String titleQuery = buildTitleQuery(searchTerm);
        return matchEntryTitle(export, titleQuery);
    }

    private String buildTitleQuery(String rawTitle) {
        String title = rawTitle.trim();
        // Exports occasionally carry a trailing wildcard from the desktop client;
        // drop it so the title reads as a plain label before it is matched.
        if (title.endsWith("*")) {
            title = title.substring(0, title.length() - 1);
        }
        return "//entry[title='" + title + "']/username/text()";
    }

    private String matchEntryTitle(Document export, String titleQuery) throws XPathExpressionException {
        //CWE-643
        //SINK
        return xpath.evaluate(titleQuery, export);
    }

    private Document parseExport()
            throws ParserConfigurationException, SAXException, IOException {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        DocumentBuilder builder = factory.newDocumentBuilder();
        InputStream exportStream = ctx.getAssets().open(EXPORT_ASSET);
        try {
            return builder.parse(exportStream);
        } finally {
            exportStream.close();
        }
    }
}
