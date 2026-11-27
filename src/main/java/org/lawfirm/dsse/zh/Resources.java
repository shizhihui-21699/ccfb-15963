package org.lawfirm.dsse.zh;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.zip.GZIPInputStream;

/** Loads gzip-compressed TSV resources from the classpath. */
public final class Resources {

    private Resources() {
    }

    public static BufferedReader openGz(String classpath) {
        InputStream in = Resources.class.getResourceAsStream(classpath);
        if (in == null) {
            throw new IllegalStateException("missing classpath resource: " + classpath);
        }
        try {
            return new BufferedReader(new InputStreamReader(
                    new GZIPInputStream(in), StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static BufferedReader open(String classpath) {
        InputStream in = Resources.class.getResourceAsStream(classpath);
        if (in == null) {
            throw new IllegalStateException("missing classpath resource: " + classpath);
        }
        return new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
    }
}
