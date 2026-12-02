package com.fidelir.tsa;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;

/** Allowed digest algorithms. */
enum HashSpec {
    SHA256("sha256", "SHA-256", Oid.SHA256, 32),
    SHA384("sha384", "SHA-384", Oid.SHA384, 48),
    SHA512("sha512", "SHA-512", Oid.SHA512, 64);

    final String id;
    final String label;
    final String oid;
    final int size;

    HashSpec(String id, String label, String oid, int size) {
        this.id = id;
        this.label = label;
        this.oid = oid;
        this.size = size;
    }

    static HashSpec byName(String name) {
        if (name == null) return null;
        String n = name.toLowerCase(Locale.ROOT);
        for (HashSpec h : values()) {
            if (h.id.equals(n)) return h;
        }
        return null;
    }

    static HashSpec byOid(String oid) {
        for (HashSpec h : values()) {
            if (h.oid.equals(oid)) return h;
        }
        return null;
    }

    static MessageDigest md(String jcaName) {
        try {
            return MessageDigest.getInstance(jcaName);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    MessageDigest md() {
        return md(label);
    }

    byte[] digest(byte[] data) {
        return md().digest(data);
    }

    static byte[] sha1(byte[] data) {
        return md("SHA-1").digest(data);
    }

    /** Exactly one of data / stream / digest; the stream is read to EOF and never closed. */
    byte[] hashInput(byte[] data, InputStream stream, byte[] digest) throws Der.InputReadException {
        if (digest != null) return digest.clone();
        if (data != null) return digest(data);
        MessageDigest h = md();
        byte[] buf = new byte[64 * 1024];
        try {
            int n;
            while ((n = stream.read(buf)) > 0) h.update(buf, 0, n);
        } catch (IOException | RuntimeException e) {
            throw new Der.InputReadException("Cannot read input stream: " + e.getMessage());
        }
        return h.digest();
    }
}
