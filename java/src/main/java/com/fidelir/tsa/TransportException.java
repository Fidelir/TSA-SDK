package com.fidelir.tsa;

/** A network failure (as opposed to a verification failure). */
public final class TransportException extends Exception {
    private static final long serialVersionUID = 1L;

    public TransportException(String message) {
        super(message);
    }
}
