package com.demo.upimesh.core;

/** A refused request: HTTP status, stable error code and a readable message. */
public final class ApiException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    public final int status;
    public final String code;

    public ApiException(int status, String code, String message) {
        super(message);
        this.status = status;
        this.code = code;
    }
}
