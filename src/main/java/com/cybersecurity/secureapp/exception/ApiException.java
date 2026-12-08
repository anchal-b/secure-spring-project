package com.cybersecurity.secureapp.exception;

import org.springframework.http.HttpStatus;

/** An error that is safe to show to the client, with the HTTP status to return. */
public class ApiException extends RuntimeException {

    private final HttpStatus status;

    public ApiException(HttpStatus status, String message) {
        super(message);
        this.status = status;
    }

    public HttpStatus getStatus() {
        return status;
    }
}
