/*
 * Copyright (c) 2017 OnGres, Inc.
 * SPDX-License-Identifier: BSD-2-Clause
 */

package com.ongres.scram.common.exception;

import java.util.Locale;

/**
 * This class specifies an error that occurred during authentication exchange in a
 * {@code server-final-message}.
 *
 * <p>It is sent by the server in its {@code server-final-message} and can help diagnose the reason
 * for the authentication exchange failure.
 */
public class ScramServerErrorException extends ScramException {

  private static final long serialVersionUID = 1L;

  private static final int MAX_MESSAGE_VALUE_LENGTH = 100;

  /**
   * {@code server-error-value}.
   */
  private final String serverError;

  /**
   * Constructs a new instance of ScramServerErrorException with a detailed message.
   *
   * @param serverError The SCRAM error in the message
   */
  public ScramServerErrorException(String serverError) {
    super(buildMessage(serverError));
    this.serverError = serverError;
  }

  /**
   * Constructs a new instance of ScramServerErrorException with a detailed message and a root
   * cause.
   *
   * @param serverError The SCRAM error in the message
   * @param ex The root exception
   */
  public ScramServerErrorException(String serverError, Throwable ex) {
    super(buildMessage(serverError), ex);
    this.serverError = serverError;
  }

  private static String buildMessage(String serverError) {
    String description = ServerErrorValue.getErrorMessage(serverError);
    if (description != null) {
      return serverError + ": " + description;
    }
    String otherError = ServerErrorValue.getErrorMessage("other-error");
    return escape(serverError) + ": " + otherError;
  }

  /**
   * Makes a value sent by the server safe to be logged: characters other than printable US-ASCII are
   * escaped, and long values are truncated.
   */
  private static String escape(String value) {
    if (value == null) {
      return null;
    }
    int length = Math.min(value.length(), MAX_MESSAGE_VALUE_LENGTH);
    StringBuilder sb = new StringBuilder(length + 3);
    for (int i = 0; i < length; i++) {
      char c = value.charAt(i);
      if (c >= 0x20 && c <= 0x7E) {
        sb.append(c);
      } else {
        sb.append(String.format(Locale.ROOT, "\\u%04X", (int) c));
      }
    }
    if (length < value.length()) {
      sb.append("...");
    }
    return sb.toString();
  }

  /**
   * Return the "e=" server-error-value from the server-final-message.
   *
   * <p>The value is returned exactly as sent by the server, so escape it before writing it to a log
   * (the message of this exception is already escaped). It may be a token not defined by
   * RFC 5802 ({@code server-error-value-ext}); callers should treat any unrecognized value as
   * {@code "other-error"}.
   *
   * @return the error type returned in the server-final-message
   */
  public String getServerError() {
    return serverError;
  }
}
