/*
 * Copyright (c) 2017 OnGres, Inc.
 * SPDX-License-Identifier: BSD-2-Clause
 */

package com.ongres.scram.common;

import static com.ongres.scram.common.util.Preconditions.checkNotNull;

import java.nio.CharBuffer;
import java.util.Arrays;

/**
 * Utility to remove non-printable characters from the US-ASCII String.
 */
final class UsAsciiUtils {

  private UsAsciiUtils() {
    throw new IllegalStateException("Utility class");
  }

  /**
   * Removes non-printable characters from the US-ASCII String.
   *
   * @param value The original String
   * @return The possibly modified String, without non-printable US-ASCII characters.
   * @throws IllegalArgumentException If the String is null or contains non US-ASCII characters.
   */
  static char[] toPrintable(final char[] value) {
    checkNotNull(value, "value");
    CharBuffer charBuffer = CharBuffer.allocate(value.length);
    try {
      for (char ch : value) {
        if (ch >= 127) {
          // The value can be a password, don't include the character in the message
          throw new IllegalArgumentException("value contains a non US-ASCII character");
        } else if (ch >= 32) {
          charBuffer.put(ch);
        }
      }
      // Flip the buffer to prepare for reading
      charBuffer.flip();
      char[] charArray = new char[charBuffer.remaining()];
      charBuffer.get(charArray);
      return charArray;
    } finally {
      // The value can be a password, wipe the intermediate buffer
      Arrays.fill(charBuffer.array(), (char) 0);
    }
  }

  /**
   * Removes non-printable characters from the US-ASCII String.
   *
   * @param value The original String
   * @return The possibly modified String, without non-printable US-ASCII characters.
   * @throws IllegalArgumentException If the String is null or contains non US-ASCII characters.
   */
  static String toPrintable(final String value) {
    char[] charArray = checkNotNull(value, "value").toCharArray();
    return new String(toPrintable(charArray));
  }
}
