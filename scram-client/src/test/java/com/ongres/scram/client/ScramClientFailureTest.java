/*
 * Copyright (c) 2026 OnGres, Inc.
 * SPDX-License-Identifier: BSD-2-Clause
 */

package com.ongres.scram.client;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;

import com.ongres.scram.client.ScramClient.FinalBuildStage;
import com.ongres.scram.client.ScramClient.PasswordBuildStage;
import com.ongres.scram.common.ScramFunctions;
import com.ongres.scram.common.ScramMechanism;
import com.ongres.scram.common.StringPreparation;
import com.ongres.scram.common.exception.ScramInterruptedException;
import com.ongres.scram.common.exception.ScramParseException;
import com.ongres.scram.common.exception.ScramServerErrorException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Behavior of the client when a step fails and when the server asks for too many iterations, and how
 * the credentials are copied and wiped.
 */
class ScramClientFailureTest {

  private static final ScramMechanism MECHANISM = ScramMechanism.SCRAM_SHA_1;

  private static PasswordBuildStage user() {
    return ScramClient.builder()
        .advertisedMechanisms(Arrays.asList("SCRAM-SHA-1"))
        .username(RfcExampleSha1.USER);
  }

  private static FinalBuildStage rfcNonce(FinalBuildStage builder) {
    return builder.nonceSupplier(() -> RfcExampleSha1.CLIENT_NONCE);
  }

  private static ScramClient passwordClient() {
    return rfcNonce(user().password(RfcExampleSha1.PASSWORD.toCharArray())).build();
  }

  private static byte[] rfcSaltedPassword() {
    return ScramFunctions.saltedPassword(MECHANISM, StringPreparation.SASL_PREPARATION,
        RfcExampleSha1.PASSWORD.toCharArray(),
        Base64.getDecoder().decode(RfcExampleSha1.SERVER_SALT), RfcExampleSha1.SERVER_ITERATIONS);
  }

  private static String serverFirst(int iterationCount) {
    return "r=" + RfcExampleSha1.FULL_NONCE + ",s=" + RfcExampleSha1.SERVER_SALT
        + ",i=" + iterationCount;
  }

  private static void assertRfcExchange(ScramClient client) throws Exception {
    client.clientFirstMessage();
    client.serverFirstMessage(RfcExampleSha1.SERVER_FIRST_MESSAGE);
    assertEquals(RfcExampleSha1.CLIENT_FINAL_MESSAGE, client.clientFinalMessage().toString());
    client.serverFinalMessage(RfcExampleSha1.SERVER_FINAL_MESSAGE);
  }

  @ParameterizedTest(name = "failed server-final-message: ''{0}''")
  @ValueSource(strings = { "v=AAAA", "e=invalid-proof", "invalid", "v=***" })
  void failedServerFinalMessageIsTerminal(String failingMessage) throws Exception {
    ScramClient client = passwordClient();
    client.clientFirstMessage();
    client.serverFirstMessage(RfcExampleSha1.SERVER_FIRST_MESSAGE);
    client.clientFinalMessage();
    assertThrows(Exception.class, () -> client.serverFinalMessage(failingMessage));

    // The keys are wiped at this point, this signature can be made without knowing the password
    String zeroKeySignature = "v=" + Base64.getEncoder().encodeToString(
        ScramFunctions.serverSignature(MECHANISM, new byte[20], RfcExampleSha1.AUTH_MESSAGE));
    assertThrows(IllegalStateException.class, () -> client.serverFinalMessage(zeroKeySignature));
    assertThrows(IllegalStateException.class,
        () -> client.serverFinalMessage(RfcExampleSha1.SERVER_FINAL_MESSAGE));
  }

  @ParameterizedTest
  @NullAndEmptySource
  void missingMessageIsNotTerminal(String missing) throws Exception {
    ScramClient client = passwordClient();
    client.clientFirstMessage();
    assertThrows(IllegalArgumentException.class, () -> client.serverFirstMessage(missing));
    client.serverFirstMessage(RfcExampleSha1.SERVER_FIRST_MESSAGE);
    client.clientFinalMessage();
    assertThrows(IllegalArgumentException.class, () -> client.serverFinalMessage(missing));
    assertDoesNotThrow(() -> client.serverFinalMessage(RfcExampleSha1.SERVER_FINAL_MESSAGE));
  }

  @Test
  void failedServerFirstMessageIsTerminal() {
    ScramClient client = passwordClient();
    client.clientFirstMessage();
    assertThrows(ScramParseException.class, () -> client.serverFirstMessage("r=other,s=AAAA,i=1"));
    assertThrows(IllegalStateException.class,
        () -> client.serverFirstMessage(RfcExampleSha1.SERVER_FIRST_MESSAGE));
    assertThrows(IllegalStateException.class, client::clientFinalMessage);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "r=%s,s=!!!!,i=4096", "r=%s,s=A,i=4096", "r=%s,s==,i=4096", // invalid base64 salt
      "r=%s,s=QSXCR+Q6sek8bf92,i=0", "r=%s,s=QSXCR+Q6sek8bf92,i=-1",
      "r=%s,s=QSXCR+Q6sek8bf92,i=99999999999", "r=%s,s=QSXCR+Q6sek8bf92,i=x",
      "r=%s,s=QSXCR+Q6sek8bf92", "r=%s", "r=", ",,", "x"
  })
  void malformedServerFirstMessage(String message) {
    ScramClient client = passwordClient();
    client.clientFirstMessage();
    String serverFirst = message.replace("%s", RfcExampleSha1.FULL_NONCE);
    assertThrows(ScramParseException.class, () -> client.serverFirstMessage(serverFirst));
    assertThrows(IllegalStateException.class, client::clientFinalMessage);
  }

  private static String stackTrace(Throwable ex) {
    StringWriter writer = new StringWriter();
    ex.printStackTrace(new PrintWriter(writer, true));
    return writer.toString();
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "FAKE\r\nFAKE", "\nFAKE=x", "r=%s,\nFAKE", "r=%s,s=\nFAKE,i=4096", "r=%s,s=AAAA,i=\nFAKE"
  })
  void malformedServerFirstMessageIsNotLogged(String message) {
    ScramClient client = passwordClient();
    client.clientFirstMessage();
    ScramParseException ex = assertThrows(ScramParseException.class,
        () -> client.serverFirstMessage(message.replace("%s", RfcExampleSha1.FULL_NONCE)));
    assertFalse(stackTrace(ex).contains("FAKE"), ex.getMessage());
  }

  @Test
  void serverErrorIsEscapedInMessage() throws Exception {
    ScramClient client = passwordClient();
    client.clientFirstMessage();
    client.serverFirstMessage(RfcExampleSha1.SERVER_FIRST_MESSAGE);
    client.clientFinalMessage();
    String error = "a\r\n\u001b[2J\u0007\u2028" + String.join("", Collections.nCopies(500, "b"));
    ScramServerErrorException ex = assertThrows(ScramServerErrorException.class,
        () -> client.serverFinalMessage("e=" + error));
    assertEquals(error, ex.getServerError());
    assertTrue(ex.getMessage().matches("[ -~]+"), ex.getMessage());
    assertTrue(ex.getMessage().contains("\\u001B[2J"), ex.getMessage());
    assertTrue(ex.getMessage().contains("b...: "), ex.getMessage());
    assertTrue(ex.getMessage().length() < 300, ex.getMessage());
  }

  @ParameterizedTest
  @EnumSource(value = StringPreparation.class, names = { "NO_PREPARATION", "SASL_PREPARATION" })
  void passwordCharactersAreNotLogged(StringPreparation stringPreparation) throws Exception {
    // U+E000 is not US-ASCII and is prohibited by SASLprep
    ScramClient client = rfcNonce(user().password("pencil\uE000".toCharArray()))
        .stringPreparation(stringPreparation)
        .build();
    client.clientFirstMessage();
    client.serverFirstMessage(RfcExampleSha1.SERVER_FIRST_MESSAGE);
    IllegalArgumentException ex =
        assertThrows(IllegalArgumentException.class, client::clientFinalMessage);
    String trace = stackTrace(ex);
    assertFalse(trace.contains("\uE000") || trace.contains("E000"), trace);
  }

  @Test
  void missingServerNonce() {
    ScramClient client = passwordClient();
    String clientNonce = client.clientFirstMessage().getClientNonce();
    assertThrows(ScramParseException.class,
        () -> client.serverFirstMessage("r=" + clientNonce + ",s=QSXCR+Q6sek8bf92,i=4096"));
  }

  @ParameterizedTest
  @ValueSource(strings = { "v=!!!!", "v=A", "v==", "v=", "e=", "e=a=b", "x=AAAA", ",", "v" })
  void malformedServerFinalMessage(String message) throws Exception {
    ScramClient client = passwordClient();
    client.clientFirstMessage();
    client.serverFirstMessage(RfcExampleSha1.SERVER_FIRST_MESSAGE);
    client.clientFinalMessage();
    assertThrows(ScramParseException.class, () -> client.serverFinalMessage(message));
  }

  @Test
  void interruptedClientFinalMessageIsTerminal() throws Exception {
    // POSTGRESQL_PREPARATION would accept the wiped password on a second attempt
    ScramClient client = rfcNonce(user().password(RfcExampleSha1.PASSWORD.toCharArray()))
        .stringPreparation(StringPreparation.POSTGRESQL_PREPARATION)
        .build();
    client.clientFirstMessage();
    client.serverFirstMessage(serverFirst(1_000_000));
    try {
      Thread.currentThread().interrupt();
      assertThrows(ScramInterruptedException.class, client::clientFinalMessage);
    } finally {
      Thread.interrupted(); // don't leak the flag into other tests
    }
    assertThrows(IllegalStateException.class, client::clientFinalMessage);
  }

  @Test
  void clearedPasswordDoesNotAffectBuilder() throws Exception {
    char[] password = RfcExampleSha1.PASSWORD.toCharArray();
    // POSTGRESQL_PREPARATION would accept the cleared password
    FinalBuildStage builder = rfcNonce(user().password(password))
        .stringPreparation(StringPreparation.POSTGRESQL_PREPARATION);
    Arrays.fill(password, (char) 0);
    assertRfcExchange(builder.build());
  }

  @Test
  void clearedSaltedPasswordDoesNotAffectBuilder() throws Exception {
    byte[] saltedPassword = rfcSaltedPassword();
    FinalBuildStage builder = rfcNonce(user().saltedPassword(saltedPassword));
    Arrays.fill(saltedPassword, (byte) 0);
    assertRfcExchange(builder.build());
  }

  @Test
  void clearedKeysDoNotAffectBuilder() throws Exception {
    byte[] clientKey = ScramFunctions.clientKey(MECHANISM, rfcSaltedPassword());
    byte[] serverKey = ScramFunctions.serverKey(MECHANISM, rfcSaltedPassword());
    FinalBuildStage builder = rfcNonce(user().clientAndServerKey(clientKey, serverKey));
    Arrays.fill(clientKey, (byte) 0);
    Arrays.fill(serverKey, (byte) 0);
    assertRfcExchange(builder.build());
  }

  @Test
  void builderIsSingleUse() throws Exception {
    FinalBuildStage builder = rfcNonce(user().password(RfcExampleSha1.PASSWORD.toCharArray()));
    ScramClient client = builder.build();
    assertThrows(IllegalStateException.class, builder::build);
    // The rejected call must not wipe the credentials now owned by the first client
    assertRfcExchange(client);
  }

  @Test
  void failedBuildWipesCredentials() {
    FinalBuildStage builder = user().password(RfcExampleSha1.PASSWORD.toCharArray())
        .channelBindingPolicy(ChannelBindingPolicy.REQUIRE);
    char[] copy = ((ScramClient.Builder) builder).password;
    assertThrows(ChannelBindingException.class, builder::build);
    assertArrayEquals(new char[copy.length], copy);
    builder.channelBindingPolicy(ChannelBindingPolicy.ALLOW);
    assertThrows(IllegalStateException.class, builder::build);
  }

  /** The client takes over the arrays of the builder, so checking those covers both. */
  @ParameterizedTest(name = "server-first-message fails: {0}")
  @ValueSource(booleans = { true, false })
  void clientWipesCredentials(boolean serverFirstFails) throws Exception {
    byte[] key = rfcSaltedPassword();
    for (FinalBuildStage stage : Arrays.asList(
        user().password(RfcExampleSha1.PASSWORD.toCharArray()),
        user().saltedPassword(key),
        user().clientAndServerKey(key, key))) {
      ScramClient.Builder builder = (ScramClient.Builder) rfcNonce(stage);
      ScramClient client = builder.build();
      client.clientFirstMessage();
      if (serverFirstFails) {
        assertThrows(ScramParseException.class, () -> client.serverFirstMessage("invalid"));
      } else {
        client.serverFirstMessage(RfcExampleSha1.SERVER_FIRST_MESSAGE);
        client.clientFinalMessage();
      }
      if (builder.password != null) {
        assertArrayEquals(new char[builder.password.length], builder.password);
      }
      for (byte[] copy : Arrays.asList(builder.saltedPassword, builder.clientKey, builder.serverKey)) {
        if (copy != null) {
          assertArrayEquals(new byte[copy.length], copy);
        }
      }
    }
    // The array of the caller is never modified
    assertArrayEquals(rfcSaltedPassword(), key);
  }

  @ParameterizedTest
  @ValueSource(ints = { 1_000_001, Integer.MAX_VALUE })
  void defaultMaxIterationCount(int iterationCount) {
    ScramClient client = passwordClient();
    client.clientFirstMessage();
    ScramParseException ex = assertThrows(ScramParseException.class,
        () -> client.serverFirstMessage(serverFirst(iterationCount)));
    assertTrue(ex.getMessage().contains("exceeds the maximum"), ex.getMessage());
    assertThrows(IllegalStateException.class, client::clientFinalMessage);
  }

  @Test
  void customMaxIterationCount() throws Exception {
    // The limit is inclusive
    assertRfcExchange(rfcNonce(user().password(RfcExampleSha1.PASSWORD.toCharArray()))
        .maxIterationCount(RfcExampleSha1.SERVER_ITERATIONS)
        .build());

    ScramClient client = rfcNonce(user().password(RfcExampleSha1.PASSWORD.toCharArray()))
        .minIterationCount(1)
        .maxIterationCount(RfcExampleSha1.SERVER_ITERATIONS - 1)
        .build();
    client.clientFirstMessage();
    assertThrows(ScramParseException.class,
        () -> client.serverFirstMessage(RfcExampleSha1.SERVER_FIRST_MESSAGE));
  }

  @Test
  void maxIterationCountIgnoredForPreComputedKeys() throws Exception {
    assertRfcExchange(
        rfcNonce(user().saltedPassword(rfcSaltedPassword())).maxIterationCount(1).build());
  }

  @ParameterizedTest
  @ValueSource(ints = { 1, 4095 })
  void defaultMinIterationCount(int iterationCount) throws Exception {
    ScramClient client = passwordClient();
    client.clientFirstMessage();
    assertThrows(ScramParseException.class,
        () -> client.serverFirstMessage(serverFirst(iterationCount)));
    assertThrows(IllegalStateException.class, client::clientFinalMessage);

    // It can be lowered for servers configured with fewer iterations
    ScramClient lenient = rfcNonce(user().password(RfcExampleSha1.PASSWORD.toCharArray()))
        .minIterationCount(iterationCount)
        .build();
    lenient.clientFirstMessage();
    assertEquals(iterationCount,
        lenient.serverFirstMessage(serverFirst(iterationCount)).getIterationCount());
  }

  @Test
  void customMinIterationCount() throws Exception {
    // The limit is inclusive
    assertRfcExchange(rfcNonce(user().password(RfcExampleSha1.PASSWORD.toCharArray()))
        .minIterationCount(RfcExampleSha1.SERVER_ITERATIONS)
        .build());

    ScramClient client = rfcNonce(user().password(RfcExampleSha1.PASSWORD.toCharArray()))
        .minIterationCount(RfcExampleSha1.SERVER_ITERATIONS + 1)
        .build();
    client.clientFirstMessage();
    ScramParseException ex = assertThrows(ScramParseException.class,
        () -> client.serverFirstMessage(RfcExampleSha1.SERVER_FIRST_MESSAGE));
    assertTrue(ex.getMessage().contains("below the minimum"), ex.getMessage());
    // No proof can be obtained from this client
    assertThrows(IllegalStateException.class, client::clientFinalMessage);
  }

  @Test
  void minIterationCountIgnoredForPreComputedKeys() throws Exception {
    assertRfcExchange(rfcNonce(user().saltedPassword(rfcSaltedPassword()))
        .minIterationCount(RfcExampleSha1.SERVER_ITERATIONS + 1).build());
  }

  @Test
  void minIterationCountGreaterThanMax() {
    FinalBuildStage builder = user().password(RfcExampleSha1.PASSWORD.toCharArray())
        .minIterationCount(4097)
        .maxIterationCount(4096);
    assertThrows(IllegalArgumentException.class, builder::build);
  }

  @ParameterizedTest
  @ValueSource(ints = { 0, -1 })
  void invalidMinIterationCount(int minIterationCount) {
    FinalBuildStage builder = user().password(RfcExampleSha1.PASSWORD.toCharArray());
    assertThrows(IllegalArgumentException.class,
        () -> builder.minIterationCount(minIterationCount));
  }

  @ParameterizedTest
  @ValueSource(ints = { 0, -1 })
  void invalidMaxIterationCount(int maxIterationCount) {
    FinalBuildStage builder = user().password(RfcExampleSha1.PASSWORD.toCharArray());
    assertThrows(IllegalArgumentException.class,
        () -> builder.maxIterationCount(maxIterationCount));
  }

}
