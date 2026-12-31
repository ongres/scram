/*
 * Copyright (c) 2017 OnGres, Inc.
 * SPDX-License-Identifier: BSD-2-Clause
 */

package com.ongres.scram.client;

import static com.ongres.scram.common.util.Preconditions.checkArgument;
import static com.ongres.scram.common.util.Preconditions.checkNotEmpty;
import static com.ongres.scram.common.util.Preconditions.checkNotNull;
import static com.ongres.scram.common.util.Preconditions.gt0;

import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.function.Supplier;

import com.ongres.scram.common.ClientFinalMessage;
import com.ongres.scram.common.ClientFirstMessage;
import com.ongres.scram.common.Gs2CbindFlag;
import com.ongres.scram.common.ScramFunctions;
import com.ongres.scram.common.ScramMechanism;
import com.ongres.scram.common.ServerFinalMessage;
import com.ongres.scram.common.ServerFirstMessage;
import com.ongres.scram.common.StringPreparation;
import com.ongres.scram.common.exception.ScramInvalidServerSignatureException;
import com.ongres.scram.common.exception.ScramParseException;
import com.ongres.scram.common.exception.ScramServerErrorException;
import com.ongres.scram.common.util.TlsServerEndpoint;
import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

/**
 * A class that represents a SCRAM client. Use this class to perform a SCRAM negotiation with a
 * SCRAM server. This class performs an authentication execution for a given user, and has state
 * related to it. Thus, it cannot be shared across users or authentication executions.
 *
 * <p>If processing a server message or creating the client-final-message fails, the authentication
 * has failed and the instance can not be used anymore: every later call throws
 * {@link IllegalStateException}. Build a new client to try again.
 *
 * <p>Example of usage:
 *
 * <pre>{@code
 * ScramClient scramClient = ScramClient.builder()
 *     .advertisedMechanisms(Arrays.asList("SCRAM-SHA-256", "SCRAM-SHA-256-PLUS"))
 *     .username("user")
 *     .password("pencil".toCharArray())
 *     .channelBindingPolicy(ChannelBindingPolicy.REQUIRE) // client requires channel binding
 *     .channelBinding("tls-server-end-point", channelBindingData)
 *     .build();
 *
 *   // The build() call negotiates the SCRAM mechanism to be used. In this example,
 *   // since the server advertise support for the SCRAM-SHA-256-PLUS mechanism,
 *   // and the builder is set with the channel binding type and data, the constructed
 *   // scramClient will use the "SCRAM-SHA-256-PLUS" mechanism for authentication.
 *
 * // Send the client-first-message ("p=...,,n=...,r=...")
 * ClientFirstMessage clientFirstMsg = scramClient.clientFirstMessage();
 * ...
 * // Receive the server-first-message
 * ServerFirstMessage serverFirstMsg = scramClient.serverFirstMessage("r=...,s=...,i=...");
 * ...
 * // Send the client-final-message ("c=...,r=...,p=...")
 * ClientFinalMessage clientFinalMsg = scramClient.clientFinalMessage();
 * ...
 * // Receive the server-final-message, throw an ScramException on error
 * ServerFinalMessage serverFinalMsg = scramClient.serverFinalMessage("v=...");
 * }</pre>
 *
 * <p>Commonly, a protocol will specify that the server advertises supported and available
 * mechanisms to the client via some facility provided by the protocol, and the client will then
 * select the "best" mechanism from this list that it supports and finds suitable.
 *
 * <p>When building the ScramClient, it provides mechanism negotiation based on parameters, if
 * channel binding is missing the client will use {@code "n"} as gs2-cbind-flag, if the channel
 * binding is set, but the mechanisms send by the server do not advertise the {@code -PLUS}
 * version, it will use {@code "y"} as gs2-cbind-flag, when both client and server support channel
 * binding, it will use {@code "p=" cb-name} as gs2-cbind-flag. A server certificate passed to
 * {@link FinalBuildStage#channelBinding(java.security.cert.X509Certificate)} that cannot be hashed
 * is never downgraded to {@code "n"}: see that method for details.
 *
 * @see <a href="https://www.rfc-editor.org/rfc/rfc5802.html">RFC-5802: Salted Challenge Response
 *      Authentication Mechanism (SCRAM) SASL and GSS-API Mechanisms</a>
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7677.html">RFC-7677: SCRAM-SHA-256 and
 *      SCRAM-SHA-256-PLUS Simple Authentication and Security Layer (SASL) Mechanisms</a>
 */
public final class ScramClient implements MessageFlow {

  /**
   * Default limit for the iteration count sent by the server: well above the counts used in
   * practice, but still bounding the time a server can make the client spend.
   */
  private static final int DEFAULT_MAX_ITERATION_COUNT = 1_000_000;

  /**
   * Default minimum for the iteration count sent by the server: the lowest count that servers should
   * use according to RFC 5802 and RFC 7677, and the default of PostgreSQL.
   */
  private static final int DEFAULT_MIN_ITERATION_COUNT = 4096;

  private final ScramMechanism scramMechanism;
  private final Gs2CbindFlag channelBinding;
  private final StringPreparation stringPreparation;
  private final String username;
  private final char[] password;
  private final byte[] saltedPassword;
  private final byte[] clientKey;
  private final byte[] serverKey;
  private final String cbindType;
  private final byte[] cbindData;
  private final String authzid;
  private final String nonce;
  private final int minIterationCount;
  private final int maxIterationCount;

  private Stage currentState = Stage.NONE;
  private ClientFirstMessage clientFirstMessage;

  private ServerFirstProcessor serverFirstProcessor;

  private ClientFinalProcessor clientFinalProcessor;

  /**
   * Constructs a SCRAM client, to perform an authentication for a given user. This class can not be
   * instantiated directly, use a {@link #builder()} is used instead.
   *
   * @param builder The Builder used to initialize this client
   */
  private ScramClient(@NotNull Builder builder) {
    this.channelBinding = builder.channelBinding;
    this.scramMechanism = builder.selectedScramMechanism;
    this.stringPreparation = builder.stringPreparation;
    this.username = builder.username;
    // The builder is single-use and already holds private copies: take them over instead of cloning,
    // so there is only one copy to wipe
    this.password = builder.password;
    this.saltedPassword = builder.saltedPassword;
    this.clientKey = builder.clientKey;
    this.serverKey = builder.serverKey;
    this.nonce = builder.nonce;
    this.cbindType = builder.negotiatedCbindType;
    this.cbindData = builder.negotiatedCbindData;
    this.authzid = builder.authzid;
    this.minIterationCount = builder.minIterationCount;
    this.maxIterationCount = builder.maxIterationCount;
  }

  /**
   * Returns the scram mechanism negotiated by this SASL client.
   *
   * @return the SCRAM mechanims selected during the negotiation
   */
  public ScramMechanism getScramMechanism() {
    return scramMechanism;
  }

  /**
   * Returns the text representation of a SCRAM {@code client-first-message}.
   *
   * @apiNote should be the initial call and can be called only once
   * @return The {@code client-first-message}
   */
  @Override
  public ClientFirstMessage clientFirstMessage() {
    if (currentState != Stage.NONE) {
      throw new IllegalStateException("Invalid state for processing client first message");
    }
    this.clientFirstMessage = new ClientFirstMessage(channelBinding, cbindType, authzid, username, nonce);
    this.currentState = Stage.CLIENT_FIRST;
    return clientFirstMessage;
  }

  /**
   * Process the {@code server-first-message}, from its String representation.
   *
   * @apiNote should be called after {@link #clientFirstMessage()} and can be called only once
   * @param serverFirstMessage The {@code server-first-message}
   * @throws ScramParseException If the message is not a valid server-first-message, or if its
   *           iteration count is below the {@link FinalBuildStage#minIterationCount(int) minimum} or
   *           exceeds the {@link FinalBuildStage#maxIterationCount(int) maximum}
   * @throws IllegalArgumentException If the message is null or empty
   */
  @Override
  public ServerFirstMessage serverFirstMessage(String serverFirstMessage)
      throws ScramParseException {
    if (currentState != Stage.CLIENT_FIRST) {
      throw new IllegalStateException("Invalid state for processing server first message");
    }
    checkNotEmpty(serverFirstMessage, "serverFirstMessage");
    this.currentState = Stage.FAILED; // until this step succeeds
    try {
      this.serverFirstProcessor = new ServerFirstProcessor(scramMechanism, stringPreparation, serverFirstMessage,
          nonce, clientFirstMessage);
      ServerFirstMessage message = serverFirstProcessor.getServerFirstMessage();
      // Only a password has to be salted, pre-computed keys do not depend on the iteration count
      if (password != null) {
        checkIterationCount(message.getIterationCount());
      }
      this.currentState = Stage.SERVER_FIRST;
      return message;
    } finally {
      if (currentState == Stage.FAILED) {
        // This client can not be used anymore, so neither can its credentials
        wipe(password, saltedPassword, clientKey, serverKey);
      }
    }
  }

  private void checkIterationCount(int iterationCount) throws ScramParseException {
    if (iterationCount < minIterationCount) {
      throw new ScramParseException("iteration count " + iterationCount
          + " is below the minimum allowed of " + minIterationCount);
    }
    if (iterationCount > maxIterationCount) {
      throw new ScramParseException("iteration count " + iterationCount
          + " exceeds the maximum allowed of " + maxIterationCount);
    }
  }

  /**
   * Returns the text representation of a SCRAM {@code client-final-message}.
   *
   * @apiNote should be called after {@link #serverFirstMessage(String)} and can be called only once
   * @return The {@code client-final-message}
   */
  @Override
  public ClientFinalMessage clientFinalMessage() {
    if (currentState != Stage.SERVER_FIRST || serverFirstProcessor == null) {
      throw new IllegalStateException("Invalid state for processing client final message");
    }
    this.currentState = Stage.FAILED; // until this step succeeds, the credentials are wiped below
    try {
      if (password != null) {
        this.clientFinalProcessor = serverFirstProcessor.clientFinalProcessor(password);
      } else if (saltedPassword != null) {
        this.clientFinalProcessor = serverFirstProcessor.clientFinalProcessor(saltedPassword);
      } else if (clientKey != null && serverKey != null) {
        this.clientFinalProcessor = serverFirstProcessor.clientFinalProcessor(clientKey, serverKey);
      }
    } finally {
      // Wipe the sensitive data, even if an exception was thrown above
      wipe(password, saltedPassword, clientKey, serverKey);
    }
    ClientFinalMessage clientFinalMessage = clientFinalProcessor.clientFinalMessage(cbindData);
    this.currentState = Stage.CLIENT_FINAL;
    return clientFinalMessage;
  }

  /**
   * Process and verify the {@code server-final-message}, from its String representation.
   *
   * @apiNote should be called after {@link #clientFinalMessage()} and can be called only once
   * @param serverFinalMessage The {@code server-final-message}
   * @throws ScramParseException If the message is not a valid
   * @throws ScramServerErrorException If the message is an error
   * @throws ScramInvalidServerSignatureException If the verification fails
   * @throws IllegalArgumentException If the message is null or empty
   */
  @Override
  public ServerFinalMessage serverFinalMessage(String serverFinalMessage)
      throws ScramParseException, ScramServerErrorException, ScramInvalidServerSignatureException {
    if (currentState != Stage.CLIENT_FINAL || clientFinalProcessor == null) {
      throw new IllegalStateException("Invalid state for processing server final message");
    }
    checkNotEmpty(serverFinalMessage, "serverFinalMessage");
    // Until this step succeeds. The keys are wiped even on failure, so a second attempt would verify
    // the signature against an all-zero key, which anyone can forge.
    this.currentState = Stage.FAILED;
    ServerFinalMessage receiveServerFinalMessage = clientFinalProcessor.receiveServerFinalMessage(serverFinalMessage);
    this.currentState = Stage.SERVER_FINAL;
    return receiveServerFinalMessage;
  }

  static void wipe(char @Nullable [] password, byte @Nullable []... keys) {
    if (password != null) {
      Arrays.fill(password, (char) 0);
    }
    for (byte[] key : keys) {
      if (key != null) {
        Arrays.fill(key, (byte) 0);
      }
    }
  }

  /**
   * Creates a builder for a {@link ScramClient ScramClient} instance. A builder creates a single
   * client, use a new one for every authentication.
   *
   * @return Builder instance to contruct a {@link ScramClient ScramClient}
   */
  public static MechanismsBuildStage builder() {
    return new Builder();
  }

  /**
   * Builder stage for the advertised mechanisms.
   *
   * @apiNote This interface is not intended to be implemented by clients; methods may be added in
   *          future releases.
   */
  public interface MechanismsBuildStage {

    /**
     * List of the advertised mechanisms that will be negotiated between the server and the client.
     *
     * @param scramMechanisms list with the IANA-registered mechanism name of this SASL client
     * @return {@code this} builder for use in a chained invocation
     */
    UsernameBuildStage advertisedMechanisms(@NotNull Collection<@NotNull String> scramMechanisms);
  }

  /**
   * Builder stage for the required username.
   *
   * @apiNote This interface is not intended to be implemented by clients; methods may be added in
   *          future releases.
   */
  public interface UsernameBuildStage {

    /**
     * Sets the username.
     *
     * @param username the required username
     * @return {@code this} builder for use in a chained invocation
     */
    PasswordBuildStage username(@NotNull String username);
  }

  /**
   * Builder stage for the password (or a ClientKey/ServerKey, or SaltedPassword).
   *
   * @apiNote This interface is not intended to be implemented by clients; methods may be added in
   *          future releases.
   */
  public interface PasswordBuildStage {

    /**
     * Sets the password.
     *
     * <p>The array is copied, so the caller can clear it as soon as this method returns.
     *
     * @param password the required password
     * @return {@code this} builder for use in a chained invocation
     */
    FinalBuildStage password(char @NotNull [] password);

    /**
     * Sets the SaltedPassword.
     *
     * <p>The array is copied, so the caller can clear it as soon as this method returns.
     *
     * @param saltedPassword the required SaltedPassword
     * @return {@code this} builder for use in a chained invocation
     */
    FinalBuildStage saltedPassword(byte @NotNull [] saltedPassword);

    /**
     * Sets the ClientKey/ServerKey.
     *
     * <p>The arrays are copied, so the caller can clear them as soon as this method returns.
     *
     * @param clientKey the required ClientKey
     * @param serverKey the required ServerKey
     * @return {@code this} builder for use in a chained invocation
     */
    FinalBuildStage clientAndServerKey(byte @NotNull [] clientKey, byte @NotNull [] serverKey);
  }

  /**
   * Builder stage for the optional attributes and the final build() call.
   *
   * @apiNote This interface is not intended to be implemented by clients; methods may be added in
   *          future releases.
   */
  public interface FinalBuildStage {

    /**
     * Sets the channel binding policy for this client. Defaults to {@link ChannelBindingPolicy#ALLOW}.
     *
     * <p>The policy controls the gs2-cbind-flag sent in the SCRAM exchange and how the client
     * reacts when the server does or does not advertise a {@code -PLUS} mechanism:
     * <ul>
     * <li>{@link ChannelBindingPolicy#DISABLE}: never use channel binding (gs2-cbind-flag {@code "n"}).</li>
     * <li>{@link ChannelBindingPolicy#ALLOW}: use channel binding when both sides support it,
     * otherwise proceed without it.</li>
     * <li>{@link ChannelBindingPolicy#REQUIRE}: fail at {@link #build()} if channel binding
     * cannot be established.</li>
     * </ul>
     *
     * @param policy the channel binding policy; must not be {@code null}
     * @return {@code this} builder for use in a chained invocation
     * @see ChannelBindingPolicy
     */
    FinalBuildStage channelBindingPolicy(@NotNull ChannelBindingPolicy policy);

    /**
     * Sets the channel binding type and data for this client.
     *
     * <p>If either argument is {@code null} or empty, no channel binding data is configured: under
     * {@link ChannelBindingPolicy#DISABLE} or {@link ChannelBindingPolicy#ALLOW} the gs2-cbind-flag
     * is {@code "n"}, and under {@link ChannelBindingPolicy#REQUIRE} {@link #build()} fails. The
     * {@code "y"} flag is only sent under {@code ALLOW} when binding data is configured but the
     * server does not advertise a {@code -PLUS} mechanism.
     *
     * @apiNote Prefer {@link #channelBinding(X509Certificate)} for {@code tls-server-end-point}
     *          bindings; this overload is intended for binding types the builder does not compute
     *          itself, such as {@code tls-exporter}. Each call replaces any binding configured
     *          earlier by either overload.
     *
     * @param cbindType the channel binding type name (e.g. {@code "tls-server-end-point"}),
     *        or {@code null} to configure no binding
     * @param cbindData the channel binding data, or {@code null} to configure no binding
     * @return {@code this} builder for use in a chained invocation
     * @see #channelBinding(X509Certificate)
     * @see ChannelBindingPolicy
     */
    FinalBuildStage channelBinding(@Nullable String cbindType, byte @Nullable [] cbindData);

    /**
     * Configures {@code tls-server-end-point} channel binding (RFC 5929) from the given TLS server
     * certificate.
     *
     * <p>This is a convenience over {@link #channelBinding(String, byte[])}: the binding type is fixed
     * to {@code "tls-server-end-point"} and the binding data is derived from {@code serverCertificate}
     * as the hash of its DER encoding, computed with the digest mandated by RFC 5929 for the
     * certificate's signature algorithm. The argument must be the server's end-entity (leaf)
     * certificate &mdash; for example, the first element of
     * {@link javax.net.ssl.SSLSession#getPeerCertificates()} &mdash; not an issuer or CA certificate.
     *
     * <p>Under the default {@link ChannelBindingPolicy#ALLOW} policy channel binding is best-effort:
     * if the server does not advertise a {@code -PLUS} mechanism, the client authenticates without
     * it (sending the {@code "y"} gs2-cbind-flag). Use {@link ChannelBindingPolicy#REQUIRE} to
     * enforce channel binding.
     *
     * <p>The certificate is only recorded by this call. The binding data is computed during
     * {@link #build()}, where it is reconciled with the configured {@link ChannelBindingPolicy} and the
     * mechanisms advertised by the server.
     *
     * <p>Binding data cannot be derived from every certificate. When the certificate's signature
     * algorithm has no channel binding defined by RFC 5929 &mdash; for example EdDSA certificates,
     * whose signatures use no separate hash &mdash; the client never silently drops channel binding,
     * because the certificate is chosen by the peer and could be presented by an attacker:
     * <ul>
     * <li>under {@code REQUIRE}, or under {@code ALLOW} when the server advertises a {@code -PLUS}
     * mechanism, {@link #build()} throws {@link ChannelBindingException} with the cause attached;</li>
     * <li>under {@code ALLOW} when the server advertises no {@code -PLUS} mechanism, the client
     * uses the bare mechanism with the {@code "y"} gs2-cbind-flag, which a server that does support
     * channel binding rejects.</li>
     * </ul>
     * This method itself never fails for such reasons; the outcome is decided at build time.
     *
     * @apiNote Each call replaces any binding configured earlier by this method or by
     *          {@link #channelBinding(String, byte[])}. Use {@link #channelBinding(String, byte[])}
     *          to supply a binding type or data this builder does not compute itself, such as
     *          {@code tls-exporter} from a non-JDK TLS stack.
     *
     * @param serverCertificate the server's end-entity (leaf) TLS certificate to bind to,
     *        or {@code null} to clear any configured binding
     * @return {@code this} builder for use in a chained invocation
     * @see #channelBinding(String, byte[])
     * @see ChannelBindingPolicy
     */
    FinalBuildStage channelBinding(@Nullable X509Certificate serverCertificate);

    /**
     * Sets the StringPreparation, is recommended to leave the default SASL_PREPARATION.
     *
     * @param stringPreparation type of string preparation normalization
     * @return {@code this} builder for use in a chained invocation
     */
    FinalBuildStage stringPreparation(@NotNull StringPreparation stringPreparation);

    /**
     * Sets the authzid.
     *
     * @param authzid the optional authorization id
     * @return {@code this} builder for use in a chained invocation
     */
    FinalBuildStage authzid(@NotNull String authzid);

    /**
     * Sets the minimum iteration count accepted from the server.
     *
     * <p>The server chooses the iteration count, and the lower it is, the cheaper it is to guess the
     * password offline from the client proof. A malicious server, or an attacker impersonating it,
     * can ask for a very low count to exploit this. If the server asks for less than the minimum,
     * {@link ScramClient#serverFirstMessage(String)} throws {@link ScramParseException} and no proof
     * is sent.
     *
     * <p>The default value is 4096, the minimum that RFC 7677 recommends for servers. The limit only
     * applies when authenticating with a password, since a SaltedPassword or ClientKey/ServerKey is
     * already computed.
     *
     * @apiNote Use a lower value only to connect to a server that is configured with fewer iterations,
     *          preferably over a connection where the identity of the server is verified.
     *
     * @param minIterationCount The minimum iteration count. Must be positive and greater than 0, and
     *        not greater than the {@link #maxIterationCount(int) maximum}
     * @return {@code this} builder for use in a chained invocation
     * @throws IllegalArgumentException If minIterationCount is less than 1
     */
    FinalBuildStage minIterationCount(int minIterationCount);

    /**
     * Sets the maximum iteration count accepted from the server.
     *
     * <p>The server chooses the iteration count, and the time needed to salt the password grows
     * linearly with it, so a limit prevents a malicious server from keeping the client busy. If the
     * server asks for more, {@link ScramClient#serverFirstMessage(String)} throws
     * {@link ScramParseException} before doing any expensive computation.
     *
     * <p>The default value is 1,000,000. The limit only applies when authenticating with a password,
     * since a SaltedPassword or ClientKey/ServerKey is already computed.
     *
     * @param maxIterationCount The maximum iteration count. Must be positive and greater than 0
     * @return {@code this} builder for use in a chained invocation
     * @throws IllegalArgumentException If maxIterationCount is less than 1
     */
    FinalBuildStage maxIterationCount(int maxIterationCount);

    /**
     * Sets a non-default length for the nonce generation.
     *
     * <p>The default value is 24. This call overwrites the length used for the client nonce.
     *
     * @param length The length of the nonce. Must be positive and greater than 0
     * @return {@code this} builder for use in a chained invocation
     * @throws IllegalArgumentException If length is less than 1
     */
    FinalBuildStage nonceLength(int length);

    /**
     * The client will use a default nonce generator, unless an external one is provided by this
     * method.
     *
     * @apiNote you should rely on the default randomly generated nonce instead of this, this call
     *          exists mostly for testing with a predefined nonce
     * @param nonceSupplier A supplier of valid nonce Strings. Please note that according to the <a
     *        href="https://tools.ietf.org/html/rfc5802#section-7">SCRAM RFC</a> only ASCII
     *        printable characters (except the comma, ',') are permitted on a nonce. Length is not
     *        limited.
     * @return {@code this} builder for use in a chained invocation
     * @throws IllegalArgumentException If nonceSupplier is null
     */
    FinalBuildStage nonceSupplier(@NotNull Supplier<@NotNull String> nonceSupplier);

    /**
     * Selects a non-default SecureRandom instance, based on the given algorithm and optionally
     * provider. This SecureRandom instance will be used to generate secure random values, like the
     * ones required to generate the nonce. Algorithm and provider names are those supported by the
     * {@link SecureRandom} class.
     *
     * @param algorithm The name of the algorithm to use
     * @param provider The name of the provider of SecureRandom. Might be null
     * @return {@code this} builder for use in a chained invocation
     * @throws IllegalArgumentException If algorithm is null, or either the algorithm or provider
     *         are not supported
     */
    FinalBuildStage secureRandomAlgorithmProvider(@NotNull String algorithm,
        @Nullable String provider);

    /**
     * Returns the fully constructed {@link ScramClient} ready to start the message flow
     * with the server.
     *
     * <p>This method can be called only once, even if it fails: the credentials are handed over to the
     * client, or wiped on failure, so the builder does not keep them in memory. Use a new builder for
     * every authentication.
     *
     * @return a ScramClient instance configured with the specified parameters
     * @throws IllegalStateException if this method was already called on this builder
     * @throws IllegalArgumentException if a parameter is null or empty, or if the nonce returned by
     *         the {@link #nonceSupplier(Supplier) nonceSupplier} is empty or contains characters not
     *         permitted by RFC 5802, or if authenticating with a password and the minimum iteration
     *         count is greater than the maximum
     * @throws MechanismNegotiationException if the local mechanism configuration is incompatible
     *         with the client state engine or missing core fallback options
     * @throws ChannelBindingException if channel binding is required but cannot be established, or
     *         if binding data cannot be computed from the certificate given to
     *         {@link #channelBinding(X509Certificate)} while the policy is {@code REQUIRE} or the
     *         server advertises a {@code -PLUS} mechanism
     */
    ScramClient build();
  }

  /**
   * Builds an instance of type {@link ScramClient}. Initialize attributes and then invoke
   * the {@link #build()} method, only once, to create the instance.
   *
   * @apiNote {@code Builder} is not thread-safe and should not be stored in a field or collection,
   *          but instead used immediately to create the instance.
   */
  static final class Builder
      implements MechanismsBuildStage, UsernameBuildStage, PasswordBuildStage, FinalBuildStage {

    ScramMechanism selectedScramMechanism;
    Collection<String> scramMechanisms;
    Gs2CbindFlag channelBinding = Gs2CbindFlag.CLIENT_NOT;
    ChannelBindingPolicy bindingPolicy = ChannelBindingPolicy.ALLOW;
    StringPreparation stringPreparation = StringPreparation.SASL_PREPARATION;
    X509Certificate serverCertificate;
    int nonceLength = 24;
    int minIterationCount = DEFAULT_MIN_ITERATION_COUNT;
    int maxIterationCount = DEFAULT_MAX_ITERATION_COUNT;
    String nonce;
    SecureRandom secureRandom;
    String username;
    char[] password;
    byte[] saltedPassword;
    byte[] clientKey;
    byte[] serverKey;
    String cbindType;
    byte[] cbindData;
    String negotiatedCbindType;
    byte[] negotiatedCbindData;
    String authzid;
    Supplier<String> nonceSupplier;
    private boolean used;

    private Builder() {
      // called from ScramClient.builder()
    }

    @Override
    public FinalBuildStage stringPreparation(@NotNull StringPreparation stringPreparation) {
      this.stringPreparation = checkNotNull(stringPreparation, "stringPreparation");
      return this;
    }

    @Override
    public FinalBuildStage channelBindingPolicy(@NotNull ChannelBindingPolicy policy) {
      this.bindingPolicy = checkNotNull(policy, "policy");
      return this;
    }

    @Override
    public FinalBuildStage channelBinding(@Nullable X509Certificate serverCertificate) {
      // Last call wins across both overloads; null clears any configured binding
      this.serverCertificate = serverCertificate;
      this.cbindType = null;
      this.cbindData = null;
      return this;
    }

    @Override
    public FinalBuildStage channelBinding(@Nullable String cbindType, byte @Nullable [] cbindData) {
      // Last call wins across both overloads; null clears any configured binding
      this.serverCertificate = null;
      this.cbindType = cbindType;
      this.cbindData = cbindData != null ? cbindData.clone() : null;
      return this;
    }

    @Override
    public FinalBuildStage authzid(@NotNull String authzid) {
      this.authzid = checkNotEmpty(authzid, "authzid");
      return this;
    }

    @Override
    public PasswordBuildStage username(@NotNull String username) {
      this.username = checkNotEmpty(username, "username");
      return this;
    }

    @Override
    public FinalBuildStage password(char @NotNull [] password) {
      this.password = checkNotEmpty(password, "password").clone();
      return this;
    }

    @Override
    public FinalBuildStage saltedPassword(byte @NotNull [] saltedPassword) {
      this.saltedPassword = checkNotNull(saltedPassword, "saltedPassword").clone();
      return this;
    }

    @Override
    public FinalBuildStage clientAndServerKey(byte @NotNull [] clientKey,
        byte @NotNull [] serverKey) {
      this.clientKey = checkNotNull(clientKey, "clientKey").clone();
      this.serverKey = checkNotNull(serverKey, "serverKey").clone();
      return this;
    }

    @Override
    public UsernameBuildStage advertisedMechanisms(
        @NotNull Collection<@NotNull String> scramMechanisms) {
      checkNotNull(scramMechanisms, "scramMechanisms");
      checkArgument(!scramMechanisms.isEmpty(), "scramMechanisms");
      this.scramMechanisms = new ArrayList<>(scramMechanisms);
      return this;
    }

    @Override
    public FinalBuildStage minIterationCount(int minIterationCount) {
      this.minIterationCount = gt0(minIterationCount, "minIterationCount");
      return this;
    }

    @Override
    public FinalBuildStage maxIterationCount(int maxIterationCount) {
      this.maxIterationCount = gt0(maxIterationCount, "maxIterationCount");
      return this;
    }

    @Override
    public FinalBuildStage nonceLength(int length) {
      this.nonceLength = gt0(length, "length");
      return this;
    }

    @Override
    public FinalBuildStage nonceSupplier(@NotNull Supplier<@NotNull String> nonceSupplier) {
      this.nonceSupplier = checkNotNull(nonceSupplier, "nonceSupplier");
      return this;
    }

    @Override
    public FinalBuildStage secureRandomAlgorithmProvider(@NotNull String algorithm,
        @Nullable String provider) {
      try {
        this.secureRandom = null == provider
            ? SecureRandom.getInstance(algorithm)
            : SecureRandom.getInstance(algorithm, provider);
      } catch (NoSuchAlgorithmException | NoSuchProviderException ex) {
        throw new IllegalArgumentException("Invalid algorithm or provider", ex);
      }
      return this;
    }

    @Override
    public ScramClient build() {
      if (used) {
        throw new IllegalStateException("build() was already called, use a new builder for every client");
      }
      this.used = true;
      boolean success = false;
      try {
        // The limits are not used with pre-computed keys
        checkArgument(password == null || minIterationCount <= maxIterationCount, "minIterationCount",
            "it must not be greater than maxIterationCount");
        final SecureRandom random = secureRandom != null ? secureRandom : new SecureRandom();
        this.nonce = nonceSupplier != null
            ? checkValidNonce(nonceSupplier.get())
            : ScramFunctions.nonce(nonceLength, random);
        this.selectedScramMechanism = mechanismNegotiation();
        final ScramClient client = new ScramClient(this);
        success = true;
        return client;
      } finally {
        if (!success) {
          wipe(password, saltedPassword, clientKey, serverKey);
        }
      }
    }

    // RFC 5802 Section 7: printable = %x21-2B / %x2D-7E (printable ASCII excluding comma)
    private static String checkValidNonce(String nonce) {
      checkNotEmpty(nonce, "nonce");
      for (int i = 0; i < nonce.length(); i++) {
        char c = nonce.charAt(i);
        if (c < 0x21 || c > 0x7E || c == ',') {
          throw new IllegalArgumentException("nonce contains invalid characters");
        }
      }
      return nonce;
    }

    private ScramMechanism mechanismNegotiation() {
      final ScramMechanism cbind = selectMechanism(scramMechanisms, true);
      final ScramMechanism noncbind = selectMechanism(scramMechanisms, false);

      ScramMechanism mechanismNegotiation = cbind != null ? cbind : noncbind;
      if (mechanismNegotiation == null) {
        throw new MechanismNegotiationException("Either a bare or -PLUS mechanism must be present");
      }

      // Negotiate on local copies so build() never alters the configured channel binding
      String type = cbindType;
      byte[] data = cbindData;

      // If explicitly DISABLED, ignore any passed data to enforce standard SCRAM
      if (bindingPolicy == ChannelBindingPolicy.DISABLE) {
        type = null;
        data = null;
      }

      Exception cbindFailure = null;
      // Extract the TLS_SERVER_END_POINT from the serverCertificate
      if (bindingPolicy != ChannelBindingPolicy.DISABLE && serverCertificate != null) {
        try {
          type = TlsServerEndpoint.TLS_SERVER_END_POINT;
          data = TlsServerEndpoint.getChannelBindingHash(serverCertificate);
        } catch (GeneralSecurityException e) {
          type = null;
          data = null; // e.g. Ed25519: no RFC 5929 hash is defined
          cbindFailure = e;
        }
      }

      // Check client capability constraints
      boolean serverSupportsPlus = cbind != null;
      boolean clientHasData = type != null && data != null
          && !type.isEmpty() && data.length > 0;

      // Strict Enforcement Policy
      if (bindingPolicy == ChannelBindingPolicy.REQUIRE) {
        if (!serverSupportsPlus) {
          throw new ChannelBindingException(
              "Channel binding is required, but the server does not support -PLUS mechanisms");
        }
        if (!clientHasData) {
          throw new ChannelBindingException(
              "Channel binding is required, but no channel binding data or type was provided", cbindFailure);
        }
        this.channelBinding = Gs2CbindFlag.CHANNEL_BINDING_REQUIRED;
        this.negotiatedCbindType = type;
        this.negotiatedCbindData = data;
        mechanismNegotiation = cbind;
      } else if (cbindFailure != null && serverSupportsPlus) {
        // Fail closed: the certificate comes from the peer, so an attacker can present one that
        // cannot be hashed (e.g. Ed25519). Falling back to 'n' would bypass downgrade protection.
        throw new ChannelBindingException(
            "Channel binding data could not be computed from the server certificate, "
                + "but the server supports channel binding", cbindFailure);
      } else if (bindingPolicy == ChannelBindingPolicy.ALLOW && serverSupportsPlus && clientHasData) {
        // Flexible Upgrade Policy
        this.channelBinding = Gs2CbindFlag.CHANNEL_BINDING_REQUIRED;
        this.negotiatedCbindType = type;
        this.negotiatedCbindData = data;
        mechanismNegotiation = cbind;
      } else {
        // Safe Downgrade
        if (noncbind == null) {
          throw new MechanismNegotiationException("A non-PLUS mechanism was not advertised by the server");
        }

        // RFC 5802 Protection: If the client possesses data but is forced to fallback
        // because the server lacks -PLUS, it MUST emit 'y' to intercept mid-flight downgrade attacks.
        // A certificate that could not be hashed still counts as client support: if an attacker
        // stripped -PLUS from the advertised list, a server that supports it rejects 'y'.
        this.channelBinding = clientHasData || cbindFailure != null
            ? Gs2CbindFlag.CLIENT_YES_SERVER_NOT
            : Gs2CbindFlag.CLIENT_NOT;
        this.negotiatedCbindType = null;
        this.negotiatedCbindData = null;
        mechanismNegotiation = noncbind;
      }

      return mechanismNegotiation;
    }

    /**
     * This method classifies SCRAM mechanisms by two properties: whether they support channel
     * binding; and a priority, which is higher for safer algorithms (like SHA-256 vs SHA-1).
     *
     * @param scramMechanisms The mechanisms supported by the other peer
     * @param channelBinding True to select {@code -PLUS} mechanisms.
     * @return The selected mechanism, or null if no mechanism matched
     */
    private static @Nullable ScramMechanism selectMechanism(
        @NotNull Collection<@NotNull String> scramMechanisms,
        boolean channelBinding) {
      ScramMechanism selectedMechanism = null;
      for (String mechanism : scramMechanisms) {
        ScramMechanism candidateMechanism = ScramMechanism.byName(mechanism);
        if (candidateMechanism != null && candidateMechanism.isPlus() == channelBinding
            && (selectedMechanism == null
                || candidateMechanism.ordinal() > selectedMechanism.ordinal())) {
          selectedMechanism = candidateMechanism;
        }
      }
      return selectedMechanism;
    }

  }

}
