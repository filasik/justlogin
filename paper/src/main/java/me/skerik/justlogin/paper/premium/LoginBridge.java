package me.skerik.justlogin.paper.premium;

import io.netty.channel.Channel;
import io.netty.channel.ChannelHandlerContext;
import java.util.UUID;
import me.skerik.justlogin.core.service.MojangSessionClient;
import java.util.function.Consumer;
import javax.crypto.SecretKey;
import net.kyori.adventure.key.Key;
import net.kyori.adventure.text.Component;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.jspecify.annotations.Nullable;

/**
 * Abstraction over Paper's internal Netty channel pipeline and login packets so
 * {@link StandalonePremiumManager} can run without hard NMS compile dependencies and be unit-tested.
 */
public interface LoginBridge {

    record HelloPacketInfo(String username, @Nullable UUID profileId) {
    }

    void registerChannelListener(Key key, Consumer<Channel> onInit) throws Exception;

    void unregisterChannelListener(Key key);

    byte[] publicKeyEncoded();

    @Nullable HelloPacketInfo inspectHelloPacket(Object msg);

    Object newHelloPacket(String canonicalName, UUID mojangUuid, Object originalFallback);

    Object newEncryptionRequestPacket(byte[] verifyToken) throws Exception;

    boolean isKeyPacket(Object msg);

    @Nullable SecretKey decryptVerifiedKeyPacket(Object msg, byte[] expectedChallenge);

    void enableEncryption(Channel channel, SecretKey secretKey) throws Exception;

    @Nullable Channel extractChannel(AsyncPlayerPreLoginEvent event);

    void sendDisconnect(ChannelHandlerContext ctx, Component message);

    /**
     * Session key handshake used by Minecraft 26.4+ (X25519 key exchange, signed with an integrity digest, encryption
     * switched on only after an explicit options-applied acknowledgement). One instance per connection.
     */
    interface KeyExchange {
        /** The clientbound key packet that starts the handshake. */
        Object requestPacket() throws Exception;

        boolean isKeyPacket(Object msg);

        /** Verifies the client's key packet (key agreement + integrity signature); {@code false} means tampering. */
        boolean acceptKeyPacket(Object msg);

        /** The server id string that the client registered with Mojang for this handshake ({@code hasJoined}). */
        String serverId();

        /** Packet that tells the client to switch stream encryption on. */
        Object applyEncryptionPacket() throws Exception;

        boolean isOptionsAppliedPacket(Object msg);

        /** Installs the negotiated stream ciphers on the connection. */
        void enableEncryption(Channel channel) throws Exception;
    }

    /**
     * Mojang {@code hasJoined} check performed through the server's own session service (the same object vanilla
     * uses). Protocol translators such as ViaVersion hook that service to substitute the server id of clients with
     * another protocol version, which a direct HTTP call would bypass. Returns {@code null} when the server's session
     * service cannot be used, in which case the plugin's own HTTP client is used.
     */
    default java.util.concurrent.@Nullable CompletableFuture<MojangSessionClient.HasJoinedResult> hasJoinedViaServer(
            String username, String serverId, @Nullable String clientIp) {
        return null;
    }

    /** Starts the 26.4+ handshake for a connection; {@code null} on bridges that use the legacy RSA handshake. */
    default @Nullable KeyExchange newKeyExchange(Channel channel, String username) throws Exception {
        return null;
    }
}
