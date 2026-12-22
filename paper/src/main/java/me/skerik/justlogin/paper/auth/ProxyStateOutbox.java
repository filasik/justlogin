package me.skerik.justlogin.paper.auth;

import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import me.skerik.justlogin.core.crypto.ProxyTokenSigner;
import org.jspecify.annotations.Nullable;

/**
 * Holds the latest backend-to-proxy {@code justlogin:auth} state for players whose connection has not yet
 * registered the channel.
 *
 * <p>Paper's {@code Player#sendPluginMessage} silently drops a message unless the connection registered
 * the channel. Velocity and BungeeCord register their channels with the backend only after they receive
 * JoinGame, which is after {@code PlayerJoinEvent}. A {@code BACKEND_AUTH_OK} sent at join time (Dialog
 * login in the Configuration phase, resumed session, standalone premium) would be lost, so it is parked
 * here and sent once {@code PlayerRegisterChannelEvent} fires for the channel.
 *
 * <p>Only the latest state per player is kept: a later {@code LOGOUT} replaces a pending
 * {@code BACKEND_AUTH_OK}. The message is signed when it is actually sent, so its timestamp stays fresh.
 */
public final class ProxyStateOutbox {

    public record Notice(ProxyTokenSigner.MessageType type, long accountId) {}

    private final Map<UUID, Notice> pending = new ConcurrentHashMap<>();

    /**
     * Records a state change.
     *
     * @return the notice to send now if the channel is registered, otherwise {@code null} (parked)
     */
    public @Nullable Notice offer(UUID player, ProxyTokenSigner.MessageType type, long accountId, boolean channelRegistered) {
        Notice notice = new Notice(type, accountId);
        if (!channelRegistered) {
            pending.put(player, notice);
            return null;
        }
        pending.remove(player);
        return notice;
    }

    /** Removes and returns the parked notice for a player whose channel has just been registered. */
    public @Nullable Notice take(UUID player) {
        return pending.remove(player);
    }

    public void clear(UUID player) {
        pending.remove(player);
    }

    int size() {
        return pending.size();
    }
}
