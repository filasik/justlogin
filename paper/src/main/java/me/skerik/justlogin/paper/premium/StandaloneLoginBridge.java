package me.skerik.justlogin.paper.premium;

import io.netty.channel.Channel;
import io.netty.channel.ChannelFutureListener;
import io.netty.channel.ChannelHandlerContext;
import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.logging.Logger;
import javax.crypto.SecretKey;
import net.kyori.adventure.key.Key;
import net.kyori.adventure.text.Component;
import me.skerik.justlogin.core.service.MojangSessionClient;
import org.bukkit.Bukkit;
import org.bukkit.event.player.AsyncPlayerPreLoginEvent;
import org.jspecify.annotations.Nullable;

/**
 * Isolated reflective bridge to Paper's internal Netty channel pipeline and login packets ({@code 1.21.7–26.x}).
 * Keeps all Paper/Mojang internal lookups in one place and fails gracefully if an unsupported fork is used.
 */
public final class StandaloneLoginBridge implements LoginBridge {

    private final @Nullable KeyPair keyPair;
    private final byte[] publicKeyEncoded;

    private final Method addChannelListener;
    private final Method removeChannelListener;
    private final Class<?> listenerInterface;

    private final Class<?> helloPacketClass;
    private final Method helloNameMethod;
    private final Method helloProfileIdMethod;
    private final Constructor<?> helloCtor;

    private final Constructor<?> clientHelloCtor;
    private final boolean clientHelloTakesShouldAuth;

    private final Class<?> keyPacketClass;
    private final Method keyChallengeValidMethod;
    private final Method keySecretMethod;

    private final Class<?> connectionClass;
    private final Method connectionSetEncryptionKey;
    private final Field connectionChannelField;
    private final Field loginConnListenerField;
    private final Field loginListenerConnectionField;

    private final @Nullable Constructor<?> disconnectPacketCtor;
    private final @Nullable Method adventureAsVanilla;
    private final @Nullable Modern modern;

    private StandaloneLoginBridge(
            @Nullable KeyPair keyPair,
            Method addChannelListener,
            Method removeChannelListener,
            Class<?> listenerInterface,
            Class<?> helloPacketClass,
            Method helloNameMethod,
            Method helloProfileIdMethod,
            Constructor<?> helloCtor,
            Constructor<?> clientHelloCtor,
            boolean clientHelloTakesShouldAuth,
            Class<?> keyPacketClass,
            Method keyChallengeValidMethod,
            Method keySecretMethod,
            Class<?> connectionClass,
            Method connectionSetEncryptionKey,
            Field connectionChannelField,
            Field loginConnListenerField,
            Field loginListenerConnectionField,
            @Nullable Constructor<?> disconnectPacketCtor,
            @Nullable Method adventureAsVanilla,
            @Nullable Modern modern
    ) {
        this.keyPair = keyPair;
        this.publicKeyEncoded = keyPair == null ? new byte[0] : keyPair.getPublic().getEncoded();
        this.addChannelListener = addChannelListener;
        this.removeChannelListener = removeChannelListener;
        this.listenerInterface = listenerInterface;
        this.helloPacketClass = helloPacketClass;
        this.helloNameMethod = helloNameMethod;
        this.helloProfileIdMethod = helloProfileIdMethod;
        this.helloCtor = helloCtor;
        this.clientHelloCtor = clientHelloCtor;
        this.clientHelloTakesShouldAuth = clientHelloTakesShouldAuth;
        this.keyPacketClass = keyPacketClass;
        this.keyChallengeValidMethod = keyChallengeValidMethod;
        this.keySecretMethod = keySecretMethod;
        this.connectionClass = connectionClass;
        this.connectionSetEncryptionKey = connectionSetEncryptionKey;
        this.connectionChannelField = connectionChannelField;
        this.loginConnListenerField = loginConnListenerField;
        this.loginListenerConnectionField = loginListenerConnectionField;
        this.disconnectPacketCtor = disconnectPacketCtor;
        this.adventureAsVanilla = adventureAsVanilla;
        this.modern = modern;
    }

    public static @Nullable StandaloneLoginBridge tryCreate(Logger logger) {
        try {
            Class<?> holderClass = Class.forName("io.papermc.paper.network.ChannelInitializeListenerHolder");
            Class<?> listenerIface = Class.forName("io.papermc.paper.network.ChannelInitializeListener");
            Method addListener = holderClass.getMethod("addListener", Key.class, listenerIface);
            Method removeListener = holderClass.getMethod("removeListener", Key.class);

            Class<?> helloClass = nms("net.minecraft.network.protocol.login.ServerboundHelloPacket");
            Method helloName = findFirstMethod(helloClass, "name", "getName");
            Method helloUuid = findFirstMethod(helloClass, "profileId", "getProfileId");
            Constructor<?> helloCtor = helloClass.getConstructor(String.class, UUID.class);

            Class<?> clientHelloClass;
            try {
                clientHelloClass = nms("net.minecraft.network.protocol.login.ClientboundHelloPacket");
            } catch (ClassNotFoundException e) {
                // Minecraft 26.4+ replaced the RSA hello/key exchange with the X25519 session key exchange.
                return createModern(logger, helloClass, helloName, helloUuid, helloCtor,
                        addListener, removeListener, listenerIface);
            }
            Constructor<?> clientHelloCtor;
            boolean takesShouldAuth;
            try {
                clientHelloCtor = clientHelloClass.getConstructor(String.class, byte[].class, byte[].class, boolean.class);
                takesShouldAuth = true;
            } catch (NoSuchMethodException e) {
                clientHelloCtor = clientHelloClass.getConstructor(String.class, byte[].class, byte[].class);
                takesShouldAuth = false;
            }

            Class<?> keyClass = nms("net.minecraft.network.protocol.login.ServerboundKeyPacket");
            Method keyChallengeValid = keyClass.getMethod("isChallengeValid", byte[].class, PrivateKey.class);
            Method keySecret = keyClass.getMethod("getSecretKey", PrivateKey.class);

            Class<?> connClass = nms("net.minecraft.network.Connection");
            Method setEncKey = connClass.getMethod("setEncryptionKey", SecretKey.class);
            Field connChannel = findFieldByType(connClass, Channel.class);

            Class<?> paperLoginConnClass = Class.forName("io.papermc.paper.connection.PaperPlayerLoginConnection");
            Class<?> serverLoginListenerClass = nms("net.minecraft.server.network.ServerLoginPacketListenerImpl");
            Field loginConnListener = findFieldByType(paperLoginConnClass, serverLoginListenerClass);
            Field loginListenerConn = findFieldByType(serverLoginListenerClass, connClass);

            KeyPair serverKeyPair = resolveServerKeyPair();

            Constructor<?> disconnectCtor = null;
            Method asVanilla = null;
            try {
                Class<?> nmsComp = nms("net.minecraft.network.chat.Component");
                Class<?> discClass = nms("net.minecraft.network.protocol.login.ClientboundLoginDisconnectPacket");
                Class<?> advClass = Class.forName("io.papermc.paper.adventure.PaperAdventure");
                disconnectCtor = discClass.getConstructor(nmsComp);
                asVanilla = advClass.getMethod("asVanilla", Component.class);
            } catch (Throwable ignored) {
                disconnectCtor = null;
                asVanilla = null;
            }

            return new StandaloneLoginBridge(
                    serverKeyPair,
                    addListener,
                    removeListener,
                    listenerIface,
                    helloClass,
                    helloName,
                    helloUuid,
                    helloCtor,
                    clientHelloCtor,
                    takesShouldAuth,
                    keyClass,
                    keyChallengeValid,
                    keySecret,
                    connClass,
                    setEncKey,
                    connChannel,
                    loginConnListener,
                    loginListenerConn,
                    disconnectCtor,
                    asVanilla,
                    null
            );
        } catch (Throwable t) {
            logger.warning("Standalone Netty premium hook could not initialize on this server build ("
                    + t.getClass().getSimpleName() + ": " + t.getMessage() + "). Falling back to proxy/password mode.");
            return null;
        }
    }

    /**
     * Loads a vanilla server class. If Mojang moved it to another package in a new Minecraft version, it is
     * located by simple name inside the server jar that holds the login packets, so the hook survives renames.
     */
    private static Class<?> nms(String name) throws ClassNotFoundException {
        try {
            return Class.forName(name);
        } catch (ClassNotFoundException first) {
            String simple = name.substring(name.lastIndexOf('.') + 1);
            try {
                var source = Class.forName("net.minecraft.network.Connection").getProtectionDomain().getCodeSource();
                if (source != null) {
                    java.nio.file.Path jarPath = java.nio.file.Path.of(source.getLocation().toURI());
                    if (java.nio.file.Files.isRegularFile(jarPath)) {
                        try (java.util.zip.ZipFile zip = new java.util.zip.ZipFile(jarPath.toFile())) {
                            var entries = zip.entries();
                            while (entries.hasMoreElements()) {
                                String entry = entries.nextElement().getName();
                                if (entry.startsWith("net/minecraft/") && entry.endsWith("/" + simple + ".class")) {
                                    return Class.forName(entry.substring(0, entry.length() - 6).replace('/', '.'));
                                }
                            }
                        }
                    }
                }
            } catch (Exception | LinkageError ignored) {
                // fall through to the original error
            }
            throw first;
        }
    }

    private static @Nullable StandaloneLoginBridge createModern(
            Logger logger, Class<?> helloClass, Method helloName, Method helloUuid, Constructor<?> helloCtor,
            Method addListener, Method removeListener, Class<?> listenerIface) throws Exception {
        Class<?> keyExchangeClass = nms("net.minecraft.util.crypto.SessionKeyExchange");
        Class<?> factoryClass = nms("net.minecraft.util.crypto.SessionKeyExchange$ServerSideFactory");
        Class<?> sideClass = nms("net.minecraft.util.crypto.SessionKeyExchange$Side");
        Class<?> commonInfoClass = nms("net.minecraft.util.crypto.SessionCommonInfo");
        Class<?> peerInfoClass = nms("net.minecraft.util.crypto.PublicPeerInfo");
        Class<?> keysClass = nms("net.minecraft.util.crypto.SessionKeys");
        Class<?> ivGenClass = nms("net.minecraft.util.crypto.StreamCryptoUtils$IVGenerator");
        Class<?> ivPairClass = nms("net.minecraft.util.crypto.StreamCryptoUtils$IVPair");
        Class<?> clientKeyPacket = nms("net.minecraft.network.protocol.login.ClientboundKeyPacket");
        Class<?> serverKeyPacket = nms("net.minecraft.network.protocol.login.ServerboundKeyPacket");
        Class<?> applyOptions = nms("net.minecraft.network.protocol.login.ClientboundApplyOptionsPacket");
        Class<?> optionsApplied = nms("net.minecraft.network.protocol.login.ServerboundOptionsAppliedPacket");
        Class<?> connClass = nms("net.minecraft.network.Connection");
        Class<?> paperLoginConnClass = nms("io.papermc.paper.connection.PaperPlayerLoginConnection");
        Class<?> serverLoginListenerClass = nms("net.minecraft.server.network.ServerLoginPacketListenerImpl");

        Object factory = factoryClass.getConstructor(java.security.SecureRandom.class, long.class)
                .newInstance(new java.security.SecureRandom(), 0L);
        Object worldVersion = nms("net.minecraft.SharedConstants").getMethod("getCurrentVersion").invoke(null);
        int protocolVersion = (Integer) nms("net.minecraft.WorldVersion").getMethod("protocolVersion").invoke(worldVersion);

        Modern m = new Modern(
                factory,
                factoryClass.getMethod("createServerSide", io.netty.channel.ChannelId.class, String.class, int.class, boolean.class),
                protocolVersion,
                keyExchangeClass.getMethod("commonInfo"),
                keyExchangeClass.getMethod("publicKey"),
                keyExchangeClass.getMethod("createSessionKeys", peerInfoClass),
                commonInfoClass.getMethod("salt"),
                commonInfoClass.getMethod("authenticationRequested"),
                peerInfoClass.getConstructor(java.security.PublicKey.class, String.class),
                keysClass.getMethod("computeIntegrityDigest"),
                keysClass.getMethod("computeKeysAuthenticationDigest"),
                keysClass.getMethod("inboundStreamKey", sideClass),
                keysClass.getMethod("outboundStreamKey", sideClass),
                keyExchangeClass.getField("DEFAULT_SERVER_SIDE").get(null),
                ivGenClass.getConstructor(byte[].class),
                ivGenClass.getMethod("generatePair"),
                ivPairClass.getMethod("clientToServer"),
                ivPairClass.getMethod("serverToClient"),
                clientKeyPacket.getConstructor(long.class, String.class, java.security.PublicKey.class, boolean.class),
                serverKeyPacket,
                serverKeyPacket.getMethod("clientKey"),
                serverKeyPacket.getMethod("signature"),
                applyOptions.getConstructor(byte.class),
                optionsApplied,
                connClass,
                connClass.getMethod("setEncryptionKey", SecretKey.class,
                        javax.crypto.spec.IvParameterSpec.class, SecretKey.class, javax.crypto.spec.IvParameterSpec.class));

        Field connChannel = findFieldByType(connClass, Channel.class);
        Field loginConnListener = findFieldByType(paperLoginConnClass, serverLoginListenerClass);
        Field loginListenerConn = findFieldByType(serverLoginListenerClass, connClass);

        Constructor<?> disconnectCtor = null;
        Method asVanilla = null;
        try {
            Class<?> nmsComp = nms("net.minecraft.network.chat.Component");
            Class<?> discClass = nms("net.minecraft.network.protocol.login.ClientboundLoginDisconnectPacket");
            Class<?> advClass = Class.forName("io.papermc.paper.adventure.PaperAdventure");
            disconnectCtor = discClass.getConstructor(nmsComp);
            asVanilla = advClass.getMethod("asVanilla", Component.class);
        } catch (Throwable ignored) {
            disconnectCtor = null;
            asVanilla = null;
        }

        return new StandaloneLoginBridge(
                null, addListener, removeListener, listenerIface,
                helloClass, helloName, helloUuid, helloCtor,
                null, false, serverKeyPacket, null, null,
                connClass, m.setEncryptionKey(), connChannel, loginConnListener, loginListenerConn,
                disconnectCtor, asVanilla, m);
    }

    /** Reflection handles for the Minecraft 26.4+ session key handshake. */
    private record Modern(
            Object factory,
            Method createServerSide,
            int protocolVersion,
            Method commonInfo,
            Method publicKey,
            Method createSessionKeys,
            Method salt,
            Method authenticationRequested,
            Constructor<?> peerInfoCtor,
            Method integrityDigest,
            Method authDigest,
            Method inboundKey,
            Method outboundKey,
            Object serverSide,
            Constructor<?> ivGenCtor,
            Method ivGeneratePair,
            Method clientToServer,
            Method serverToClient,
            Constructor<?> keyPacketCtor,
            Class<?> serverboundKeyClass,
            Method clientKey,
            Method signature,
            Constructor<?> applyOptionsCtor,
            Class<?> optionsAppliedClass,
            Class<?> connectionClass,
            Method setEncryptionKey
    ) {
    }

    private final class ModernKeyExchange implements KeyExchange {
        private final Modern m;
        private final String username;
        private final Object exchange;
        private Object keys;
        private Object ivPair;

        ModernKeyExchange(Modern m, Channel channel, String username) throws Exception {
            this.m = m;
            this.username = username;
            synchronized (m.factory()) {
                this.exchange = m.createServerSide().invoke(
                        m.factory(), channel.id(), "server", m.protocolVersion(), true);
            }
        }

        @Override
        public Object requestPacket() throws Exception {
            Object common = m.commonInfo().invoke(exchange);
            long salt = (Long) m.salt().invoke(common);
            boolean auth = (Boolean) m.authenticationRequested().invoke(common);
            return m.keyPacketCtor().newInstance(salt, "server", m.publicKey().invoke(exchange), auth);
        }

        @Override
        public boolean isKeyPacket(Object msg) {
            return m.serverboundKeyClass().isInstance(msg);
        }

        @Override
        public boolean acceptKeyPacket(Object msg) {
            try {
                java.security.PublicKey clientKey = (java.security.PublicKey) m.clientKey().invoke(msg);
                byte[] signature = (byte[]) m.signature().invoke(msg);
                Object peer = m.peerInfoCtor().newInstance(clientKey, username);
                Object sessionKeys = m.createSessionKeys().invoke(exchange, peer);
                byte[] digest = (byte[]) m.integrityDigest().invoke(sessionKeys);
                if (signature == null || !java.security.MessageDigest.isEqual(digest, signature)) {
                    return false;
                }
                Object generator = m.ivGenCtor().newInstance((Object) digest);
                this.ivPair = m.ivGeneratePair().invoke(generator);
                this.keys = sessionKeys;
                return true;
            } catch (Throwable t) {
                return false;
            }
        }

        @Override
        public String serverId() {
            try {
                return (String) m.authDigest().invoke(keys);
            } catch (Exception e) {
                throw new IllegalStateException("Session key digest unavailable", e);
            }
        }

        @Override
        public Object applyEncryptionPacket() throws Exception {
            return m.applyOptionsCtor().newInstance((byte) 1);
        }

        @Override
        public boolean isOptionsAppliedPacket(Object msg) {
            return m.optionsAppliedClass().isInstance(msg);
        }

        @Override
        public void enableEncryption(Channel channel) throws Exception {
            Object packetHandler = channel.pipeline().get("packet_handler");
            if (packetHandler == null || !m.connectionClass().isInstance(packetHandler) || keys == null) {
                throw new IllegalStateException("Missing net.minecraft.network.Connection packet_handler on channel");
            }
            m.setEncryptionKey().invoke(packetHandler,
                    m.inboundKey().invoke(keys, m.serverSide()), m.clientToServer().invoke(ivPair),
                    m.outboundKey().invoke(keys, m.serverSide()), m.serverToClient().invoke(ivPair));
        }
    }

    @Override
    public @Nullable KeyExchange newKeyExchange(Channel channel, String username) throws Exception {
        return modern == null ? null : new ModernKeyExchange(modern, channel, username);
    }

    @Override
    public java.util.concurrent.@Nullable CompletableFuture<MojangSessionClient.HasJoinedResult> hasJoinedViaServer(
            String username, String serverId, @Nullable String clientIp) {
        try {
            Object mcServer = Bukkit.getServer().getClass().getMethod("getServer").invoke(Bukkit.getServer());
            // Resolved on every call: ViaVersion swaps the session service of the running server lazily.
            Object sessionService = findSessionService(mcServer);
            if (sessionService == null) return null;
            Method hasJoined = null;
            for (Method m : sessionService.getClass().getMethods()) {
                if (m.getName().equals("hasJoinedServer") && m.getParameterCount() == 3
                        && m.getParameterTypes()[0] == String.class && m.getParameterTypes()[1] == String.class) {
                    hasJoined = m;
                    break;
                }
            }
            if (hasJoined == null) return null;
            java.net.InetAddress ip = (clientIp == null || clientIp.isBlank())
                    ? null : java.net.InetAddress.getByName(clientIp);
            Method call = hasJoined;
            return java.util.concurrent.CompletableFuture.completedFuture(
                    readJoinResult(call.invoke(sessionService, username, serverId, ip)));
        } catch (java.lang.reflect.InvocationTargetException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            if (cause.getClass().getSimpleName().contains("AuthenticationUnavailable")) {
                return java.util.concurrent.CompletableFuture.completedFuture(
                        MojangSessionClient.HasJoinedResult.unavailable());
            }
            return java.util.concurrent.CompletableFuture.completedFuture(
                    MojangSessionClient.HasJoinedResult.unavailable());
        } catch (Throwable t) {
            return null;
        }
    }

    /** Finds the server's session service the same way translators hook it: a field, or a record holding it. */
    private static @Nullable Object findSessionService(Object mcServer) throws Exception {
        for (Class<?> cur = mcServer.getClass(); cur != null && cur != Object.class; cur = cur.getSuperclass()) {
            for (Field f : cur.getDeclaredFields()) {
                if (java.lang.reflect.Modifier.isStatic(f.getModifiers())) continue;
                String type = f.getType().getName();
                boolean direct = type.equals("com.mojang.authlib.minecraft.MinecraftSessionService")
                        || type.equals("com.mojang.authlib.minecraft.SessionService");
                if (!direct && !f.getType().isRecord()) continue;
                f.setAccessible(true);
                Object value = f.get(mcServer);
                if (value == null) continue;
                if (direct) return value;
                try {
                    Method accessor = value.getClass().getMethod("sessionService");
                    accessor.setAccessible(true);
                    Object nested = accessor.invoke(value);
                    if (nested != null) return nested;
                } catch (NoSuchMethodException ignored) {
                    // not the services record
                }
            }
        }
        return null;
    }

    private static MojangSessionClient.HasJoinedResult readJoinResult(@Nullable Object profileResult) throws Exception {
        if (profileResult == null) {
            return MojangSessionClient.HasJoinedResult.notAuthenticated();
        }
        Object profile = profileResult.getClass().getMethod("profile").invoke(profileResult);
        UUID id = (UUID) profile.getClass().getMethod("id").invoke(profile);
        String name = (String) profile.getClass().getMethod("name").invoke(profile);
        String texturesValue = null;
        String texturesSignature = null;
        try {
            Object props = profile.getClass().getMethod("properties").invoke(profile);
            Object textures = props.getClass().getMethod("get", Object.class).invoke(props, "textures");
            if (textures instanceof Iterable<?> it) {
                for (Object prop : it) {
                    texturesValue = (String) prop.getClass().getMethod("value").invoke(prop);
                    texturesSignature = (String) prop.getClass().getMethod("signature").invoke(prop);
                    break;
                }
            }
        } catch (Throwable ignored) {
            // textures are optional
        }
        if (id == null || name == null) {
            return MojangSessionClient.HasJoinedResult.notAuthenticated();
        }
        return new MojangSessionClient.HasJoinedResult(
                MojangSessionClient.Status.VERIFIED, id, name, texturesValue, texturesSignature, 200);
    }

    private static KeyPair resolveServerKeyPair() throws Exception {
        try {
            Object server = Bukkit.getServer();
            Method getMcServer = server.getClass().getMethod("getServer");
            Object mcServer = getMcServer.invoke(server);
            Method getKeyPair = mcServer.getClass().getMethod("getKeyPair");
            Object kpObj = getKeyPair.invoke(mcServer);
            if (kpObj instanceof KeyPair kp && kp.getPublic() != null && kp.getPrivate() != null) {
                return kp;
            }
        } catch (Throwable ignored) {
        }
        KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
        gen.initialize(1024);
        return gen.generateKeyPair();
    }

    private static Method findFirstMethod(Class<?> owner, String... names) throws NoSuchMethodException {
        for (String name : names) {
            try {
                Method m = owner.getMethod(name);
                m.setAccessible(true);
                return m;
            } catch (NoSuchMethodException ignored) {
            }
        }
        throw new NoSuchMethodException(owner.getName() + " has none of " + String.join(", ", names));
    }

    private static Field findFieldByType(Class<?> owner, Class<?> targetType) throws NoSuchFieldException {
        for (Class<?> cur = owner; cur != null; cur = cur.getSuperclass()) {
            for (Field f : cur.getDeclaredFields()) {
                if (targetType.isAssignableFrom(f.getType())) {
                    f.setAccessible(true);
                    return f;
                }
            }
        }
        throw new NoSuchFieldException("No field of type " + targetType.getName() + " in " + owner.getName());
    }

    public void registerChannelListener(Key key, Consumer<Channel> onInit) throws Exception {
        Object proxy = Proxy.newProxyInstance(
                listenerInterface.getClassLoader(),
                new Class<?>[]{listenerInterface},
                (p, method, args) -> {
                    if ("afterInitChannel".equals(method.getName()) && args != null && args.length == 1
                            && args[0] instanceof Channel ch) {
                        onInit.accept(ch);
                        return null;
                    }
                    if ("equals".equals(method.getName()) && args != null && args.length == 1) {
                        return p == args[0];
                    }
                    if ("hashCode".equals(method.getName())) {
                        return System.identityHashCode(p);
                    }
                    if ("toString".equals(method.getName())) {
                        return "JustLoginChannelInitializeListener[" + key + "]";
                    }
                    return null;
                }
        );
        addChannelListener.invoke(null, key, proxy);
    }

    public void unregisterChannelListener(Key key) {
        try {
            removeChannelListener.invoke(null, key);
        } catch (Throwable ignored) {
        }
    }

    public byte[] publicKeyEncoded() {
        return publicKeyEncoded;
    }

    public @Nullable HelloPacketInfo inspectHelloPacket(Object msg) {
        if (!helloPacketClass.isInstance(msg)) return null;
        try {
            String name = (String) helloNameMethod.invoke(msg);
            UUID profileId = (UUID) helloProfileIdMethod.invoke(msg);
            if (name == null) return null;
            return new HelloPacketInfo(name, profileId);
        } catch (Throwable ignored) {
            return null;
        }
    }

    public Object newHelloPacket(String canonicalName, UUID mojangUuid, Object originalFallback) {
        try {
            return helloCtor.newInstance(canonicalName, mojangUuid);
        } catch (Throwable ignored) {
            return originalFallback;
        }
    }

    public Object newEncryptionRequestPacket(byte[] verifyToken) throws Exception {
        if (clientHelloTakesShouldAuth) {
            return clientHelloCtor.newInstance("", publicKeyEncoded, verifyToken, true);
        }
        return clientHelloCtor.newInstance("", publicKeyEncoded, verifyToken);
    }

    public boolean isKeyPacket(Object msg) {
        return keyPacketClass.isInstance(msg);
    }

    public @Nullable SecretKey decryptVerifiedKeyPacket(Object msg, byte[] expectedChallenge) {
        if (!keyPacketClass.isInstance(msg)) return null;
        try {
            if (keyPair == null || keyChallengeValidMethod == null || keySecretMethod == null) return null;
            PrivateKey priv = keyPair.getPrivate();
            Boolean valid = (Boolean) keyChallengeValidMethod.invoke(msg, expectedChallenge, priv);
            if (!Boolean.TRUE.equals(valid)) {
                return null;
            }
            return (SecretKey) keySecretMethod.invoke(msg, priv);
        } catch (Throwable ignored) {
            return null;
        }
    }

    public void enableEncryption(Channel channel, SecretKey secretKey) throws Exception {
        Object packetHandler = channel.pipeline().get("packet_handler");
        if (packetHandler == null || !connectionClass.isInstance(packetHandler)) {
            throw new IllegalStateException("Missing net.minecraft.network.Connection packet_handler on channel");
        }
        connectionSetEncryptionKey.invoke(packetHandler, secretKey);
    }

    public @Nullable Channel extractChannel(AsyncPlayerPreLoginEvent event) {
        try {
            Object loginConn = event.getConnection();
            Object listener = loginConnListenerField.get(loginConn);
            if (listener == null) return null;
            Object conn = loginListenerConnectionField.get(listener);
            if (conn == null) return null;
            return (Channel) connectionChannelField.get(conn);
        } catch (Throwable ignored) {
            return null;
        }
    }

    public void sendDisconnect(ChannelHandlerContext ctx, Component message) {
        if (disconnectPacketCtor != null && adventureAsVanilla != null && ctx.channel().isActive()) {
            try {
                Object nmsComp = adventureAsVanilla.invoke(null, message);
                Object pkt = disconnectPacketCtor.newInstance(nmsComp);
                ctx.channel().writeAndFlush(pkt).addListener(ChannelFutureListener.CLOSE);
                return;
            } catch (Throwable ignored) {
            }
        }
        ctx.close();
    }
}
