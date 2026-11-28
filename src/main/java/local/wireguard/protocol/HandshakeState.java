package local.wireguard.protocol;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import local.wireguard.crypto.Blake2s;

public final class HandshakeState {

    private static final byte[] CONSTRUCTION = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s" // ChainingKey生成に使用する初期値
            .getBytes(StandardCharsets.UTF_8);

    private static final byte[] IDENTIFIER = "WireGuard v1 zx2c4 Jason@zx2c4.com" // ハッシュ生成に使用する初期値
            .getBytes(StandardCharsets.UTF_8);

    private byte[] chainingKey;
    private byte[] hash;

    public HandshakeState(byte[] responderPublicKey) {
        if (responderPublicKey == null || responderPublicKey.length != 32) {
            throw new IllegalArgumentException("Invalid responder public key length");
        }

        chainingKey = Blake2s.hash256(CONSTRUCTION);
        hash = hashTogether(chainingKey, IDENTIFIER);
        hash = hashTogether(hash, responderPublicKey);
    }

    public byte[] getChainingKey() {
        return chainingKey.clone();
    }

    public byte[] getHash() {
        return hash.clone();
    }

    private static byte[] hashTogether(byte[] first, byte[] second) {
        ByteBuffer buffer = ByteBuffer.allocate(first.length + second.length);

        buffer.put(first);
        buffer.put(second);

        return Blake2s.hash256(buffer.array());
    }

}
