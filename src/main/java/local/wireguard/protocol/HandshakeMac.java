package local.wireguard.protocol;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import local.wireguard.crypto.Blake2s;

public final class HandshakeMac {

    private static final byte[] LABEL_MAC1 = "mac1----".getBytes(StandardCharsets.UTF_8);

    private HandshakeMac() {
    }

    public static byte[] computeMac1(
            byte[] receiverPublicKey,
            byte[] messagePrefix) {

        if (receiverPublicKey == null || receiverPublicKey.length != 32) {
            throw new IllegalArgumentException("Inavalid public key length");
        }

        ByteBuffer keyInput = ByteBuffer.allocate(
                LABEL_MAC1.length + receiverPublicKey.length);

        keyInput.put(LABEL_MAC1);
        keyInput.put(receiverPublicKey);

        byte[] macKey = Blake2s.hash256(keyInput.array());

        return Blake2s.mac128(macKey, messagePrefix);
    }

}
