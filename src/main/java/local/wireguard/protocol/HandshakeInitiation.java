package local.wireguard.protocol;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public final class HandshakeInitiation {
    public static final int MESSAGE_SIZE = 148;
    public static final int MAC1_OFFSET = 116;

    private HandshakeInitiation() {
    }

    public static byte[] encodePrefix(
            int senderIndex,
            byte[] ephemeralPublicKey,
            byte[] encryptedStatic,
            byte[] encryptedTimestamp) {

        requireLength(ephemeralPublicKey, 32);
        requireLength(encryptedStatic, 48);
        requireLength(encryptedTimestamp, 28);

        ByteBuffer buffer = ByteBuffer.allocate(MAC1_OFFSET);
        buffer.order(ByteOrder.LITTLE_ENDIAN);

        buffer.putInt(MessageType.HANDSHAKE_INITIATION);
        buffer.putInt(senderIndex);
        buffer.put(ephemeralPublicKey);
        buffer.put(encryptedStatic);
        buffer.put(encryptedTimestamp);

        return buffer.array();
    }

    public static byte[] encodeWithoutCookie(
            int senderIndex,
            byte[] ephemeralPublicKey,
            byte[] encryptedStatic,
            byte[] encryptedTimestamp,
            byte[] receiverPublicKey) {

        byte[] prefix = encodePrefix(senderIndex, ephemeralPublicKey, encryptedStatic, encryptedTimestamp);
        byte[] mac1 = HandshakeMac.computeMac1(receiverPublicKey, prefix);

        ByteBuffer buffer = ByteBuffer.allocate(MESSAGE_SIZE); //この時点で148バイトすべてが0になるため、MAC2の書き込みが現時点で不要

        buffer.put(prefix);
        buffer.put(mac1);

        return buffer.array();
    }

    private static void requireLength(byte[] data, int expected) {
        if (data == null || data.length != expected) {
            throw new IllegalArgumentException(
                    "Expected " + expected + " bytes");
        }
    }
}
