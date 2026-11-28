package local.wireguard.protocol;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

public final class HandshakeInitiation {
    public static final int MESSAGE_SIZE = 148;
    public static final int MAC1_OFFSET = 116;

    private HandshakeInitiation() {
    }

    public static byte[] encodePrefix(
        int senderindex,
        byte[] ephemeralPublicKey,
        byte[] encryptedStatic,
        byte[] encryptedTimestamp) {

            requireLength(ephemeralPublicKey, 32);
            requireLength(encryptedStatic, 48);
            requireLength(encryptedTimestamp, 28);

            ByteBuffer buffer = ByteBuffer.allocate(MAC1_OFFSET);
            buffer.order(ByteOrder.LITTLE_ENDIAN);

            buffer.putInt(MessageType.HANDSHAKE_INITIATION);
            buffer.putInt(senderindex);
            buffer.put(ephemeralPublicKey);
            buffer.put(encryptedStatic);
            buffer.put(encryptedTimestamp);

            return buffer.array();
        }

        private static void requireLength(byte[] data, int expected) {
            if (data == null || data.length != expected) {
                throw new IllegalArgumentException(
                    "Expected" + expected + "bytes");
            }
        }
}
