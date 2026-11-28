package local.wireguard.protocol;

public final class MessageType {

    public static final int HANDSHAKE_INITIATION = 1;
    public static final int HANDSHAKE_RESPONSE = 2;
    public static final int COOKIE_REPLY = 3;
    public static final int TRANSPORT_DATA = 4;

    private MessageType() {
    }

    public static int readType(byte[] packet) {
        if (packet == null || packet.length < 4) {
            throw new IllegalArgumentException("Invalid message header");
        }

        if (packet[1] != 0 || packet[2] != 0 || packet[3] != 0) {
            throw new IllegalArgumentException("Invalid reserved bytes");
        }

        int type = Byte.toUnsignedInt(packet[0]);

        if (type < HANDSHAKE_INITIATION || type > TRANSPORT_DATA) {
            throw new IllegalArgumentException("Unknown message type");
        }

        return type;
    }
}