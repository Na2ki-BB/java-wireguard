package local.wireguard.crypto;

import java.util.Arrays;
import java.util.Objects;

public final class WireGuardKdf {

    private static final int KEY_SIZE = 32;

    private WireGuardKdf() {
    }

    public static byte[][] derive(
            byte[] chainingKey,
            byte[] input,
            int outputCount) {

        if (chainingKey == null || chainingKey.length != KEY_SIZE) {
            throw new IllegalArgumentException("Invalid chaining key length");
        }

        if (outputCount < 1 || outputCount > 3) {
            throw new IllegalArgumentException("Invalid output count");
        }

        Objects.requireNonNull(input, "input");

        byte[] temp = HmacBlake2s.compute(chainingKey, input);

        byte[][] outputs = new byte[outputCount][];
        byte[] previous = new byte[0];

        try {
            for (int i = 0; i < outputCount; i++) {
                byte[] message = Arrays.copyOf(previous, previous.length + 1);

                message[previous.length] = (byte) (i + 1);

                outputs[i] = HmacBlake2s.compute(temp, message);
                previous = outputs[i];
            }

            return outputs;
        } finally {
            Arrays.fill(temp, (byte) 0);
        }
    }

}
