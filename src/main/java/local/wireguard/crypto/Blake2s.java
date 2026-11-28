package local.wireguard.crypto;

import java.util.Objects;
import org.bouncycastle.crypto.digests.Blake2sDigest;

public final class Blake2s {

    private Blake2s() {
    }

    public static byte[] hash256(byte[] input) {
        Blake2sDigest digest = new Blake2sDigest(256);
        return digest(digest, input);
    }

    public static byte[] mac128(byte[] key, byte[] input) {
        if (key == null || key.length == 0 || key.length > 32) {
            throw new IllegalArgumentException("Invalid BLAKE2s key length");
        }

        Blake2sDigest digest = new Blake2sDigest(key, 16, null, null);
        return digest(digest, input);
    }

    private static byte[] digest(Blake2sDigest digest, byte[] input) {
        Objects.requireNonNull(input, "input");

        digest.update(input, 0, input.length);

        byte[] output = new byte[digest.getDigestSize()];
        digest.doFinal(output, 0);

        return output;
    }
}
