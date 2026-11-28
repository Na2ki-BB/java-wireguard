package local.wireguard.crypto;

import java.security.SecureRandom;
import org.bouncycastle.math.ec.rfc7748.X25519;

public final class X25519Keys {

    public static final int KEY_SIZE = 32;

    private static final SecureRandom RANDOM = new SecureRandom();

    private X25519Keys() {
    }

    public static byte[] generatePrivateKey() {
        byte[] privateKey = new byte[KEY_SIZE];

        X25519.generatePrivateKey(RANDOM, privateKey); //privateKeyの中身を直接かきかえているため戻り値はなし

        return privateKey;
    }

    public static byte[] derivePublicKey(byte[] privateKey) {
        requireKeyLength(privateKey);

        byte[] publicKey = new byte[KEY_SIZE];

        X25519.generatePublicKey(privateKey, 0, publicKey, 0);

        return publicKey;
    }

    public static byte[] sharedSecret(
            byte[] privateKey,
            byte[] peerPublicKey) {
        requireKeyLength(privateKey);
        requireKeyLength(peerPublicKey);

        byte[] secret = new byte[KEY_SIZE];

        boolean valid = X25519.calculateAgreement(privateKey, 0, peerPublicKey, 0, secret, 0);

        if (!valid) {
            throw new IllegalArgumentException("Invalid X25519 shared secret");
        }

        return secret;
    }

    private static void requireKeyLength(byte[] key) {
        if (key == null || key.length != KEY_SIZE) {
            throw new IllegalArgumentException("Invalid X25519 key length");
        }
    }

}
