package local.wireguard.crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import java.util.Objects;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class ChaCha20Poly1305 {

    private ChaCha20Poly1305() {
    }

    public static byte[] encrypt(
            byte[] key,
            long counter,
            byte[] plaintext,
            byte[] aad) throws GeneralSecurityException {
        return crypt(Cipher.ENCRYPT_MODE,
                key, counter, plaintext, aad);
    }

    public static byte[] decrypt(
            byte[] key,
            long counter,
            byte[] ciphertext,
            byte[] aad) throws GeneralSecurityException {
        return crypt(Cipher.DECRYPT_MODE,
                key, counter, ciphertext, aad);
    }

    private static byte[] crypt(
            int mode,
            byte[] key,
            long counter,
            byte[] input,
            byte[] aad) throws GeneralSecurityException {

        if (key == null || key.length != 32) {
            throw new IllegalArgumentException("Invalid ChaCha20 key length");
        }

        Objects.requireNonNull(input, "input");
        Objects.requireNonNull(aad, "aad");

        byte[] nonce = ByteBuffer.allocate(12)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putInt(0)
                .putLong(counter)
                .array();

        Cipher cipher = Cipher.getInstance("ChaCha20-Poly1305");

        cipher.init(mode,
                new SecretKeySpec(key, "ChaCha20"),
                new IvParameterSpec(nonce));
        cipher.updateAAD(aad);

        return cipher.doFinal(input);
    }

}
