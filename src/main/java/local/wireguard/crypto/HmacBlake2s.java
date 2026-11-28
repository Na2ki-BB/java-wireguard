package local.wireguard.crypto;

import java.util.Objects;
import org.bouncycastle.crypto.digests.Blake2sDigest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;

public final class HmacBlake2s {

    private HmacBlake2s() {
    }

    public static byte[] compute(byte[] key, byte[] input) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(input, "input");

        HMac hmac = new HMac(new Blake2sDigest(256));

        hmac.init(new KeyParameter(key));
        hmac.update(input, 0, input.length);

        byte[] output = new byte[hmac.getMacSize()];
        hmac.doFinal(output, 0);

        return output;
    }
}
