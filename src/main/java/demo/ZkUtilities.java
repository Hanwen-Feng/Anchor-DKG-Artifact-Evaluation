package demo;

import com.google.common.primitives.Bytes;
import edu.alibaba.mpc4j.common.tool.crypto.ecc.Ecc;
import edu.alibaba.mpc4j.common.tool.crypto.ecc.EccFactory;
import edu.alibaba.mpc4j.common.tool.crypto.hash.Hash;
import edu.alibaba.mpc4j.common.tool.crypto.hash.HashFactory;
import org.bouncycastle.math.ec.ECPoint;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;

public class ZkUtilities {
    private final static Integer H2OutputByteLength = 32; // bit length 256
    private static final EccFactory.EccType eccType = EccFactory.EccType.SEC_P256_K1_BC;
    private final static Hash H2 = HashFactory.createInstance(HashFactory.HashType.JDK_SHA256, H2OutputByteLength);
    private final static Ecc ecc = EccFactory.createInstance(eccType);
    private final static ECPoint g = ecc.getG(); // generator
    private final static BigInteger q = ecc.getN(); // order
    private final static boolean compressEncoding = true;

    public static List<byte[]> getSchnorrProof (BigInteger secret, ECPoint base) {
        SecureRandom secureRandom = new SecureRandom();
        ECPoint publicKey = ecc.multiply(base, secret);
        BigInteger nonce = ecc.randomZn(secureRandom);
        ECPoint gNonce = ecc.multiply(base, nonce);
        BigInteger challenge = new BigInteger(1, H2.digestToBytes(
                Bytes.concat(
                        gNonce.getEncoded(compressEncoding),
                        publicKey.getEncoded(compressEncoding)
                )
        ));
        BigInteger z = (nonce.add(challenge.multiply(secret))).mod(q);
        return Arrays.asList(
                challenge.toByteArray(),
                z.toByteArray()
        );
    }

    public static boolean verifySchnorrProof(List<byte[]> proof, ECPoint publicKey, ECPoint base) {
        assert proof.size() == 2;
        BigInteger challenge = new BigInteger(proof.get(0));
        BigInteger z = new BigInteger(proof.get(1));
        ECPoint expectedGNonce = ecc.subtract(ecc.multiply(base, z), ecc.multiply(publicKey, challenge));
        BigInteger expectedChallenge = new BigInteger(1, H2.digestToBytes(
                Bytes.concat(
                        expectedGNonce.getEncoded(compressEncoding),
                        publicKey.getEncoded(compressEncoding)
                )
        ));
        return challenge.equals(expectedChallenge);
    }

    public static List<byte[]> getPedersenProof(BigInteger hide, ECPoint h){
        return getSchnorrProof(hide,h);
    }

    public static boolean verifyPedersenProof(List<byte[]> proof, BigInteger secret, ECPoint commit, ECPoint h){
        ECPoint bigH = ecc.subtract(commit, ecc.multiply(g, secret));
        return verifySchnorrProof(proof, bigH, h);
    }

    public static PkProof getPkProof(BigInteger sk, BigInteger hide, ECPoint h){
        List<byte[]> proof1 = getSchnorrProof(sk,g);
        List<byte[]> proof2 = getSchnorrProof(hide, h);
        return new PkProof(proof1, proof2);
    }

    public static boolean verifyPkProof(PkProof proof, ECPoint pk, ECPoint commit, ECPoint h){
        ECPoint bigH = ecc.subtract(commit, pk);
        return verifySchnorrProof(proof.proof1,pk, g) && verifySchnorrProof(proof.proof2, bigH, h);
    }

    public static class PkProof{
        List<byte[]> proof1;
        List<byte[]> proof2;
        PkProof( List<byte[]> proof1, List<byte[]> proof2){
            this.proof1 = proof1;
            this.proof2 = proof2;
        }
    }
}
