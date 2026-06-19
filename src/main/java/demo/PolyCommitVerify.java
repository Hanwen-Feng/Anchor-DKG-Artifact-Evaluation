package demo;

import edu.alibaba.mpc4j.common.tool.crypto.ecc.Ecc;
import edu.alibaba.mpc4j.common.tool.crypto.ecc.EccFactory;
import edu.alibaba.mpc4j.common.tool.polynomial.zp.ZpPoly;
import edu.alibaba.mpc4j.common.tool.utils.BigIntegerUtils;
import org.bouncycastle.math.ec.ECPoint;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.stream.IntStream;

public class PolyCommitVerify {
    private static final EccFactory.EccType eccType = EccFactory.EccType.SEC_P256_K1_BC;
    private final static Ecc ecc = EccFactory.createInstance(eccType);

    private Integer GROUP_SIZE;

    private Integer DEGREE_T;

    private SecureRandom SECURE_RANDOM;

    public ZpPoly zpPoly;

    private BigInteger[] zeroToNArray;

    private BigInteger[] CMDualArray;

    public PolyCommitVerify(Integer groupSize, Integer t){
        GROUP_SIZE = groupSize;
        this.zpPoly = EccZpPolyFactory.createInstance(EccZpPolyFactory.ZpPolyType.JDK_ECC_LAGRANGE, ecc.getN());
        DEGREE_T = t;
        SECURE_RANDOM = new SecureRandom();
        zeroToNArray = IntStream.range(0, GROUP_SIZE + 1)
                .mapToObj(BigInteger::valueOf)
                .toArray(BigInteger[]::new);
        CMDualArray = creatDualArray();
    }

    public boolean verify(ECPoint[] cmArray){
        if (cmArray.length != GROUP_SIZE +1){
            return false;
        }
        ECPoint[] PowerArray = new ECPoint[GROUP_SIZE + 1];
        Arrays.setAll(PowerArray, i -> ecc.multiply(cmArray[i], CMDualArray[i]));
        ECPoint result = Arrays.stream(PowerArray).reduce(
                ecc::add).orElse(null);
       // ECPoint rec = ecc.multiply(g, dealOutput.secretPolyEval[1]).add(ecc.multiply(h, dealOutput.hidePolyEval[1]));

        if (!ecc.getInfinity().equals(result)) {
            return false;
        } else {
            return true;
        }
    }

    private BigInteger[] creatDualArray() {
        BigInteger[] CMDualArray = new BigInteger[GROUP_SIZE + 1];
        BigInteger[] randZpPolyDegNMinusTCoeff = IntStream.range(0, GROUP_SIZE - DEGREE_T)
                .mapToObj(index -> BigIntegerUtils.randomNonNegative(ecc.getN(), SECURE_RANDOM))
                .toArray(BigInteger[]::new);
        BigInteger[] numeratorArray = zpPoly.evaluate(randZpPolyDegNMinusTCoeff, zeroToNArray);
        BigInteger[] denominatorArray = new BigInteger[GROUP_SIZE + 1];
        for (int i = 0; i < GROUP_SIZE + 1; i++) {
            BigInteger pi = BigInteger.ONE;
            for (int j = 0; j < GROUP_SIZE + 1; j++) {
                if (i != j) {
                    pi = pi.multiply(BigInteger.valueOf(i - j)).mod(ecc.getN());
                }
            }
            denominatorArray[i] = pi;
        }
        Arrays.setAll(CMDualArray, i ->
                numeratorArray[i]
                        .multiply(denominatorArray[i].modInverse(ecc.getN()))
                        .mod(ecc.getN()));
        return CMDualArray;
    }

}
