package demo;

import edu.alibaba.mpc4j.common.tool.crypto.ecc.Ecc;
import edu.alibaba.mpc4j.common.tool.crypto.ecc.EccFactory;

import java.math.BigInteger;

import org.bouncycastle.math.ec.ECPoint;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class GjkrDkgNodeTest {

    @Test
    public void testGjkrDkgHappyPath() {
        Ecc ecc = EccFactory.createInstance(EccFactory.EccType.SEC_P256_K1_BC);
        int groupSize = 4;
        int thresholdT = 2;
        byte[] sid = "test-session-id".getBytes();

        GjkrDkgNode[] nodes = new GjkrDkgNode[groupSize];
        for (int i = 0; i < groupSize; i++) {
            // Node IDs are 1-indexed in the implementation (1 to groupSize)
            nodes[i] = new GjkrDkgNode(groupSize, thresholdT, i + 1);
        }

        // Round 1: Setup and Commit
        GjkrDkgNode.RoundOneOutput[] r1Outputs = new GjkrDkgNode.RoundOneOutput[groupSize];
        for (int i = 0; i < groupSize; i++) {
            r1Outputs[i] = nodes[i].roundOne(sid);
        }

        // Round 2: Verifying first round messages
        GjkrDkgNode.RoundTwoOutput[] r2Outputs = new GjkrDkgNode.RoundTwoOutput[groupSize];
        for (int i = 0; i < groupSize; i++) {
            GjkrDkgNode.RoundTwoInput r2Input = nodes[i].new RoundTwoInput(r1Outputs, i + 1);
            r2Outputs[i] = nodes[i].roundTwo(r2Input);
            Assertions.assertTrue(r2Outputs[i].isEmpty(), "There should be no complaints in the happy path");
        }

        // Round 3: Handle complaints (none expected)
        GjkrDkgNode.RoundThreeOutput[] r3Outputs = new GjkrDkgNode.RoundThreeOutput[groupSize];
        for (int i = 0; i < groupSize; i++) {
            r3Outputs[i] = nodes[i].roundThree(r2Outputs);
            // In GJKR, repudiations are not explicitly returned in RoundThreeOutput,
            // but the logic for handling them is internal to RoundFour.
            // For a happy path, we expect no complaints, so no repudiations are needed.
        }

        // Round 4: Public key share generation
        GjkrDkgNode.RoundFourOutput[] r4Outputs = new GjkrDkgNode.RoundFourOutput[groupSize];
        for (int i = 0; i < groupSize; i++) {
            r4Outputs[i] = nodes[i].roundFour(r3Outputs);
        }

        // Protocol End & Final Verification
        ECPoint expectedPk = null;
        BigInteger[] skShares = new BigInteger[groupSize];

        for (int i = 0; i < groupSize; i++) {
            GjkrDkgNode.FinalOutput finalOutput = nodes[i].protocolEnd(r4Outputs);
            Assertions.assertNotNull(finalOutput.pk, "Public key should not be null");
            Assertions.assertNotNull(finalOutput.skShare, "Secret key share should not be null");
            skShares[i] = finalOutput.skShare;

            if (expectedPk == null) {
                expectedPk = finalOutput.pk;
            } else {
                Assertions.assertEquals(expectedPk.normalize(), finalOutput.pk.normalize(),
                        "Node " + (i + 1) + " did not agree on the correct global public key!");
            }
        }

        // Share consistency check: Reconstruct the secret key from the first thresholdT + 1 shares
        BigInteger[] evaluatePositions = new BigInteger[thresholdT + 1];
        for (int i = 0; i <= thresholdT; i++) {
            evaluatePositions[i] = BigInteger.valueOf(i + 1); // Node IDs are 1-indexed
        }
        LagrangeBasisModP basis = new LagrangeBasisModP(ecc.getN(), evaluatePositions);
        BigInteger[] lagrangeCoeffs = basis.evaluateBasis(BigInteger.ZERO);
        BigInteger reconstructedSk = BigInteger.ZERO;
        for (int i = 0; i <= thresholdT; i++) {
            BigInteger term = skShares[i].multiply(lagrangeCoeffs[i]).mod(ecc.getN());
            reconstructedSk = reconstructedSk.add(term).mod(ecc.getN());
        }
        ECPoint reconstructedPk = ecc.multiply(ecc.getG(), reconstructedSk);
        Assertions.assertEquals(expectedPk.normalize(), reconstructedPk.normalize(),
                "Reconstructed public key from secret shares does not match the agreed public key!");
    }
}