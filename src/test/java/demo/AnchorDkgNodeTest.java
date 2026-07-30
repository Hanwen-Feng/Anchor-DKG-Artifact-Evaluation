package demo;

import edu.alibaba.mpc4j.common.tool.crypto.ecc.Ecc;
import edu.alibaba.mpc4j.common.tool.crypto.ecc.EccFactory;

import java.util.HashSet;
import java.util.Set;
import java.math.BigInteger;

import org.bouncycastle.math.ec.ECPoint;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

public class AnchorDkgNodeTest {

    @Test
    public void testAnchorDkgHappyPath() {
        Ecc ecc = EccFactory.createInstance(EccFactory.EccType.SEC_P256_K1_BC);
        int groupSize = 4;
        int thresholdT = 2;
        byte[] sid = "test-session-id".getBytes();
        // Set repeatParties to be the last thresholdT nodes
        Set<Integer> repeatParties = new HashSet<>();
        for (int i = groupSize - thresholdT + 1; i <= groupSize; i++) {
            repeatParties.add(i);
        }

                AnchorDkgNode[] nodes = new AnchorDkgNode[groupSize];
        java.security.SecureRandom secureRandom = new java.security.SecureRandom();
        for (int i = 0; i < groupSize; i++) {
            byte[] masterKey = new byte[16];
            secureRandom.nextBytes(masterKey);
            // Node IDs are 1-indexed in the implementation (1 to groupSize)
            nodes[i] = new AnchorDkgNode(groupSize, thresholdT, i + 1, repeatParties, masterKey);
        }


        // Round 1: Setup and Commit
        AnchorDkgNode.RoundOneOutput[] r1Outputs = new AnchorDkgNode.RoundOneOutput[groupSize];
        for (int i = 0; i < groupSize; i++) {
            r1Outputs[i] = nodes[i].roundOne(sid);
        }

        // Round 2: Verifying first round messages
        AnchorDkgNode.RoundTwoOutput[] r2Outputs = new AnchorDkgNode.RoundTwoOutput[groupSize];
        for (int i = 0; i < groupSize; i++) {
            AnchorDkgNode.RoundTwoInput r2Input = nodes[i].new RoundTwoInput(r1Outputs, i + 1);
            r2Outputs[i] = nodes[i].roundTwo(r2Input);
            Assertions.assertTrue(r2Outputs[i].isEmpty(), "There should be no complaints in the happy path");
        }

        // Round 3: Handle complaints (none expected)
        AnchorDkgNode.RoundThreeOutput[] r3Outputs = new AnchorDkgNode.RoundThreeOutput[groupSize];
        for (int i = 0; i < groupSize; i++) {
            r3Outputs[i] = nodes[i].roundThree(r2Outputs);
            Assertions.assertTrue(r3Outputs[i].repudiate.isEmpty(), "There should be no repudiations in the happy path");
        }

        // Round 4: Core sets and public key share generation
        AnchorDkgNode.RoundFourOutput[] r4Outputs = new AnchorDkgNode.RoundFourOutput[groupSize];
        for (int i = 0; i < groupSize; i++) {
            r4Outputs[i] = nodes[i].roundFour(r3Outputs);
        }

        // Round 5: Proof verifications and secret share recovery
        AnchorDkgNode.RoundFiveOutput[] r5Outputs = new AnchorDkgNode.RoundFiveOutput[groupSize];
        for (int i = 0; i < groupSize; i++) {
            AnchorDkgNode.RoundFiveInput r5Input = nodes[i].new RoundFiveInput(r4Outputs, i + 1);
            r5Outputs[i] = nodes[i].roundFive(r5Input);
        }

        // Protocol End & Final Verification
        ECPoint expectedPk = null;
        BigInteger[] skShares = new BigInteger[groupSize];

        for (int i = 0; i < groupSize; i++) {
            AnchorDkgNode.FinalOutput finalOutput = nodes[i].protocolEnd(r5Outputs);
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
