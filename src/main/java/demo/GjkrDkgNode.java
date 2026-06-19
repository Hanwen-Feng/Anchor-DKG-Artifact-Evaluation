package demo;

import edu.alibaba.mpc4j.common.tool.crypto.ecc.Ecc;
import edu.alibaba.mpc4j.common.tool.crypto.ecc.EccFactory;
import edu.alibaba.mpc4j.common.tool.polynomial.zp.ZpPoly;
import edu.alibaba.mpc4j.common.tool.utils.BigIntegerUtils;
import org.bouncycastle.math.ec.ECPoint;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.*;
import java.util.stream.IntStream;

/**
 * GJKR-DKG node
 */
public class GjkrDkgNode {
    private static final EccFactory.EccType eccType = EccFactory.EccType.SEC_P256_K1_BC;

    private final static Ecc ecc = EccFactory.createInstance(eccType);

    private final static ECPoint g =  ecc.getG();

    private final static  byte[] seed = {0,0,0};

    private final static ECPoint h = ecc.hashToCurve(seed);

    private final Integer GROUP_SIZE;

    private final Integer DEGREE_T;

    private final Integer NODE_ID;

    private final SecureRandom SECURE_RANDOM;

    public ZpPoly zpPoly;

    private final BigInteger[] zeroToNArray;

    private final PolyCommitVerify polyCommitVerify;

    private RoundOneState oneState;

    private RoundTwoState twoState;

    private RoundThreeState threeState;

    private RoundFourState fourState;





    public GjkrDkgNode(Integer groupSize, Integer t, Integer nid){
        GROUP_SIZE = groupSize;
        this.zpPoly = EccZpPolyFactory.createInstance(EccZpPolyFactory.ZpPolyType.JDK_ECC_LAGRANGE, ecc.getN());
        DEGREE_T = t;
        NODE_ID = nid;
        SECURE_RANDOM = new SecureRandom();
        zeroToNArray = IntStream.range(0, GROUP_SIZE + 1)
                .mapToObj(BigInteger::valueOf)
                .toArray(BigInteger[]::new);
        polyCommitVerify = new PolyCommitVerify(groupSize, t);
    }

    public RoundOneOutput roundOne(byte[] sid){
        BigInteger[] randZpPolyDegTCoeff = IntStream.range(0, DEGREE_T + 1)
                .mapToObj(index -> BigIntegerUtils.randomNonNegative(ecc.getN(), SECURE_RANDOM))
                .toArray(BigInteger[]::new);

        BigInteger[] hideZpPolyDegTCoeff = IntStream.range(0, DEGREE_T + 1)
                .mapToObj(index -> BigIntegerUtils.randomNonNegative(ecc.getN(), SECURE_RANDOM))
                .toArray(BigInteger[]::new);

        BigInteger[] randZpPoly = zpPoly.evaluate(randZpPolyDegTCoeff, zeroToNArray);
        BigInteger[] hideZpPoly = zpPoly.evaluate(hideZpPolyDegTCoeff,zeroToNArray);
        ECPoint[] gArray = Arrays.stream(randZpPoly).map(f -> ecc.multiply(g, f))
                .toArray(ECPoint[]::new);
        ECPoint[] hArray = Arrays.stream(hideZpPoly).map(f -> ecc.multiply(h, f))
                .toArray(ECPoint[]::new);
        ECPoint[] CMArray = IntStream.range(0, gArray.length)
                .mapToObj(i -> gArray[i].add(hArray[i]).normalize())
                .toArray(ECPoint[]::new);
        oneState = new RoundOneState(randZpPoly,hideZpPoly);
        return new RoundOneOutput(CMArray, randZpPoly, hideZpPoly);
    }

    /**
     * Verify messages from the first round
     * @return the set of parties being complained
     */
    public RoundTwoOutput roundTwo(RoundTwoInput roundTwoInput){
        Set<Integer> complaint = new HashSet<>();
        Set<Integer> disQualifiedNodes = new HashSet<>();
        for (int i = 0; i < GROUP_SIZE; i++){
            if(! polyCommitVerify.verify(roundTwoInput.cmArrays[i])){
                disQualifiedNodes.add(i+1);
            }
            else {
                ECPoint rec = ecc.multiply(g, roundTwoInput.secretShares[i]).add(ecc.multiply(h, roundTwoInput.hideShares[i]));
                if (!rec.normalize().equals(roundTwoInput.getSingleCommit(i, NODE_ID).normalize())) {
                    complaint.add(i+1);
                }
            }
        }
        twoState = new RoundTwoState(roundTwoInput, disQualifiedNodes);
        return new RoundTwoOutput(complaint);
    }


    public RoundThreeOutput roundThree(RoundTwoOutput[] roundTwoOutputs){
        HashMap<Integer, BigInteger[]> repudiates = new HashMap<>();
        boolean isAnyComplaint = false;
        Integer[][] complaintRecord = new Integer[GROUP_SIZE][GROUP_SIZE];
        for(int i = 0; i < GROUP_SIZE; i++) {
            Arrays.fill(complaintRecord[i], 0);
            if (!roundTwoOutputs[i].isEmpty()){
                isAnyComplaint = true;
                for(Integer id: roundTwoOutputs[i].complaints){
                    complaintRecord[i][id-1] = 1; // indicating node-id is complained by node-i
                }
                if(roundTwoOutputs[i].complaints.contains(NODE_ID)){
                    BigInteger[] open = new BigInteger[] {
                      oneState.randZpPoly[i+1], oneState.hideZpPoly[i+1]
                    };
                    repudiates.put(i+1, open);
                }
            }
        }
        threeState = new RoundThreeState(complaintRecord,isAnyComplaint);
        return new RoundThreeOutput(repudiates);
    }

    public RoundFourOutput roundFour(RoundThreeOutput[] roundThreeOutputs){
        Set<Integer> qualifiedNodes;
        if(twoState.disQualified.isEmpty() && !threeState.isAnyComplaint){
            // if all parties are honest, no complaints, all are qualified
            Integer[] allNodes  = new Integer[GROUP_SIZE];
            Arrays.setAll(allNodes, i -> i + 1);
            qualifiedNodes = new HashSet<>(Arrays.asList(allNodes));
        }
        else{// verify all complaints and decide the qualified set
            qualifiedNodes = new HashSet<>();
            for (int i = 0 ; i< GROUP_SIZE; i++) {
                boolean valid = true;
                for (int j = 0; j< GROUP_SIZE;j++) {
                    if (threeState.complaintRecord[j][i] == 1){
                        if (!roundThreeOutputs[i].repudiate.containsKey(j+1)){
                            valid = false;
                        }
                        else{
                            BigInteger secret = roundThreeOutputs[i].repudiate.get(j+1)[0];
                            BigInteger hide = roundThreeOutputs[i].repudiate.get(j+1)[1];
                            ECPoint c = ecc.multiply(g, secret).add(ecc.multiply(h, hide));
                            boolean ok = twoState.getSingleCommit(i, j + 1).normalize().equals(c.normalize());
                            if (!ok) {
                                valid = false;
                            } else {
                                // record the opening if it is against my own complaint
                                if (j + 1 == NODE_ID) {
                                    twoState.secretShares[i] = secret;
                                    twoState.hideShares[i] = hide;
                                }
                            }
                        }
                    }
                }
                if(valid) {
                    qualifiedNodes.add(i+1);
                }
            }
        }

        BigInteger skShare = BigInteger.ZERO;
        BigInteger hideValue = BigInteger.ZERO;
        for (Integer did: qualifiedNodes){
            skShare = skShare.add(twoState.secretShares[did-1]).mod(ecc.getN());
            hideValue = hideValue.add(twoState.hideShares[did-1]).mod(ecc.getN());
        }
        ECPoint pkShare = ecc.multiply(g,skShare);
        ZkUtilities.PkProof proof = ZkUtilities.getPkProof(skShare,hideValue,h);
        fourState = new RoundFourState(qualifiedNodes, skShare);
        return new RoundFourOutput(pkShare, proof);
    }


    public FinalOutput protocolEnd(RoundFourOutput[] outputs){
        ECPoint[] validPkShares =  new ECPoint[DEGREE_T+1];
        BigInteger[] validPositions = new BigInteger[DEGREE_T+1];
        int counter = 0;
        for (int i = 0; i< GROUP_SIZE; i++) {
            ECPoint pkShare = outputs[i].pkShare;
            ZkUtilities.PkProof proof = outputs[i].proof;
            ECPoint commit = ecc.getInfinity();
            for (Integer did : fourState.qualifiedNodes) {
                commit = commit.add(twoState.getSingleCommit(did - 1, i + 1)).normalize();
            }
            if(ZkUtilities.verifyPkProof(proof,pkShare,commit, h)) {
                validPkShares[counter] = pkShare;
                validPositions[counter] = BigInteger.valueOf(i+1);
                counter++;
            }
            if (counter == DEGREE_T+1) {
                break;
            }
        }
        // Prepare Lagrange polynomials for Interpolation
        LagrangeBasisModP basisN = new LagrangeBasisModP(ecc.getN(),validPositions);
        BigInteger[] pkLagCoeffientN = basisN.evaluateBasis(BigInteger.ZERO);
        ECPoint pk = IntStream.range(0,pkLagCoeffientN.length)
                .mapToObj(i-> ecc.multiply(validPkShares[i],pkLagCoeffientN[i]))
                .reduce(ecc::add).orElse(null);
        return new FinalOutput(pk, fourState.skShare);
    }

    /**
     * Fake protocolEnd function used strictly for performance benchmarking.
     * It computes all heavy cryptographic verifications but bypasses the if-conditions
     * to force a successful execution path, assuming fake copied inputs.
     */
    public FinalOutput fakeProtocolEnd(RoundFourOutput[] outputs){
        ECPoint[] validPkShares =  new ECPoint[DEGREE_T+1];
        BigInteger[] validPositions = new BigInteger[DEGREE_T+1];
        int counter = 0;
        for (int i = 0; i< GROUP_SIZE; i++) {
            ECPoint pkShare = outputs[i].pkShare;
            ZkUtilities.PkProof proof = outputs[i].proof;
            ECPoint commit = ecc.getInfinity();
            for (Integer did : fourState.qualifiedNodes) {
                commit = commit.add(twoState.getSingleCommit(did - 1, i + 1)).normalize();
            }
            // Execute computation to measure CPU time, but ignore the result
            boolean dummyCheck = ZkUtilities.verifyPkProof(proof,pkShare,commit, h);

            // Force the true branch for benchmarking
            if (counter < DEGREE_T + 1) {
                validPkShares[counter] = pkShare;
                validPositions[counter] = BigInteger.valueOf(i+1);
                counter++;
            }

            if (counter == DEGREE_T+1) {
                break;
            }
        }
        // Prepare Lagrange polynomials for Interpolation
        LagrangeBasisModP basisN = new LagrangeBasisModP(ecc.getN(),validPositions);
        BigInteger[] pkLagCoeffientN = basisN.evaluateBasis(BigInteger.ZERO);
        ECPoint pk = IntStream.range(0,pkLagCoeffientN.length)
                .mapToObj(i-> ecc.multiply(validPkShares[i],pkLagCoeffientN[i]))
                .reduce(ecc::add).orElse(null);
        return new FinalOutput(pk, fourState.skShare);
    }

    /**
     * Define input, output, and states of each round in the following
     */

    public class RoundOneOutput{
        ECPoint[] cmArray;

        BigInteger[] secretPolyEval;

        BigInteger[] hidePolyEval;

        RoundOneOutput(ECPoint[] cmArray, BigInteger[] sPoly, BigInteger[] hidePoly) {
            this.cmArray = cmArray;
            this.secretPolyEval = sPoly;
            this.hidePolyEval = hidePoly;
        }

        // Copy constructor
        RoundOneOutput(RoundOneOutput other) {
            this.cmArray = other.cmArray == null ? null : Arrays.copyOf(other.cmArray, other.cmArray.length);
            this.secretPolyEval = other.secretPolyEval == null ? null : Arrays.copyOf(other.secretPolyEval, other.secretPolyEval.length);
            this.hidePolyEval = other.hidePolyEval == null ? null : Arrays.copyOf(other.hidePolyEval, other.hidePolyEval.length);
        }

        public RoundOneOutput copy() {
            return new RoundOneOutput(this);
        }
        public ECPoint[] getCmArray(){
            return cmArray;
        }

        public BigInteger getSecretShare(Integer nid){
            return secretPolyEval[nid];
        }

        public BigInteger getHideShare(Integer nid){
            return hidePolyEval[nid];
        }
    }

    public class RoundTwoInput{
        ECPoint[][] cmArrays;

        BigInteger[] secretShares;

        BigInteger[] hideShares;

        public RoundTwoInput(RoundOneOutput[] roundOneOutputs, Integer nid){
            cmArrays = new ECPoint[GROUP_SIZE][];
            secretShares = new BigInteger[GROUP_SIZE];
            hideShares = new BigInteger[GROUP_SIZE];
            IntStream.range(0,GROUP_SIZE)
                    .forEach(i ->
                    {
                        cmArrays[i] = roundOneOutputs[i].getCmArray();
                        secretShares[i] = roundOneOutputs[i].getSecretShare(nid);
                        hideShares[i] = roundOneOutputs[i].getHideShare(nid);
                    }
                    );
        }

        ECPoint getSingleCommit(int senderID, int receiverID){
            return cmArrays[senderID][receiverID];
        }
    }

    public class RoundTwoOutput{
        Set<Integer> complaints;
        public RoundTwoOutput(Set<Integer> complaints){
            this.complaints = complaints;
        }

        // Copy constructor
        RoundTwoOutput(RoundTwoOutput other) {
            this.complaints = (other.complaints == null) ? null : new HashSet<>(other.complaints);
        }

        public RoundTwoOutput copy() {
            return new RoundTwoOutput(this);
        }

        public boolean isEmpty(){
           return complaints.isEmpty();
        }
    }

    public class RoundThreeOutput{
        HashMap<Integer, BigInteger[]> repudiate;
        RoundThreeOutput(HashMap<Integer, BigInteger[]> repudiate){
            this.repudiate = repudiate;
        }

        // Copy constructor
        RoundThreeOutput(RoundThreeOutput other) {
            if (other.repudiate == null) {
                this.repudiate = null;
            } else {
                this.repudiate = new HashMap<>(other.repudiate.size());
                for (Map.Entry<Integer, BigInteger[]> e : other.repudiate.entrySet()) {
                    this.repudiate.put(e.getKey(), Arrays.copyOf(e.getValue(), e.getValue().length));
                }
            }
        }
        public RoundThreeOutput copy() { return new RoundThreeOutput(this); }
    }

    public class RoundFourOutput{
        ECPoint pkShare;

        ZkUtilities.PkProof proof;

        RoundFourOutput(ECPoint pkShare, ZkUtilities.PkProof proof) {
            this.pkShare = pkShare;
            this.proof = proof;
        }

        // Copy constructor
        RoundFourOutput(RoundFourOutput other) {
            this.pkShare = other.pkShare; // ECPoint is effectively immutable
            this.proof = other.proof; // Assume PkProof is immutable for benchmark
        }
        public RoundFourOutput copy() {
            return new RoundFourOutput(this);
        }
    }


    public class FinalOutput{
        ECPoint pk;
        BigInteger skShare;
        FinalOutput(ECPoint pk, BigInteger skShare){
            this.pk = pk;
            this.skShare = skShare;
        }
    }

    private class RoundOneState{
        BigInteger[] randZpPoly;
        BigInteger[] hideZpPoly;

        RoundOneState(BigInteger[] rands, BigInteger[] hide){
            randZpPoly = rands;
            hideZpPoly = hide;
        }
    }

    private class RoundTwoState{
        ECPoint[][] publicCommits;
        BigInteger[] secretShares;
        BigInteger[] hideShares;

        Set<Integer> disQualified;

        RoundTwoState(RoundTwoInput twoInput, Set<Integer> disQualified){
            this.publicCommits = twoInput.cmArrays;
            this.secretShares = twoInput.secretShares;
            this.hideShares = twoInput.hideShares;
           this.disQualified = disQualified;
        }

        ECPoint getSingleCommit(int senderID, int receiverID){
            return publicCommits[senderID][receiverID];
        }
    }

    private class RoundThreeState{
        Integer[][] complaintRecord;

        boolean isAnyComplaint;

        RoundThreeState(Integer[][] complaintRecord, boolean isAnyComplaint) {
            this.complaintRecord = complaintRecord;
            this.isAnyComplaint = isAnyComplaint;
        }
    }

    private class RoundFourState{

        Set<Integer> qualifiedNodes;

        BigInteger skShare;
        RoundFourState(Set<Integer> qualifiedNodes, BigInteger skShare){
            this.qualifiedNodes = qualifiedNodes;
            this.skShare = skShare;
        }
    }
}
