package demo;

import com.google.common.primitives.Bytes;
import edu.alibaba.mpc4j.common.tool.crypto.ecc.Ecc;
import edu.alibaba.mpc4j.common.tool.crypto.ecc.EccFactory;
import edu.alibaba.mpc4j.common.tool.crypto.hash.Hash;
import edu.alibaba.mpc4j.common.tool.crypto.hash.HashFactory;
import edu.alibaba.mpc4j.common.tool.polynomial.zp.ZpPoly;
import edu.alibaba.mpc4j.common.tool.utils.BigIntegerUtils;
import org.bouncycastle.math.ec.ECPoint;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.util.*;
import java.util.stream.IntStream;

/**
 * Anchor-DKG node
 */
public class AnchorDkgNode {
    private final static Integer H2OutputByteLength = 32; // bit length 256
    private static final EccFactory.EccType eccType = EccFactory.EccType.SEC_P256_K1_BC;
    private final static Hash hash = HashFactory.createInstance(HashFactory.HashType.JDK_SHA256, H2OutputByteLength);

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

    private final byte[] masterKey;

    private final PolyCommitVerify polyCommitVerify;

    private RoundOneState oneState;

    private RoundTwoState twoState;

    private RoundThreeState threeState;

    private RoundFourState fourState;

    private RoundFiveState fiveState;

    private final Set<Integer> repeatParties;

    private final boolean isRepeat;

    public AnchorDkgNode(Integer groupSize, Integer t, Integer nid, Set<Integer> repeatParties, byte[] masterKey){
        GROUP_SIZE = groupSize;
        this.zpPoly = EccZpPolyFactory.createInstance(EccZpPolyFactory.ZpPolyType.JDK_ECC_LAGRANGE, ecc.getN());
        DEGREE_T = t;
        NODE_ID = nid;
        SECURE_RANDOM = new SecureRandom();
        this.masterKey = masterKey;
        zeroToNArray = IntStream.range(0, GROUP_SIZE + 1)
                .mapToObj(BigInteger::valueOf)
                .toArray(BigInteger[]::new);
        polyCommitVerify = new PolyCommitVerify(groupSize, t);

        if (repeatParties.size() >= DEGREE_T + 2) {
            throw new IllegalArgumentException("Size of repeatParties must be smaller than DEGREE_T + 2");
        }
        for (Integer partyId : repeatParties) {
            if (partyId < 1 || partyId > GROUP_SIZE) {
                throw new IllegalArgumentException("repeatParties must be a subset of {1, 2, ..., n}");
            }
        }
        this.repeatParties = repeatParties;
        this.isRepeat = this.repeatParties.contains(NODE_ID);
    }


    public RoundOneOutput roundOne(byte[] sid){
        BigInteger si = BigIntegerUtils.byteArrayToBigInteger(hash.digestToBytes( Bytes.concat(masterKey, sid)));

        BigInteger[] randZpPolyDegTCoeff = IntStream.range(0, DEGREE_T+1)
                .mapToObj(index -> BigIntegerUtils.randomNonNegative(ecc.getN(), SECURE_RANDOM))
                .toArray(BigInteger[]::new);

        BigInteger[] hideZpPolyDegTCoeff = IntStream.range(0, DEGREE_T+1)
                .mapToObj(index -> BigIntegerUtils.randomNonNegative(ecc.getN(), SECURE_RANDOM))
                .toArray(BigInteger[]::new);

        if (isRepeat) {
            randZpPolyDegTCoeff[0] = si;
        }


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
        Set<Integer> extendedRSet;
        if (twoState.disQualified.isEmpty() && !threeState.isAnyComplaint) {
            // Fast path: no complaints, no disqualified parties
            extendedRSet = new TreeSet<>(repeatParties);
            // Fill with smallest node IDs until we have t+1 parties
            for (int i = 1; i <= GROUP_SIZE && extendedRSet.size() < DEGREE_T + 1; i++) {
                extendedRSet.add(i);
            }
        } else {
            // Slow path: handle complaints and disqualifications
            Set<Integer> disQual = new HashSet<>(twoState.disQualified);

            // Verify all complaints and repudiations to decide the disqualified set
            for (int i = 0; i < GROUP_SIZE; i++) {
                int dealerId = i + 1;
                if (disQual.contains(dealerId)) {
                    continue;
                }
                boolean valid = true;
                for (int j = 0; j < GROUP_SIZE; j++) {
                    int complainerId = j + 1;
                    if (threeState.complaintRecord[j][i] == 1) { // j complained about i
                        if (!roundThreeOutputs[i].repudiate.containsKey(complainerId)) {
                            valid = false;
                            break;
                        } else {
                            BigInteger secret = roundThreeOutputs[i].repudiate.get(complainerId)[0];
                            BigInteger hide = roundThreeOutputs[i].repudiate.get(complainerId)[1];
                            ECPoint c = ecc.multiply(g, secret).add(ecc.multiply(h, hide));
                            if (!twoState.getSingleCommit(i, complainerId).equals(c)) {
                                valid = false;
                                break;
                            } else {
                                // record the opening if it is against my own complaint
                                if (complainerId == NODE_ID) {
                                    twoState.secretShares[i] = secret;
                                    twoState.hideShares[i] = hide;
                                }
                            }
                        }
                    }
                }
                if (!valid) {
                    disQual.add(dealerId);
                }
            }

            Set<Integer> qual = new TreeSet<>();
            for (int i = 1; i <= GROUP_SIZE; i++) {
                if (!disQual.contains(i)) {
                    qual.add(i);
                }
            }

            extendedRSet = new TreeSet<>(repeatParties);
            extendedRSet.retainAll(qual); // Only keep valid repeat parties

            int u = (DEGREE_T + 1) - extendedRSet.size();
            if (u > 0) {
                List<Integer> available = new ArrayList<>(qual);
                available.removeAll(repeatParties);
                // To select the smallest indexes. `qual` is a TreeSet, so `available` is already sorted.
                for (int k = 0; k < u && k < available.size(); k++) {
                    extendedRSet.add(available.get(k));
                }
            }
        }

        Integer[] extendedR = extendedRSet.toArray(new Integer[0]);

        // Sanity check: must have at least t+1 valid parties to proceed
        if (extendedR.length < DEGREE_T + 1) {
            throw new IllegalStateException("Not enough valid parties to form a core set of size t+1");
        }

        Integer[] nonCore = complementUsingBitmap(GROUP_SIZE, extendedR);
        Set<Integer> nonCoreSet = new HashSet<>(Arrays.asList(nonCore));

        BigInteger[] remPositions = Arrays.stream(nonCore)
                .map(i -> (i == null) ? null : BigInteger.valueOf(i))
                .toArray(BigInteger[]::new);

        BigInteger[] positions = Arrays.stream(extendedR)
                .map(i -> (i == null) ? null : BigInteger.valueOf(i))
                .toArray(BigInteger[]::new);
        BigInteger[] coreSecrets = Arrays.stream(extendedR)
                .map(i -> (i == null) ? null : twoState.secretShares[i-1])
                .toArray(BigInteger[]::new);
        BigInteger[] coreHides = Arrays.stream(extendedR)
                .map(i -> (i == null) ? null : twoState.hideShares[i-1])
                .toArray(BigInteger[]::new);
        BigInteger[] secretPoly = zpPoly.interpolate(DEGREE_T+1, positions, coreSecrets);
        BigInteger[] hidePoly = zpPoly.interpolate(DEGREE_T+1, positions, coreHides);

        // Generate round four messages
        Map<Integer, RoundFourMessage> messageMap = new HashMap<>();

        for (int i = 0; i < remPositions.length; i++) {
            BigInteger aSk = zpPoly.evaluate(secretPoly, remPositions[i]); // the evaluated secret key share
            BigInteger aHide = zpPoly.evaluate(hidePoly, remPositions[i]); // the hiding value
            List<byte[]> proof = ZkUtilities.getPedersenProof(aHide,h); // validity proof
            messageMap.put(nonCore[i], new RoundFourMessage(proof,aSk));
        }

        // only core set parties should generate their public key share
        if (extendedRSet.contains(NODE_ID)) {
            BigInteger skShare = oneState.randZpPoly[0];
            ECPoint pkShare = ecc.multiply(g, skShare);
            BigInteger hide = oneState.hideZpPoly[0];
            ZkUtilities.PkProof pkProof = ZkUtilities.getPkProof(skShare,hide, h);
            fourState = new RoundFourState(true, nonCoreSet, extendedR);
            return new RoundFourOutput(messageMap, pkProof, pkShare);
        } else {
            fourState = new RoundFourState(false, nonCoreSet, extendedR);
            return new RoundFourOutput(messageMap);
        }
    }

    public RoundFiveOutput roundFive(RoundFiveInput fiveInput){
        Map<Integer, BigInteger[]> openings = new HashMap<>();
        ECPoint[] validPkShares = new ECPoint[DEGREE_T+1];
        Set<Integer> invalidPks = new HashSet<>();
        int counter = 0;
        int currentPosition = 0;

        for (Integer i : fourState.extendedR) {
            ECPoint pkshare = fiveInput.pkShares[i - 1];
            ZkUtilities.PkProof proof = fiveInput.pkProofs[i - 1];
            ECPoint commit = twoState.getSingleCommit(i - 1, 0);
            if(ZkUtilities.verifyPkProof(proof, pkshare, commit, h)){
                validPkShares[currentPosition] = pkshare;
                counter++;
            }
            else {
                BigInteger[] open = {twoState.secretShares[i-1],twoState.hideShares[i-1]};
                openings.put(i, open);
                invalidPks.add(currentPosition);
            }
            currentPosition++;
        }
        fiveState = new RoundFiveState(invalidPks, validPkShares);

        // Prepare Lagrange polynomials for Interpolation
        BigInteger[] evaluatePositions =  Arrays.stream(fourState.extendedR)
                .map(i -> (i == null) ? null : BigInteger.valueOf(i))
                .toArray(BigInteger[]::new);
        LagrangeBasisModP basisN = new LagrangeBasisModP(ecc.getN(),evaluatePositions);
        fiveState.setBasisN(basisN);

        // If get enough valid pk shares, interpolate the public key
        if (counter == DEGREE_T+1) {
            BigInteger[] pkLagCoeffientN = basisN.evaluateBasis(BigInteger.ZERO);
            ECPoint pk = IntStream.range(0,pkLagCoeffientN.length)
                    .mapToObj(i-> ecc.multiply(validPkShares[i],pkLagCoeffientN[i]))
                    .reduce(ecc::add).orElse(null);
            fiveState.setFinalPk(pk);
        }
        // non-core parties execute the following to recover its secret key share
        if (!fourState.isCore) {
           // create arrays to store valid secret shares and their positions
            BigInteger[] validReshare = new BigInteger[DEGREE_T+1];
            BigInteger[] validResharePositions = new BigInteger[DEGREE_T+1];
            int reShareCounter = 0;
            // Obtain its Lagrange coefficients
            BigInteger[] commitCoefficient = basisN.evaluateBasis(BigInteger.valueOf(NODE_ID));
            // start to verify round-four messages and record valid reshares
            for (int i = 0; i < GROUP_SIZE; i++){
                if (fiveInput.incomingMsgs[i] == null) {
                    continue; // this party did not send a resharing message to me
                }
                // read the commitments in column
                ECPoint[] columnComits = new ECPoint[DEGREE_T+1];
                for (int j = 0; j < columnComits.length; j++){
                    columnComits[j] = twoState.getSingleCommit(fourState.extendedR[j] - 1, i+1);
                }
                // interpolate the commitments
                ECPoint commit = IntStream.range(0, commitCoefficient.length)
                        .mapToObj(z -> ecc.multiply(columnComits[z], commitCoefficient[z]))
                        .reduce(ecc::add).orElse(null);
                // verify share proofs against the commit
                List<byte[]> pedersenProof = fiveInput.incomingMsgs[i].pedersenProof;
                BigInteger reShare = fiveInput.incomingMsgs[i].aSk;
                if(ZkUtilities.verifyPedersenProof(pedersenProof, reShare,commit,h)){
                    validReshare[reShareCounter] = reShare;
                    validResharePositions[reShareCounter] = BigInteger.valueOf(i+1);
                    reShareCounter++;
                }
                if(reShareCounter == DEGREE_T+1) {
                    break;
                }
            }
            // interpolate valid re-shares to compute final secret key
            BigInteger[] myPoly = zpPoly.interpolate(DEGREE_T+1, validResharePositions, validReshare);
            BigInteger finalSkShare = zpPoly.evaluate(myPoly, BigInteger.ZERO);
            fiveState.setFinalSkShare(finalSkShare);
        }
        else {
            fiveState.setFinalSkShare(oneState.randZpPoly[0]); // repeating parties set sk share as its round one secret
        }
        return new RoundFiveOutput(openings);
    }

    /**
     * Fake Round 5 function used strictly for performance benchmarking.
     * It computes all heavy cryptographic verifications but bypasses the if-conditions
     * to force a successful execution path, assuming fake copied inputs.
     */
    public RoundFiveOutput fakeRoundFive(RoundFiveInput fiveInput){
        Map<Integer, BigInteger[]> openings = new HashMap<>();
        ECPoint[] validPkShares = new ECPoint[DEGREE_T+1];
        Set<Integer> invalidPks = new HashSet<>();
        int counter = 0;
        int currentPosition = 0;

        for (Integer i : fourState.extendedR) {
            ECPoint pkshare = fiveInput.pkShares[i - 1];
            ZkUtilities.PkProof proof = fiveInput.pkProofs[i - 1];
            ECPoint commit = twoState.getSingleCommit(i - 1, 0);
            
            // Execute computation to measure CPU time, but ignore the result
            boolean dummyCheck = ZkUtilities.verifyPkProof(proof, pkshare, commit, h);
            
            // Force the true branch for benchmarking
            validPkShares[currentPosition] = pkshare;
            counter++;
            
            currentPosition++;
        }
        fiveState = new RoundFiveState(invalidPks, validPkShares);

        // Prepare Lagrange polynomials for Interpolation
        BigInteger[] evaluatePositions =  Arrays.stream(fourState.extendedR)
                .map(i -> (i == null) ? null : BigInteger.valueOf(i))
                .toArray(BigInteger[]::new);
        LagrangeBasisModP basisN = new LagrangeBasisModP(ecc.getN(),evaluatePositions);
        fiveState.setBasisN(basisN);

        // If get enough valid pk shares, interpolate the public key
        if (counter == DEGREE_T+1) {
            BigInteger[] pkLagCoeffientN = basisN.evaluateBasis(BigInteger.ZERO);
            ECPoint pk = IntStream.range(0,pkLagCoeffientN.length)
                    .mapToObj(i-> ecc.multiply(validPkShares[i],pkLagCoeffientN[i]))
                    .reduce(ecc::add).orElse(null);
            fiveState.setFinalPk(pk);
        }
        // non-core parties execute the following to recover its secret key share
        if (!fourState.isCore) {
           // create arrays to store valid secret shares and their positions
            BigInteger[] validReshare = new BigInteger[DEGREE_T+1];
            BigInteger[] validResharePositions = new BigInteger[DEGREE_T+1];
            int reShareCounter = 0;
            // Obtain its Lagrange coefficients
            BigInteger[] commitCoefficient = basisN.evaluateBasis(BigInteger.valueOf(NODE_ID));
            // start to verify round-four messages and record valid reshares
            for (int i = 0; i < GROUP_SIZE; i++){
                if (fiveInput.incomingMsgs[i] == null) {
                    continue; // this party did not send a resharing message to me
                }
                // read the commitments in column
                ECPoint[] columnComits = new ECPoint[DEGREE_T+1];
                for (int j = 0; j < columnComits.length; j++){
                    columnComits[j] = twoState.getSingleCommit(fourState.extendedR[j] - 1, i+1);
                }
                // interpolate the commitments
                ECPoint commit = IntStream.range(0, commitCoefficient.length)
                        .mapToObj(z -> ecc.multiply(columnComits[z], commitCoefficient[z]))
                        .reduce(ecc::add).orElse(null);
                // verify share proofs against the commit
                List<byte[]> pedersenProof = fiveInput.incomingMsgs[i].pedersenProof;
                BigInteger reShare = fiveInput.incomingMsgs[i].aSk;
                
                // Execute computation to measure CPU time, but ignore the result
                boolean dummyCheck = ZkUtilities.verifyPedersenProof(pedersenProof, reShare,commit,h);
                
                // Force the true branch for benchmarking
                validReshare[reShareCounter] = reShare;
                validResharePositions[reShareCounter] = BigInteger.valueOf(i+1);
                reShareCounter++;
                
                if(reShareCounter == DEGREE_T+1) {
                    break;
                }
            }
            // interpolate valid re-shares to compute final secret key
            BigInteger[] myPoly = zpPoly.interpolate(DEGREE_T+1, validResharePositions, validReshare);
            BigInteger finalSkShare = zpPoly.evaluate(myPoly, BigInteger.ZERO);
            fiveState.setFinalSkShare(finalSkShare);
        }
        else {
            fiveState.setFinalSkShare(oneState.randZpPoly[0]); // repeating parties set sk share as its round one secret
        }
        return new RoundFiveOutput(openings);
    }

    /**
     * Fake Round 5 function used strictly for performance benchmarking of non-core parties.
     * It computes all heavy cryptographic verifications for the non-core branch
     * but bypasses the if-conditions to force a successful execution path.
     */
    public RoundFiveOutput fakeRoundFiveNonCore(RoundFiveInput fiveInput){
        Map<Integer, BigInteger[]> openings = new HashMap<>();
        ECPoint[] validPkShares = new ECPoint[DEGREE_T+1];
        Set<Integer> invalidPks = new HashSet<>();
        int counter = 0;
        int currentPosition = 0;

        for (Integer i : fourState.extendedR) {
            ECPoint pkshare = fiveInput.pkShares[i - 1];
            ZkUtilities.PkProof proof = fiveInput.pkProofs[i - 1];
            ECPoint commit = twoState.getSingleCommit(i - 1, 0);
            
            // Execute computation to measure CPU time, but ignore the result
            boolean dummyCheck = ZkUtilities.verifyPkProof(proof, pkshare, commit, h);
            
            // Force the true branch for benchmarking
            validPkShares[currentPosition] = pkshare;
            counter++;
            
            currentPosition++;
        }
        fiveState = new RoundFiveState(invalidPks, validPkShares);

        // Prepare Lagrange polynomials for Interpolation
        BigInteger[] evaluatePositions =  Arrays.stream(fourState.extendedR)
                .map(i -> (i == null) ? null : BigInteger.valueOf(i))
                .toArray(BigInteger[]::new);
        LagrangeBasisModP basisN = new LagrangeBasisModP(ecc.getN(),evaluatePositions);
        fiveState.setBasisN(basisN);

        // If get enough valid pk shares, interpolate the public key
        if (counter == DEGREE_T+1) {
            BigInteger[] pkLagCoeffientN = basisN.evaluateBasis(BigInteger.ZERO);
            ECPoint pk = IntStream.range(0,pkLagCoeffientN.length)
                    .mapToObj(i-> ecc.multiply(validPkShares[i],pkLagCoeffientN[i]))
                    .reduce(ecc::add).orElse(null);
            fiveState.setFinalPk(pk);
        }
        
        // --- NON-CORE BENCHMARKING BRANCH ---
        BigInteger[] validReshare = new BigInteger[DEGREE_T+1];
        BigInteger[] validResharePositions = new BigInteger[DEGREE_T+1];
        int reShareCounter = 0;
        // Obtain its Lagrange coefficients (evaluating with a non-core id, e.g., 2)
        BigInteger[] commitCoefficient = basisN.evaluateBasis(BigInteger.valueOf(2));
        // start to verify round-four messages and record valid reshares
        for (int i = 0; i < GROUP_SIZE; i++){
            if (fiveInput.incomingMsgs[i] == null) continue;
            
            ECPoint[] columnComits = new ECPoint[DEGREE_T+1];
            for (int j = 0; j < columnComits.length; j++){
                columnComits[j] = twoState.getSingleCommit(fourState.extendedR[j] - 1, i+1);
            }
            ECPoint commit = IntStream.range(0, commitCoefficient.length)
                    .mapToObj(z -> ecc.multiply(columnComits[z], commitCoefficient[z]))
                    .reduce(ecc::add).orElse(null);
            List<byte[]> pedersenProof = fiveInput.incomingMsgs[i].pedersenProof;
            BigInteger reShare = fiveInput.incomingMsgs[i].aSk;
            
            // Execute computation to measure CPU time, but ignore the result
            boolean dummyCheck2 = ZkUtilities.verifyPedersenProof(pedersenProof, reShare,commit,h);
            
            validReshare[reShareCounter] = reShare;
            validResharePositions[reShareCounter] = BigInteger.valueOf(i+1);
            reShareCounter++;
            if(reShareCounter == DEGREE_T+1) break;
        }
        BigInteger[] myPoly = zpPoly.interpolate(DEGREE_T+1, validResharePositions, validReshare);
        fiveState.setFinalSkShare(zpPoly.evaluate(myPoly, BigInteger.ZERO));
        return new RoundFiveOutput(openings);
    }

    public FinalOutput protocolEnd(RoundFiveOutput[] outputs){
        if(fiveState.isFinalized){
            return new FinalOutput(fiveState.finalPk ,fiveState.finalSkShare);
        }
        else {
            for (Integer j : fiveState.invalidPks) {
                // read the node ID of the invalid core party
                Integer nodeId = fourState.extendedR[j];
                // create an array to store valid openings for the party
                BigInteger[] subShares = new BigInteger[DEGREE_T + 1];
                // store the id of subshare providers
                BigInteger[] subShareProviders = new BigInteger[DEGREE_T + 1];
                // counter
                int counter = 0;
                // verify all openings for nodeID commitment
                for (int i = 0; i < GROUP_SIZE; i++) {
                    if (outputs[i].openings.containsKey(nodeId)) {
                        BigInteger[] open = outputs[i].openings.get(nodeId);
                        if (twoState.getSingleCommit(nodeId - 1, i + 1).normalize().equals(
                                ecc.multiply(g, open[0]).add(ecc.multiply(h, open[1])).normalize())) {
                            subShares[counter] = open[0];
                            subShareProviders[counter] = BigInteger.valueOf(i + 1);
                            counter++;
                        }
                    }
                    if (counter == DEGREE_T + 1) {
                        break;
                    }
                }
                // recover nodeID's secret
                BigInteger[] secretpoly = zpPoly.interpolate(DEGREE_T + 1, subShareProviders, subShares);
                BigInteger skj = zpPoly.evaluate(secretpoly, BigInteger.ZERO);
                fiveState.validPks[j] = ecc.multiply(g, skj);
            }
            BigInteger[] pkLagCoeffientN = fiveState.basisN.evaluateBasis(BigInteger.ZERO);
            ECPoint pk = IntStream.range(0,pkLagCoeffientN.length)
                    .mapToObj(i-> ecc.multiply(fiveState.validPks[i],pkLagCoeffientN[i]))
                    .reduce(ecc::add).orElse(null);
            fiveState.setFinalPk(pk);
            return new FinalOutput(fiveState.finalPk ,fiveState.finalSkShare);
        }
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

        // Copy constructor (deep copy of arrays)
        RoundOneOutput(RoundOneOutput other) {
            this.cmArray = other.cmArray == null ? null : Arrays.copyOf(other.cmArray, other.cmArray.length);
            this.secretPolyEval = other.secretPolyEval == null ? null : Arrays.copyOf(other.secretPolyEval, other.secretPolyEval.length);
            this.hidePolyEval = other.hidePolyEval == null ? null : Arrays.copyOf(other.hidePolyEval, other.hidePolyEval.length);
        }

        public RoundOneOutput copy() { return new RoundOneOutput(this); }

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

        public RoundTwoOutput copy() { return new RoundTwoOutput(this); }

        public boolean isEmpty(){
           return complaints.isEmpty();
        }
    }

    public class RoundThreeOutput{
        HashMap<Integer, BigInteger[]> repudiate;
        RoundThreeOutput(HashMap<Integer, BigInteger[]> repudiate){
            this.repudiate = repudiate;
        }

        // Copy constructor (deep copy of map values)
        RoundThreeOutput(RoundThreeOutput other) {
            if (other.repudiate == null) {
                this.repudiate = null;
            } else {
                this.repudiate = new HashMap<>(other.repudiate.size());
                for (Map.Entry<Integer, BigInteger[]> e : other.repudiate.entrySet()) {
                    BigInteger[] v = e.getValue();
                    this.repudiate.put(e.getKey(), v == null ? null : Arrays.copyOf(v, v.length));
                }
            }
        }

        public RoundThreeOutput copy() { return new RoundThreeOutput(this); }
    }

    public class RoundFourOutput{
        Map<Integer, RoundFourMessage> messageMap;
        ZkUtilities.PkProof pkProof;
        ECPoint pkShare;
        boolean isCore;
        RoundFourOutput(Map<Integer, RoundFourMessage> messageMap){
            this.messageMap = messageMap;
            isCore = false;
        }

        RoundFourOutput(Map<Integer, RoundFourMessage> messageMap, ZkUtilities.PkProof proof, ECPoint pkShare){
            this.messageMap = messageMap;
            this.pkProof = proof;
            this.pkShare = pkShare;
            isCore = true;
        }

        // Copy constructor (deep copy of message map; pkShare/proof assumed immutable)
        RoundFourOutput(RoundFourOutput other) {
            if (other.messageMap == null) {
                this.messageMap = null;
            } else {
                this.messageMap = new HashMap<>(other.messageMap.size());
                for (Map.Entry<Integer, RoundFourMessage> e : other.messageMap.entrySet()) {
                    this.messageMap.put(e.getKey(), e.getValue() == null ? null : e.getValue().copy());
                }
            }
            this.pkProof = other.pkProof; // assumed immutable
            this.pkShare = other.pkShare; // ECPoint is effectively immutable
            this.isCore = other.isCore;
        }

        public RoundFourOutput copy() { return new RoundFourOutput(this); }
    }

    public class RoundFiveInput{
        private RoundFourMessage[] incomingMsgs;
        private ECPoint [] pkShares;
        private ZkUtilities.PkProof[] pkProofs;
        RoundFiveInput(RoundFourOutput[] outputs, Integer nid){
            incomingMsgs = new RoundFourMessage[GROUP_SIZE];
            pkShares = new ECPoint[GROUP_SIZE];
            pkProofs = new ZkUtilities.PkProof[GROUP_SIZE];
            for (int i = 0; i< GROUP_SIZE; i++) {
                if (outputs[i].messageMap.containsKey(nid)) {
                    incomingMsgs[i] = outputs[i].messageMap.get(nid);
                }
                if (outputs[i].isCore) {
                    pkShares[i] = outputs[i].pkShare;
                    pkProofs[i] = outputs[i].pkProof;
                }
            }
        }
    }
    public class RoundFiveOutput{
        Map<Integer, BigInteger[]> openings;
        RoundFiveOutput(Map<Integer, BigInteger[]> openings) {
            this.openings = openings;
        }

        // Copy constructor (deep copy of openings)
        RoundFiveOutput(RoundFiveOutput other) {
            if (other.openings == null) {
                this.openings = null;
            } else {
                this.openings = new HashMap<>(other.openings.size());
                for (Map.Entry<Integer, BigInteger[]> e : other.openings.entrySet()) {
                    BigInteger[] v = e.getValue();
                    this.openings.put(e.getKey(), v == null ? null : Arrays.copyOf(v, v.length));
                }
            }
        }

        public RoundFiveOutput copy() { return new RoundFiveOutput(this); }
    }

    public class FinalOutput{
        ECPoint pk;
        BigInteger skShare;
        FinalOutput(ECPoint pk, BigInteger skShare){
            this.pk = pk;
            this.skShare = skShare;
        }

        // Copy constructor (pk and skShare are immutable/effectively immutable)
        FinalOutput(FinalOutput other) {
            this.pk = other.pk;
            this.skShare = other.skShare;
        }

        public FinalOutput copy() { return new FinalOutput(this); }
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
        boolean isCore;

        Set<Integer> nonCoreSet;

        Integer[] extendedR;
        RoundFourState(boolean isCore, Set<Integer> nonCoreSet, Integer[] extendedR){
            this.isCore = isCore;
            this.nonCoreSet = nonCoreSet;
            this.extendedR = extendedR;
        }
    }
    public class RoundFourMessage{
        List<byte[]> pedersenProof;
        BigInteger aSk;

        RoundFourMessage(List<byte[]> proof, BigInteger sk){
            pedersenProof = proof;
            aSk = sk;
        }

        // Copy constructor (deep copy byte[] in proofs)
        RoundFourMessage(RoundFourMessage other) {
            if (other.pedersenProof == null) {
                this.pedersenProof = null;
            } else {
                this.pedersenProof = new ArrayList<>(other.pedersenProof.size());
                for (byte[] p : other.pedersenProof) {
                    this.pedersenProof.add(p == null ? null : Arrays.copyOf(p, p.length));
                }
            }
            this.aSk = other.aSk; // BigInteger is immutable
        }

        RoundFourMessage copy() { return new RoundFourMessage(this); }
    }

    private class RoundFiveState{
        BigInteger finalSkShare;
        ECPoint finalPk;

        ECPoint[] validPks;

        Set<Integer> invalidPks;

        boolean isFinalized = false;

        LagrangeBasisModP basisN;
        RoundFiveState(Set<Integer> invalidPks, ECPoint[] validPks){
            this.invalidPks = invalidPks;
            this.validPks = validPks;
        }

        void setBasisN(LagrangeBasisModP basiN){
            this.basisN = basiN;
        }
        void setFinalSkShare(BigInteger finalSkShare){
            this.finalSkShare = finalSkShare;
        }
        void setFinalPk(ECPoint finalPk) {
            this.finalPk = finalPk;
            isFinalized = true;
        }
    }

    public static Integer[] complementUsingBitmap(int n, Integer[] subset) {
        if (n <= 0) return new Integer[0];

        boolean[] seen = new boolean[n + 1]; // index 0 unused

        if (subset != null) {
            for (Integer v : subset) {
                if (v == null) continue;
                int val = v.intValue();
                if (val >= 1 && val <= n) seen[val] = true;
            }
        }

        int cnt = 0;
        for (int i = 1; i <= n; i++) if (!seen[i]) cnt++;

        Integer[] res = new Integer[cnt];
        int idx = 0;
        for (int i = 1; i <= n; i++) {
            if (!seen[i]) res[idx++] = Integer.valueOf(i);
        }
        return res;
    }
}
