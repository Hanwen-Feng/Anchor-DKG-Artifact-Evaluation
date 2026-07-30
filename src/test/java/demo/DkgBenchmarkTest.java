package demo;

import com.google.common.base.Stopwatch;
import org.junit.jupiter.api.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.TimeUnit;

public class DkgBenchmarkTest {
    private static final Logger logger = LoggerFactory.getLogger(DkgBenchmarkTest.class);

    private final int[] groupSizes = {16, 32, 64, 128, 256, 512};

    @Test
    public void benchmarkAnchorDkg() {
        logger.info("--- Benchmarking Anchor-DKG ---");
        byte[] sid = "benchmark-anchor-dkg".getBytes();

        for (int n : groupSizes) {
                        int[] thresholds = {n / 2, 4 * n / 5};

            for (int t : thresholds) {
                logger.info("\nConfiguration: n = {}, t = {}", n, t);
                long r1Time, r2Time, r3Time, r4Time, r5CoreTime, r5NonCoreTime, protocolEndTime;

                // Setup: Create one node to benchmark.
                Set<Integer> repeatParties = new HashSet<>();
                for (int i = n - t + 1; i <= n; i++) {
                    repeatParties.add(i);
                }
                                byte[] masterKey = new byte[16];
                new java.security.SecureRandom().nextBytes(masterKey);
                AnchorDkgNode node = new AnchorDkgNode(n, t, 1, repeatParties, masterKey);


                // --- Round 1 ---
                Stopwatch stopwatch = Stopwatch.createStarted();
                AnchorDkgNode.RoundOneOutput r1Output = node.roundOne(sid);
                stopwatch.stop();
                r1Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                logger.info("Round 1: {} ms", r1Time);

                // --- Round 2 ---
                AnchorDkgNode.RoundTwoInput r2Input = BenchmarkUtils.generateFakeRoundTwoInput(node, n, 1, r1Output);
                stopwatch.reset().start();
                AnchorDkgNode.RoundTwoOutput r2Output = node.roundTwo(r2Input);
                stopwatch.stop();
                r2Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                logger.info("Round 2: {} ms", r2Time);

                // --- Round 3 ---
                AnchorDkgNode.RoundTwoOutput[] r2Outputs = BenchmarkUtils.generateFakeRoundTwoOutput(n, r2Output);
                stopwatch.reset().start();
                AnchorDkgNode.RoundThreeOutput r3Output = node.roundThree(r2Outputs);
                stopwatch.stop();
                r3Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                logger.info("Round 3: {} ms", r3Time);

                // --- Round 4 ---
                AnchorDkgNode.RoundThreeOutput[] r3Outputs = BenchmarkUtils.generateFakeRoundThreeOutput(n, r3Output);
                stopwatch.reset().start();
                AnchorDkgNode.RoundFourOutput r4Output = node.roundFour(r3Outputs);
                stopwatch.stop();
                r4Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                logger.info("Round 4: {} ms", r4Time);

                // --- Round 5 (Fake, Core) ---
                AnchorDkgNode.RoundFiveInput r5Input = BenchmarkUtils.generateFakeRoundFiveInput(node, n, 1, r4Output);
                stopwatch.reset().start();
                AnchorDkgNode.RoundFiveOutput r5Output = node.fakeRoundFive(r5Input);
                stopwatch.stop();
                r5CoreTime = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                logger.info("Round 5 (Fake, Core): {} ms", r5CoreTime);

                // --- Round 5 (Fake, Non-Core) ---
                int nonCoreId = 2; // For n>=4, node 2 is guaranteed to be non-core (repeat parties are at the end)
                AnchorDkgNode.RoundFiveInput r5InputNonCore = BenchmarkUtils.generateFakeRoundFiveInput(node, n, nonCoreId, r4Output);
                stopwatch.reset().start();
                AnchorDkgNode.RoundFiveOutput r5OutputNonCore = node.fakeRoundFiveNonCore(r5InputNonCore);
                stopwatch.stop();
                r5NonCoreTime = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                logger.info("Round 5 (Fake, Non-Core): {} ms", r5NonCoreTime);

                // --- Protocol End ---
                AnchorDkgNode.RoundFiveOutput[] r5Outputs = new AnchorDkgNode.RoundFiveOutput[n];
                Arrays.fill(r5Outputs, r5Output.copy());
                stopwatch.reset().start();
                node.protocolEnd(r5Outputs);
                stopwatch.stop();
                protocolEndTime = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                logger.info("Protocol End: {} ms", protocolEndTime);
                
                long baseTime = r1Time + r2Time + r3Time + r4Time + protocolEndTime;
                logger.info("Total Time (Core): {} ms", baseTime + r5CoreTime);
                logger.info("Total Time (Non-Core): {} ms", baseTime + r5NonCoreTime);
            }
        }
    }

    @Test
    public void benchmarkGjkrDkg() {
        logger.info("\n--- Benchmarking GJKR-DKG ---");
        byte[] sid = "benchmark-gjkr-dkg".getBytes();

        for (int n : groupSizes) {
            int[] thresholds = {n / 2, 4 * n / 5};
            for (int t : thresholds) {
                logger.info("\nConfiguration: n = {}, t = {}", n, t);
                long r1Time, r2Time, r3Time, r4Time, protocolEndTime;

                // Setup: Create one node to benchmark.
                GjkrDkgNode node = new GjkrDkgNode(n, t, 1);

                // --- Round 1 ---
                Stopwatch stopwatch = Stopwatch.createStarted();
                GjkrDkgNode.RoundOneOutput r1Output = node.roundOne(sid);
                stopwatch.stop();
                r1Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                logger.info("Round 1: {} ms", r1Time);

                // --- Round 2 ---
                GjkrDkgNode.RoundTwoInput r2Input = BenchmarkUtils.generateFakeGjkrRoundTwoInput(node, n, 1, r1Output);
                stopwatch.reset().start();
                GjkrDkgNode.RoundTwoOutput r2Output = node.roundTwo(r2Input);
                stopwatch.stop();
                r2Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                logger.info("Round 2: {} ms", r2Time);

                // --- Round 3 ---
                GjkrDkgNode.RoundTwoOutput[] r2Outputs = BenchmarkUtils.generateFakeGjkrRoundTwoOutput(n, r2Output);
                stopwatch.reset().start();
                GjkrDkgNode.RoundThreeOutput r3Output = node.roundThree(r2Outputs);
                stopwatch.stop();
                r3Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                logger.info("Round 3: {} ms", r3Time);

                // --- Round 4 ---
                GjkrDkgNode.RoundThreeOutput[] r3Outputs = BenchmarkUtils.generateFakeGjkrRoundThreeOutput(n, r3Output);
                stopwatch.reset().start();
                GjkrDkgNode.RoundFourOutput r4Output = node.roundFour(r3Outputs);
                stopwatch.stop();
                r4Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                logger.info("Round 4: {} ms", r4Time);

                // --- Protocol End (Fake) ---
                GjkrDkgNode.RoundFourOutput[] r4Outputs = BenchmarkUtils.generateFakeGjkrProtocolEndInput(n, r4Output);
                stopwatch.reset().start();
                node.fakeProtocolEnd(r4Outputs);
                stopwatch.stop();
                protocolEndTime = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                logger.info("Protocol End (Fake): {} ms", protocolEndTime);
                
                long totalTime = r1Time + r2Time + r3Time + r4Time + protocolEndTime;
                logger.info("Total time: {} ms", totalTime);
            }
        }
    }
}