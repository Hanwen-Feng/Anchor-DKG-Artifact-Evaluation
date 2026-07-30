package demo;

import com.google.common.base.Stopwatch;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.TimeUnit;

public class BenchmarkRunner {
    private static final Logger logger = LoggerFactory.getLogger(BenchmarkRunner.class);

    public static void main(String[] args) {
        int[] groupSizes = {16, 32, 64, 128, 256, 512};
        
        // Parse output file name from arguments, default to benchmark_results.csv
        String outputFile = "benchmark_results.csv";
        if (args.length > 0) {
            outputFile = args[0];
        }

        try (PrintWriter writer = new PrintWriter(new FileWriter(outputFile))) {
            // Write CSV Headers
            writer.println("Protocol,n,t,Round 1 (ms),Round 2 (ms),Round 3 (ms),Round 4 (ms),Round 5 Repeating Parties (ms),Round 5 Non-Repeating Parties (ms),Protocol End (ms),Total Time Repeating Parties (ms),Total Time Non-Repeating Parties (ms)");

            logger.info("=================================================");
            logger.info("       Starting Anchor-DKG Benchmarks            ");
            logger.info("=================================================");
            byte[] sidAnchor = "benchmark-anchor-dkg".getBytes();

            for (int n : groupSizes) {
                int[] thresholds = {n / 2, 4 * n / 5};
                for (int t : thresholds) {
                    logger.info("\nAnchor-DKG Configuration: n = {}, t = {}", n, t);
                    long r1Time, r2Time, r3Time, r4Time, r5CoreTime, r5NonCoreTime, protocolEndTime;

                    Set<Integer> repeatParties = new HashSet<>();
                    for (int i = n - t + 1; i <= n; i++) {
                        repeatParties.add(i);
                    }
                                        byte[] masterKey = new byte[16];
                    new java.security.SecureRandom().nextBytes(masterKey);
                    AnchorDkgNode node = new AnchorDkgNode(n, t, 1, repeatParties, masterKey);


                    Stopwatch stopwatch = Stopwatch.createStarted();
                    AnchorDkgNode.RoundOneOutput r1Output = node.roundOne(sidAnchor);
                    stopwatch.stop();
                    r1Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    logger.info("Round 1: {} ms", r1Time);

                    AnchorDkgNode.RoundTwoInput r2Input = BenchmarkUtils.generateFakeRoundTwoInput(node, n, 1, r1Output);
                    stopwatch.reset().start();
                    AnchorDkgNode.RoundTwoOutput r2Output = node.roundTwo(r2Input);
                    stopwatch.stop();
                    r2Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    logger.info("Round 2: {} ms", r2Time);

                    AnchorDkgNode.RoundTwoOutput[] r2Outputs = BenchmarkUtils.generateFakeRoundTwoOutput(n, r2Output);
                    stopwatch.reset().start();
                    AnchorDkgNode.RoundThreeOutput r3Output = node.roundThree(r2Outputs);
                    stopwatch.stop();
                    r3Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    logger.info("Round 3: {} ms", r3Time);

                    AnchorDkgNode.RoundThreeOutput[] r3Outputs = BenchmarkUtils.generateFakeRoundThreeOutput(n, r3Output);
                    stopwatch.reset().start();
                    AnchorDkgNode.RoundFourOutput r4Output = node.roundFour(r3Outputs);
                    stopwatch.stop();
                    r4Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    logger.info("Round 4: {} ms", r4Time);

                    AnchorDkgNode.RoundFiveInput r5Input = BenchmarkUtils.generateFakeRoundFiveInput(node, n, 1, r4Output);
                    stopwatch.reset().start();
                    AnchorDkgNode.RoundFiveOutput r5Output = node.fakeRoundFive(r5Input);
                    stopwatch.stop();
                    r5CoreTime = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    logger.info("Round 5 (Repeating): {} ms", r5CoreTime);

                    int nonCoreId = 2; // For n>=4, node 2 is guaranteed to be non-core
                    AnchorDkgNode.RoundFiveInput r5InputNonCore = BenchmarkUtils.generateFakeRoundFiveInput(node, n, nonCoreId, r4Output);
                    stopwatch.reset().start();
                    AnchorDkgNode.RoundFiveOutput r5OutputNonCore = node.fakeRoundFiveNonCore(r5InputNonCore);
                    stopwatch.stop();
                    r5NonCoreTime = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    logger.info("Round 5 (Non-Repeating): {} ms", r5NonCoreTime);

                    AnchorDkgNode.RoundFiveOutput[] r5Outputs = new AnchorDkgNode.RoundFiveOutput[n];
                    Arrays.fill(r5Outputs, r5Output.copy());
                    stopwatch.reset().start();
                    node.protocolEnd(r5Outputs);
                    stopwatch.stop();
                    protocolEndTime = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    logger.info("Protocol End: {} ms", protocolEndTime);
                    
                    long baseTime = r1Time + r2Time + r3Time + r4Time + protocolEndTime;
                    long totalTimeCore = baseTime + r5CoreTime;
                    long totalTimeNonCore = baseTime + r5NonCoreTime;
                    logger.info("Total time (Repeating Parties): {} ms\nTotal time (Non-Repeating Parties): {} ms", totalTimeCore, totalTimeNonCore);

                    writer.printf("Anchor-DKG,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n", n, t, r1Time, r2Time, r3Time, r4Time, r5CoreTime, r5NonCoreTime, protocolEndTime, totalTimeCore, totalTimeNonCore);
                    writer.flush();
                }
            }

            logger.info("\n=================================================");
            logger.info("       Starting GJKR-DKG Benchmarks              ");
            logger.info("=================================================");
            byte[] sidGjkr = "benchmark-gjkr-dkg".getBytes();

            for (int n : groupSizes) {
                                int[] thresholds = {n / 2, 4 * n / 5};

                for (int t : thresholds) {
                    logger.info("\nGJKR-DKG Configuration: n = {}, t = {}", n, t);
                    long r1Time, r2Time, r3Time, r4Time, protocolEndTime;

                    GjkrDkgNode node = new GjkrDkgNode(n, t, 1);

                    Stopwatch stopwatch = Stopwatch.createStarted();
                    GjkrDkgNode.RoundOneOutput r1Output = node.roundOne(sidGjkr);
                    stopwatch.stop();
                    r1Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    logger.info("Round 1: {} ms", r1Time);

                    GjkrDkgNode.RoundTwoInput r2Input = BenchmarkUtils.generateFakeGjkrRoundTwoInput(node, n, 1, r1Output);
                    stopwatch.reset().start();
                    GjkrDkgNode.RoundTwoOutput r2Output = node.roundTwo(r2Input);
                    stopwatch.stop();
                    r2Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    logger.info("Round 2: {} ms", r2Time);

                    GjkrDkgNode.RoundTwoOutput[] r2Outputs = BenchmarkUtils.generateFakeGjkrRoundTwoOutput(n, r2Output);
                    stopwatch.reset().start();
                    GjkrDkgNode.RoundThreeOutput r3Output = node.roundThree(r2Outputs);
                    stopwatch.stop();
                    r3Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    logger.info("Round 3: {} ms", r3Time);

                    GjkrDkgNode.RoundThreeOutput[] r3Outputs = BenchmarkUtils.generateFakeGjkrRoundThreeOutput(n, r3Output);
                    stopwatch.reset().start();
                    GjkrDkgNode.RoundFourOutput r4Output = node.roundFour(r3Outputs);
                    stopwatch.stop();
                    r4Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    logger.info("Round 4: {} ms", r4Time);

                    GjkrDkgNode.RoundFourOutput[] r4Outputs = BenchmarkUtils.generateFakeGjkrProtocolEndInput(n, r4Output);
                    stopwatch.reset().start();
                    node.fakeProtocolEnd(r4Outputs);
                    stopwatch.stop();
                    protocolEndTime = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    logger.info("Protocol End: {} ms", protocolEndTime);
                    
                    long totalTime = r1Time + r2Time + r3Time + r4Time + protocolEndTime;
                    logger.info("Total time: {} ms", totalTime);

                    writer.printf("GJKR-DKG,%d,%d,%d,%d,%d,%d,N/A,N/A,%d,%d,%d\n", n, t, r1Time, r2Time, r3Time, r4Time, protocolEndTime, totalTime, totalTime);
                    writer.flush();
                }
            }
        } catch (Exception e) {
            logger.error("Error writing benchmark results: {}", e.getMessage(), e);
        }
        logger.info("\n✅ Benchmarks finished successfully! Results written to: {}", outputFile);
    }
}