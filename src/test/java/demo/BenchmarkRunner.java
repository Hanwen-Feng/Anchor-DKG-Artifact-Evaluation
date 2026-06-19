package demo;

import com.google.common.base.Stopwatch;

import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.TimeUnit;

public class BenchmarkRunner {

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

            System.out.println("=================================================");
            System.out.println("       Starting Anchor-DKG Benchmarks            ");
            System.out.println("=================================================");
            byte[] sidAnchor = "benchmark-anchor-dkg".getBytes();

            for (int n : groupSizes) {
                int[] thresholds = {n / 2, 3 * n / 4};
                for (int t : thresholds) {
                    System.out.printf("\nAnchor-DKG Configuration: n = %d, t = %d\n", n, t);
                    long r1Time, r2Time, r3Time, r4Time, r5CoreTime, r5NonCoreTime, protocolEndTime;

                    Set<Integer> repeatParties = new HashSet<>();
                    for (int i = n - t + 1; i <= n; i++) {
                        repeatParties.add(i);
                    }
                    AnchorDkgNode node = new AnchorDkgNode(n, t, 1, repeatParties);

                    Stopwatch stopwatch = Stopwatch.createStarted();
                    AnchorDkgNode.RoundOneOutput r1Output = node.roundOne(sidAnchor);
                    stopwatch.stop();
                    r1Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    System.out.printf("Round 1: %d ms\n", r1Time);

                    AnchorDkgNode.RoundTwoInput r2Input = BenchmarkUtils.generateFakeRoundTwoInput(node, n, 1, r1Output);
                    stopwatch.reset().start();
                    AnchorDkgNode.RoundTwoOutput r2Output = node.roundTwo(r2Input);
                    stopwatch.stop();
                    r2Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    System.out.printf("Round 2: %d ms\n", r2Time);

                    AnchorDkgNode.RoundTwoOutput[] r2Outputs = BenchmarkUtils.generateFakeRoundTwoOutput(n, r2Output);
                    stopwatch.reset().start();
                    AnchorDkgNode.RoundThreeOutput r3Output = node.roundThree(r2Outputs);
                    stopwatch.stop();
                    r3Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    System.out.printf("Round 3: %d ms\n", r3Time);

                    AnchorDkgNode.RoundThreeOutput[] r3Outputs = BenchmarkUtils.generateFakeRoundThreeOutput(n, r3Output);
                    stopwatch.reset().start();
                    AnchorDkgNode.RoundFourOutput r4Output = node.roundFour(r3Outputs);
                    stopwatch.stop();
                    r4Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    System.out.printf("Round 4: %d ms\n", r4Time);

                    AnchorDkgNode.RoundFiveInput r5Input = BenchmarkUtils.generateFakeRoundFiveInput(node, n, 1, r4Output);
                    stopwatch.reset().start();
                    AnchorDkgNode.RoundFiveOutput r5Output = node.fakeRoundFive(r5Input);
                    stopwatch.stop();
                    r5CoreTime = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    System.out.printf("Round 5 (Repeating): %d ms\n", r5CoreTime);

                    int nonCoreId = 2; // For n>=4, node 2 is guaranteed to be non-core
                    AnchorDkgNode.RoundFiveInput r5InputNonCore = BenchmarkUtils.generateFakeRoundFiveInput(node, n, nonCoreId, r4Output);
                    stopwatch.reset().start();
                    AnchorDkgNode.RoundFiveOutput r5OutputNonCore = node.fakeRoundFiveNonCore(r5InputNonCore);
                    stopwatch.stop();
                    r5NonCoreTime = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    System.out.printf("Round 5 (Non-Repeating): %d ms\n", r5NonCoreTime);

                    AnchorDkgNode.RoundFiveOutput[] r5Outputs = new AnchorDkgNode.RoundFiveOutput[n];
                    Arrays.fill(r5Outputs, r5Output.copy());
                    stopwatch.reset().start();
                    node.protocolEnd(r5Outputs);
                    stopwatch.stop();
                    protocolEndTime = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    System.out.printf("Protocol End: %d ms\n", protocolEndTime);
                    
                    long baseTime = r1Time + r2Time + r3Time + r4Time + protocolEndTime;
                    long totalTimeCore = baseTime + r5CoreTime;
                    long totalTimeNonCore = baseTime + r5NonCoreTime;
                    System.out.printf("Total time (Repeating Parties): %d ms\nTotal time (Non-Repeating Parties): %d ms\n", totalTimeCore, totalTimeNonCore);

                    writer.printf("Anchor-DKG,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n", n, t, r1Time, r2Time, r3Time, r4Time, r5CoreTime, r5NonCoreTime, protocolEndTime, totalTimeCore, totalTimeNonCore);
                    writer.flush();
                }
            }

            System.out.println("\n=================================================");
            System.out.println("       Starting GJKR-DKG Benchmarks              ");
            System.out.println("=================================================");
            byte[] sidGjkr = "benchmark-gjkr-dkg".getBytes();

            for (int n : groupSizes) {
                int[] thresholds = {n / 2, 3 * n / 4};
                for (int t : thresholds) {
                    System.out.printf("\nGJKR-DKG Configuration: n = %d, t = %d\n", n, t);
                    long r1Time, r2Time, r3Time, r4Time, protocolEndTime;

                    GjkrDkgNode node = new GjkrDkgNode(n, t, 1);

                    Stopwatch stopwatch = Stopwatch.createStarted();
                    GjkrDkgNode.RoundOneOutput r1Output = node.roundOne(sidGjkr);
                    stopwatch.stop();
                    r1Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    System.out.printf("Round 1: %d ms\n", r1Time);

                    GjkrDkgNode.RoundTwoInput r2Input = BenchmarkUtils.generateFakeGjkrRoundTwoInput(node, n, 1, r1Output);
                    stopwatch.reset().start();
                    GjkrDkgNode.RoundTwoOutput r2Output = node.roundTwo(r2Input);
                    stopwatch.stop();
                    r2Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    System.out.printf("Round 2: %d ms\n", r2Time);

                    GjkrDkgNode.RoundTwoOutput[] r2Outputs = BenchmarkUtils.generateFakeGjkrRoundTwoOutput(n, r2Output);
                    stopwatch.reset().start();
                    GjkrDkgNode.RoundThreeOutput r3Output = node.roundThree(r2Outputs);
                    stopwatch.stop();
                    r3Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    System.out.printf("Round 3: %d ms\n", r3Time);

                    GjkrDkgNode.RoundThreeOutput[] r3Outputs = BenchmarkUtils.generateFakeGjkrRoundThreeOutput(n, r3Output);
                    stopwatch.reset().start();
                    GjkrDkgNode.RoundFourOutput r4Output = node.roundFour(r3Outputs);
                    stopwatch.stop();
                    r4Time = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    System.out.printf("Round 4: %d ms\n", r4Time);

                    GjkrDkgNode.RoundFourOutput[] r4Outputs = BenchmarkUtils.generateFakeGjkrProtocolEndInput(n, r4Output);
                    stopwatch.reset().start();
                    node.fakeProtocolEnd(r4Outputs);
                    stopwatch.stop();
                    protocolEndTime = stopwatch.elapsed(TimeUnit.MILLISECONDS);
                    System.out.printf("Protocol End: %d ms\n", protocolEndTime);
                    
                    long totalTime = r1Time + r2Time + r3Time + r4Time + protocolEndTime;
                    System.out.printf("Total time: %d ms\n", totalTime);

                    writer.printf("GJKR-DKG,%d,%d,%d,%d,%d,%d,N/A,N/A,%d,%d,%d\n", n, t, r1Time, r2Time, r3Time, r4Time, protocolEndTime, totalTime, totalTime);
                    writer.flush();
                }
            }
        } catch (Exception e) {
            System.err.println("Error writing benchmark results: " + e.getMessage());
        }
        System.out.println("\n✅ Benchmarks finished successfully! Results written to: " + outputFile);
    }
}