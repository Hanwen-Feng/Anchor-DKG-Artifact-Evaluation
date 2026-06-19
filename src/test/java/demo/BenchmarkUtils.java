package demo;

import java.util.stream.IntStream;

public class BenchmarkUtils {

    public static AnchorDkgNode.RoundTwoInput generateFakeRoundTwoInput(AnchorDkgNode node, int groupSize, int nodeId, AnchorDkgNode.RoundOneOutput oneOutput) {
        AnchorDkgNode.RoundOneOutput[] arr = IntStream.range(0, groupSize)
                .mapToObj(i -> oneOutput.copy())
                .toArray(AnchorDkgNode.RoundOneOutput[]::new);
        return node.new RoundTwoInput(arr, nodeId);
    }

    public static AnchorDkgNode.RoundTwoOutput[] generateFakeRoundTwoOutput(int groupSize, AnchorDkgNode.RoundTwoOutput twoOutput) {
        return IntStream.range(0, groupSize)
                .mapToObj(i -> twoOutput.copy())
                .toArray(AnchorDkgNode.RoundTwoOutput[]::new);
    }

    public static AnchorDkgNode.RoundThreeOutput[] generateFakeRoundThreeOutput(int groupSize, AnchorDkgNode.RoundThreeOutput threeOutput) {
        return IntStream.range(0, groupSize)
                .mapToObj(i -> threeOutput.copy())
                .toArray(AnchorDkgNode.RoundThreeOutput[]::new);
    }

    public static AnchorDkgNode.RoundFiveInput generateFakeRoundFiveInput(AnchorDkgNode node, int groupSize, int nodeId, AnchorDkgNode.RoundFourOutput fourOutput) {
        AnchorDkgNode.RoundFourOutput[] arr = IntStream.range(0, groupSize)
                .mapToObj(i -> fourOutput.copy())
                .toArray(AnchorDkgNode.RoundFourOutput[]::new);
        return node.new RoundFiveInput(arr, nodeId);
    }

    // GJKR Fake Input Generators
    public static GjkrDkgNode.RoundTwoInput generateFakeGjkrRoundTwoInput(GjkrDkgNode node, int groupSize, int nodeId, GjkrDkgNode.RoundOneOutput oneOutput) {
        GjkrDkgNode.RoundOneOutput[] arr = IntStream.range(0, groupSize)
                .mapToObj(i -> oneOutput.copy())
                .toArray(GjkrDkgNode.RoundOneOutput[]::new);
        return node.new RoundTwoInput(arr, nodeId);
    }

    public static GjkrDkgNode.RoundTwoOutput[] generateFakeGjkrRoundTwoOutput(int groupSize, GjkrDkgNode.RoundTwoOutput twoOutput) {
        return IntStream.range(0, groupSize)
                .mapToObj(i -> twoOutput.copy())
                .toArray(GjkrDkgNode.RoundTwoOutput[]::new);
    }

    public static GjkrDkgNode.RoundThreeOutput[] generateFakeGjkrRoundThreeOutput(int groupSize, GjkrDkgNode.RoundThreeOutput threeOutput) {
        return IntStream.range(0, groupSize)
                .mapToObj(i -> threeOutput.copy())
                .toArray(GjkrDkgNode.RoundThreeOutput[]::new);
    }

    public static GjkrDkgNode.RoundFourOutput[] generateFakeGjkrProtocolEndInput(int groupSize, GjkrDkgNode.RoundFourOutput fourOutput) {
        return IntStream.range(0, groupSize)
                .mapToObj(i -> fourOutput.copy())
                .toArray(GjkrDkgNode.RoundFourOutput[]::new);
    }
}