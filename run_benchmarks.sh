#!/bin/bash

# Exit immediately if a command exits with a non-zero status
set -e

echo "================================================="
echo "       Anchor-DKG & GJKR-DKG Benchmarking        "
echo "================================================="

echo "[1/3] Cleaning and compiling the project..."
mvn clean test-compile

OUTPUT_FILE="benchmark_results.csv"

echo "[2/3] Running benchmarks..."
echo "Results will be saved to $OUTPUT_FILE"

# Use exec-maven-plugin to execute the main method in the test classpath
mvn org.codehaus.mojo:exec-maven-plugin:3.1.0:java \
  -Dexec.classpathScope=test \
  -Dexec.mainClass="demo.BenchmarkRunner" \
  -Dexec.args="$OUTPUT_FILE"

echo "[3/3] Done! Here is a preview of the results:"
echo "-------------------------------------------------"
head -n 6 "$OUTPUT_FILE"
echo "..."