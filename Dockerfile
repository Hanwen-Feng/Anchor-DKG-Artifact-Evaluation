FROM maven:3.9-eclipse-temurin-17

WORKDIR /app

# Copy the local library and POM first for dependency caching
COPY libs ./libs
COPY pom.xml .

# Cache Maven plugins safely without triggering the system-scope bug
RUN mvn dependency:resolve-plugins

# Copy the rest of the source code
COPY src ./src
COPY run_benchmarks.sh .
RUN chmod +x run_benchmarks.sh

CMD ["./run_benchmarks.sh"]