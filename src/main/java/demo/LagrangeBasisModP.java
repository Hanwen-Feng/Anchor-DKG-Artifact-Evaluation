package demo;

import java.math.BigInteger;
import java.util.Arrays;

/**
 * Compute and store Lagrange basis polynomials over the finite field F_p.
 *
 * Constructor inputs:
 *   - p: a prime, all operations are performed modulo p
 *   - xsInput: a BigInteger array of length n, representing interpolation nodes x₀, x₁, …, xₙ₋₁
 *
 * Class members:
 *   - p               : BigInteger, the modulus
 *   - xs              : BigInteger[], input xsInput reduced modulo p
 *   - n               : int, number of nodes
 *   - invDenominators : BigInteger[], length n, stores the modular inverse of each denominator D_i^{-1} mod p
 *
 * Public method:
 *   - BigInteger[] evaluateBasis(BigInteger xInput)
 *       Input xInput (can be arbitrarily large), reduce modulo p, then return a BigInteger array of length n:
 *       the i-th element is the value of the i-th Lagrange basis polynomial L_i(xInput) mod p.
 *       If xInput ≡ x_i (mod p), the result is the i-th element = 1, and all others = 0.
 */
public class LagrangeBasisModP {

    private final BigInteger p;             // modulus p
    private final BigInteger[] xs;          // node coordinates, reduced mod p
    private final int n;                    // number of nodes
    private final BigInteger[] invDenominators; // stores each D_i^{-1} mod p

    /**
     * Constructor: accepts prime p and the raw node array xsInput,
     * performs preprocessing, and computes denominator inverses.
     *
     * @param p       prime used for all operations
     * @param xsInput BigInteger array of length n, representing the node coordinates
     * @throws IllegalArgumentException if p <= 1, or xsInput is empty,
     *                                  or xsInput contains duplicate nodes (after reducing mod p)
     */
    public LagrangeBasisModP(BigInteger p, BigInteger[] xsInput) {
        if (p == null || p.compareTo(BigInteger.ONE) <= 0) {
            throw new IllegalArgumentException("Modulus p must be a prime greater than 1");
        }
        if (xsInput == null || xsInput.length == 0) {
            throw new IllegalArgumentException("Node array xsInput cannot be null or empty");
        }

        this.p = p;
        this.n = xsInput.length;
        this.xs = new BigInteger[n];

        // 1. Reduce each xsInput[i] mod p and check for duplicates
        for (int i = 0; i < n; i++) {
            if (xsInput[i] == null) {
                throw new IllegalArgumentException("xsInput element " + i + " is null");
            }
            xs[i] = xsInput[i].mod(p);
        }
        // Check for duplicates: x_i ≡ x_j (mod p)
        for (int i = 0; i < n; i++) {
            for (int j = i + 1; j < n; j++) {
                if (xs[i].equals(xs[j])) {
                    throw new IllegalArgumentException(
                            "Duplicate node found: xs[" + i + "] ≡ xs[" + j + "] (mod p)"
                    );
                }
            }
        }

        // 2. Precompute each denominator D_i = ∏_{j≠i} (x_i - x_j) mod p, and take its inverse
        this.invDenominators = new BigInteger[n];
        for (int i = 0; i < n; i++) {
            BigInteger Di = BigInteger.ONE;
            for (int j = 0; j < n; j++) {
                if (j == i) continue;
                BigInteger diff = xs[i].subtract(xs[j]).mod(p);
                Di = Di.multiply(diff).mod(p);
            }
            // compute inverse of D_i
            invDenominators[i] = Di.modInverse(p);
        }
    }

    /**
     * Compute the values of all Lagrange basis polynomials L_i at xInput (mod p).
     *
     * @param xInput the input coordinate, can be any BigInteger
     * @return BigInteger array of length n, where the i-th element is L_i(xInput) mod p
     */
    public BigInteger[] evaluateBasis(BigInteger xInput) {
        // 1. Reduce xInput mod p
        BigInteger x = xInput.mod(p);

        // 2. If x ≡ some xs[i] (mod p), then L_i(x)=1 and all other L_j(x)=0
        for (int i = 0; i < n; i++) {
            if (x.equals(xs[i])) {
                BigInteger[] special = new BigInteger[n];
                Arrays.fill(special, BigInteger.ZERO);
                special[i] = BigInteger.ONE;
                return special;
            }
        }

        // 3. Compute P(x) = ∏_{j=0..n-1} (x - xs[j]) mod p
        BigInteger PofX = BigInteger.ONE;
        for (int j = 0; j < n; j++) {
            BigInteger diff = x.subtract(xs[j]).mod(p);
            PofX = PofX.multiply(diff).mod(p);
        }

        // 4. For each i, Ni(x) = P(x) * (x - x_i)^{-1} mod p, then multiply by invDenominators[i]
        BigInteger[] Li = new BigInteger[n];
        for (int i = 0; i < n; i++) {
            // Since x ≠ xs[i] mod p, (x - xs[i]) is invertible
            BigInteger invFactor = x.subtract(xs[i]).mod(p).modInverse(p);
            BigInteger Ni = PofX.multiply(invFactor).mod(p);
            Li[i] = Ni.multiply(invDenominators[i]).mod(p);
        }

        return Li;
    }

    // --------- (Optional) Getter methods if external access is needed ----------------

    /**
     * Get modulus p
     */
    public BigInteger getModulus() {
        return p;
    }

    /**
     * Get the node array xs (already reduced mod p)
     */
    public BigInteger[] getXs() {
        return Arrays.copyOf(xs, n);
    }

    /**
     * Get the precomputed denominator inverses
     */
    public BigInteger[] getInvDenominators() {
        return Arrays.copyOf(invDenominators, n);
    }

    /**
     * Utility: return an array [1, 2, …, N] as BigIntegers
     */
    public static BigInteger[] rangeOneToN(int N) {
        if (N <= 0) {
            return new BigInteger[0];
        }
        BigInteger[] result = new BigInteger[N];
        for (int i = 0; i < N; i++) {
            result[i] = BigInteger.valueOf(i + 1);
        }
        return result;
    }
}