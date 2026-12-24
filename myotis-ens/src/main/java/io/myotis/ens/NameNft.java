package io.myotis.ens;

import io.myotis.evm.Address;
import io.myotis.evm.ens.Namehash;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

/**
 * The Wei Name Service ({@code .wei}) and the Gwei Name Service ({@code .gwei}): name trees
 * outside ENS, each one immutable {@code NameNFT} contract that is registry, registrar and
 * resolver at once. GNS is a fork of WNS without an owner; every read used here is the same
 * in both.
 *
 * <p>A name's token id is its EIP-137 namehash under the zero root, and the contract answers
 * ENS's own record calls ({@code addr}, {@code text}, {@code contenthash} by node), so a
 * record is one call to it: no registry walk, no Universal Resolver, no gateway. An expired
 * name, and a subname whose parent changed hands, answers as empty by the contract's own
 * rule, judged at the block the call runs against.
 *
 * <p>Rust twin: {@code myotis_evm::ens::name_nft}. {@link EnsResolver} does the calls.
 */
record NameNft(Address contract) {

    /** Both contracts' {@code GRACE_PERIOD} (90 days): a compile-time constant without a
     *  getter, in contracts that cannot be upgraded. */
    static final long GRACE_PERIOD = 90L * 24 * 60 * 60;

    /** Both contracts' {@code MAX_LABEL_LENGTH}, in bytes; ENS's DNS encoding stops at 63. */
    private static final int MAX_LABEL_LENGTH = 255;

    /** The refusal for a {@code .wei} name on a testnet (Rust {@code WEI_MAINNET_ONLY}). */
    static final String WEI_MAINNET_ONLY = ".wei names resolve on mainnet only";
    /** The refusal for a {@code .gwei} name on an ENS chain without GNS (Rust {@code GWEI_NOT_HERE}). */
    static final String GWEI_NOT_HERE = ".gwei names resolve on mainnet and Sepolia only";
    /** The refusal for a record these contracts do not have (Rust {@code NO_SUCH_RECORD_KIND}). */
    static final String NO_SUCH_RECORD_KIND =
            ".wei and .gwei names have address, coin address, text and contenthash records only";

    /** Whether {@code name} is under {@code .wei} or {@code .gwei}, on whatever chain. */
    static boolean isNameNft(String name) {
        return tld(name) != null;
    }

    /** {@code wei} / {@code gwei} for {@code x.wei} / {@code x.gwei} (one trailing root dot
     *  allowed), else null. */
    private static String tld(String name) {
        if (name == null) return null;
        String n = withoutRootDot(name);
        int dot = n.lastIndexOf('.');
        if (dot <= 0) return null;
        String last = asciiLowercase(n.substring(dot + 1));
        return last.equals("wei") || last.equals("gwei") ? last : null;
    }

    /**
     * Why {@code name} is refused on {@code chainId}, or null. On an ENS chain where the
     * service is not deployed, ENS holds nothing under these TLDs, and "no record" would hide
     * that nobody was asked. Any other chain's own tree answers or refuses the name.
     */
    static String refusal(long chainId, String name) {
        String tld = tld(name);
        if (tld == null) return null;
        if (tld.equals("wei")) {
            return chainId == 11155111L || chainId == 17000L ? WEI_MAINNET_ONLY : null;
        }
        return chainId == 17000L ? GWEI_NOT_HERE : null;
    }

    /** The contract that decides {@code name} on {@code chainId}; empty = the chain's own
     *  tree. Throws {@link IllegalArgumentException} with {@link #refusal}'s reason. */
    static Optional<NameNft> serving(long chainId, String name) {
        String refused = refusal(chainId, name);
        if (refused != null) throw new IllegalArgumentException(refused);
        String tld = tld(name);
        if (tld == null) return Optional.empty();
        if (tld.equals("wei")) {
            return chainId == 1L ? Optional.of(new NameNft(EnsAddresses.WNS)) : Optional.empty();
        }
        return chainId == 1L || chainId == 11155111L
                ? Optional.of(new NameNft(EnsAddresses.GNS)) : Optional.empty();
    }

    /**
     * {@code name}'s node (= token id) as the contract computes it: ASCII letters are
     * lowercased and every other byte is hashed as it is. {@link Namehash#of(String)}
     * lowercases all of Unicode, which would name another token here.
     */
    static byte[] node(String name) {
        String[] labels = labels(name);
        for (String label : labels) {
            if (label.isEmpty()) throw new IllegalArgumentException("empty label in name: " + name);
            // An unpaired surrogate has no UTF-8 form: getBytes would turn it into '?', which
            // is a different name.
            if (!StandardCharsets.UTF_8.newEncoder().canEncode(label)) {
                throw new IllegalArgumentException("name is not valid Unicode");
            }
            if (label.getBytes(StandardCharsets.UTF_8).length > MAX_LABEL_LENGTH) {
                throw new IllegalArgumentException("label exceeds 255 bytes");
            }
        }
        return Namehash.ofLabels(labels, new byte[32]);
    }

    /** Whether {@code name} is {@code x.tld}, the names that have an expiry of their own. */
    static boolean isSecondLevel(String name) {
        return labels(name).length == 2;
    }

    private static String[] labels(String name) {
        return asciiLowercase(withoutRootDot(name)).split("\\.", -1);
    }

    private static String withoutRootDot(String name) {
        return name.endsWith(".") ? name.substring(0, name.length() - 1) : name;
    }

    private static String asciiLowercase(String s) {
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            out.append(c >= 'A' && c <= 'Z' ? (char) (c + 32) : c);
        }
        return out.toString();
    }
}
