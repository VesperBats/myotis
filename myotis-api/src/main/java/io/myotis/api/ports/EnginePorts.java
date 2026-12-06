package io.myotis.api.ports;

/**
 * The bundle of host-implemented seams injected into one network's stack.
 *
 * @param keyStore    node-identity storage (required)
 * @param peerCache   EL peer cache (required)
 * @param clPeerCache CL (beacon libp2p) peer cache (required)
 * @param dnsTxtLookup TXT lookups for the EIP-1459 node lists; null → the
 *                    system's configured resolvers where the platform has them
 *                    (desktop), and no walk where it doesn't (see
 *                    {@link DnsTxtLookup})
 * @param httpGateway CCIP-Read (ERC-3668) HTTP transport (required where ENS/EVM
 *                    features are used; null disables off-chain resolution)
 * @param logger      engine log sink; null → the engine's default logger
 * @param clock       monotonic clock; not read by either engine yet (see
 *                    {@link EngineClock}) — every host passes null
 */
public record EnginePorts(
        NodeKeyStore keyStore,
        EnginePeerCache peerCache,
        EngineClPeerCache clPeerCache,
        DnsTxtLookup dnsTxtLookup,
        HttpGateway httpGateway,
        EngineLogger logger,
        EngineClock clock) {
}
