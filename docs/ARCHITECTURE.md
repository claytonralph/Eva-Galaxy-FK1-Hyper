# Architecture

FK1-Hyper integrates the canonical FK-1 transport with a persistent application channel. It does not replace the original primitive or claim a separately standardised cryptographic algorithm.

| Layer | Implementation |
| --- | --- |
| Desktop | [Python/Tk operator](../sdk/python/hvoperator.py), GUI styling, identity and connection workflow |
| Python API | [hvclient](../sdk/python/hvclient.py), provisioning, profiles and transfer modules |
| Native application | [hypervelocity command](../sdk/cmd/hypervelocity/), local subprocess protocol |
| Application channel | [SDK channel](../sdk/channel/), protected stores, persistence, frame processing and close handling |
| Authenticated transport | [canonical FK-1](../maintenance-B/fk1/) and [EVA-GALAXY transport](../maintenance-B/evagalaxy/) |
| Native signer | [eva-signerd](../sdk/cmd/eva-signerd/), signer lifecycle and audit |
| Windows managed integration | [durability broker](../sdk/internal/winbarrier/), [signer bridge](../sdk/cmd/hvsignerbridge/), [staging barrier](../sdk/cmd/hvstagebarrier/) |

The native profile uses hybrid TLS transport and composite authentication. The canonical signed LOCK protocol confirms epoch transitions; the channel uses protected snapshot/journal state and explicit receipts. Durable ACKs are not proof that a human or application consumed a message. The Windows broker candidate attempts to maintain the same durable flush requirement under an ordinary-user application account with a separate signer identity; it must not be bypassed with weaker storage or shared key permissions.

Read the precise [FK-1 specification](../maintenance-B/SPEC.md), [channel semantics](../sdk/SEMANTICS.md), [journal specification](../sdk/JOURNAL.md) and [security model](../sdk/SECURITY.md).
