EVA-GALAXY v0.2.0 | REAL PQ demonstration

Based on the original Claude v0.2.0 supplied archive, SHA-256 0475bd19e93888baf9c1f0948460608b8fc5f1062bc734e948280c6f18774fc7. No changes to the protocol or transport implementation. Two new positive tests exercise genuine Go 1.27.3 ML-DSA-65 identities and ordinary confirmed local sample delivery. The sole original file changed is the CLI: the demo accepts -pq and checks returned sample bytes.

Linux: ./evagalaxy demo -pq -n 12
Windows: double-click RUN-PQ-DEMO.cmd (or evagalaxy.exe demo -pq -n 12).
Uses loopback and synthetic records, creates ephemeral demonstration identities in memory.

Observed Linux result: 2 new tests passed, eight sample replies in the test; separate CLI demonstration returned 12/12 messages and reported 26 confirmed epochs. Windows x64 cross-compiled; not natively executed. The opening handshake remains Ed25519 authenticated. No formal obligations regraded, no claim of complete post-quantum security, no RFC compliance or FIPS validation claimed. Other supplied test results not rerun. ECHO remains a separate branch of work; no integration or GitHub publication in this turn.
