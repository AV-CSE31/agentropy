# Permit execution model

`PermitExecution.tla` models one permit, two executors, a clock crossing one expiry boundary, one snapshot change, at most one revocation, and one crash. It checks valid redemption (I1), at most one dispatch intent (I2), fresh effect start (I3), eventual recovery of a committed effect under fair retry (I4), and lookup that is independent of freshness and tied to the original binding (I5).

Run from the repository root with Python, Java, and the TLC release jar.

```console
python model/check_model.py --tlc /path/to/tla2tools.jar
```

The reference run used TLC 1.7.4 with Java 18. TLC generated 786 states and found 342 distinct states with safety and liveness satisfied. Each deliberate change failed its designated invariant.

| Mutation | Expected failure |
| --- | --- |
| Require current time and snapshot during recovery | I5 |
| Permit otherwise valid callers to redeem using a supplied pre-expiry time | I1 |
| Permit issuance over a pre-revocation tombstone | I1 |

The runner accepts a mutation result only when TLC exits unsuccessfully and names the expected invariant. The model assumes authenticated exact-action bindings and atomic durable storage. The [trust model](../spec/threat-model.md) describes those assumptions. [TLC release](https://github.com/tlaplus/tlaplus/releases/tag/v1.7.4)
