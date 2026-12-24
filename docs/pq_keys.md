# Post-quantum keys

Prototype. It needs a CDT that knows post-quantum keys (`eos-post-quantum-cdt`) and a chain with the PQ protocol features of the
matching Spring branch. Contracts built for Spring and for Alcor are not interchangeable: the two number the key types
differently.

On chain, a post-quantum account or producer key is a 32-byte id (the SHA-256 of the whole key; for SLH-DSA, the key
itself). A signature carries the whole key.

## Accounts

Rebuilding is all that `updateauth` and the `eosio.bios` contract need. With the stock CDT, an existing
account cannot move to a post-quantum key: `updateauth` reads the authority and fails with `invalid variant index`.
`newaccount` works either way, because the contract does not read the keys.

## Rule behind every check

`onblock` proposes the producer schedule and the finalizer policy. Nodes refuse a whole schedule or policy over one key
they do not accept, and then `onblock` fails for everybody. So a key that nodes would refuse is refused when it is
registered.

## Producers

`regproducer` and `regproducer2` accept a post-quantum key when `PQ_BLOCK_SIGNING_KEYS` and the feature of the key's type
are active. SLH-DSA is refused: one signature takes about 1.3 s, longer than a block lasts. An
authority holds at most two post-quantum keys, because block signatures are large and not billed. 

`switchpqblk` (authority of the system account, once) makes post-quantum block keys a requirement: from then on both actions
refuse a key of another type, also next to a post-quantum one, and a producer who still has one is passed over when the
top 21 are chosen. It needs as many top producers with post-quantum block keys only as the schedule holds (21). After
`DISABLE_CLASSIC_KEYS_STAGE_2` the contract behaves like this in any case, because nodes would refuse the whole schedule. While
too few producers qualify, the schedule stays as it is.

`regpeerkey` accepts K1 and R1 as before, and a post-quantum key when the feature of its type is active. SLH-DSA is refused:
its signatures are too slow for messages between nodes.

## Finalizers

1. `regfinpqkey( finalizer_name, finalizer_key, proof_of_possession )` binds a post-quantum key to a registered BLS key.
   The proof is a signature by the post-quantum key over
   `sha256( pack( "regfinpqkey", system account, finalizer_name, BLS key as bytes ) )`.
   A binding is permanent, also when the BLS key is deleted. To change the post-quantum key, register a new BLS key, bind
   a new post-quantum key to it, and activate it with `actfinkey`.
2. `switchpqfin` (authority of the system account, once) makes every finalizer policy name post-quantum keys. It needs as
   many top producers with a binding as the schedule holds (21). Until then finality is BLS only, as today.
3. After the switch, a producer whose active BLS key has no post-quantum key is passed over, as one without a finalizer
   key is today, and `actfinkey` refuses a BLS key without one.

Tables: `finpqkeys` (the bindings), `finpqswitch` and `blkpqswitch` (one row each, present after the switch). No existing table changes.

## Tests

`tests/eosio.pq_keys_tests.cpp` and `tests/eosio.peer_keys_tests.cpp`, 38 cases, all pass on the Spring and the Alcor build (20 December 2026): accounts with each
of the nine key types, 21 elected producers of which nine sign blocks with post-quantum keys, 21 finalizers with each of the eight
types and with all of them mixed, keys whose feature is not active, and bad, duplicate, changed and deleted keys while `onblock`
goes on, and the retirement of K1 keys by 15 of 21 producers, with a K1 producer waiting to be elected at that moment. With the contract built by the stock CDT, moving an existing account fails for all nine types.

The other 167 cases all pass on Spring, with the stock contract and with this one. On Alcor 43 of them fail, the same
ones with both contracts, mostly for the reason below.

On a network (19 December 2026): 21 elected producers on four nodes moved a running chain from K1 and BLS to post-quantum
accounts, block keys and finality through these actions; 42 of 42 checks with each build. See `eos-post-quantum-wallet/test/net.mjs`.

## Alcor: block times

This contract and the CDT assume EOS's blocks: one every 500 ms, counted from 2000. Alcor makes one every 200 ms, counted
from 2025. So on Alcor everything here that turns blocks into time is wrong (pay, name auctions, REX and vote weights among
them), with or without post-quantum keys. The post-quantum parts do not depend on it. Before using this contract on Alcor,
the CDT's `block_timestamp` and the contract's `blocks_per_day` must follow the chain, or the changes must be ported to the
system contract Alcor runs.
