#pragma once

#include <eosio/crypto.hpp>
#include <eosio/producer_schedule.hpp>

#include <string>

namespace eosiosystem {

   // Post-quantum keys: which ones the chain accepts, and where. Every function here fails the transaction when the key
   // cannot be used. This matters most for keys that end up in what `onblock` proposes: nodes refuse a whole producer
   // schedule or finalizer policy over one key they do not accept, and then `onblock` fails for everybody.

   // Fails unless the protocol feature of this key type is active
   void check_pq_key_type_active( eosio::pq_key_type type );

   // Fails unless PQ_FINALIZER_KEYS is active
   void check_pq_finalizer_keys_active();

   // Signatures of a block are several KB each with post-quantum keys, and nobody is billed for them. Two allow a producer
   // to combine two algorithms.
   static constexpr uint32_t max_pq_block_signing_keys = 2;

   // Fails if a key in the authority cannot sign blocks: a post-quantum key whose protocol feature, or
   // PQ_BLOCK_SIGNING_KEYS, is not active; SLH-DSA, whose signatures take longer to make than a block lasts; and key
   // types that are for accounts only. Also fails if it has more post-quantum keys than max_pq_block_signing_keys.
   void check_block_signing_keys( const eosio::block_signing_authority& authority );

   // Whether every key in the authority is post-quantum
   bool has_only_pq_keys( const eosio::block_signing_authority& authority );

   // Whether DISABLE_CLASSIC_KEYS_STAGE_2 is active: nodes refuse a producer schedule with a key that is not post-quantum
   bool are_classic_keys_disabled();

   // Fails if a producer's node cannot sign its peer-to-peer messages with the key: a post-quantum key whose protocol
   // feature is not active; SLH-DSA, which would hold the node up for seconds each time; WebAuthn; and key types that are
   // for accounts only.
   void check_peer_key( const eosio::public_key& key );

   // Name of a post-quantum key type, for messages
   std::string to_string( eosio::pq_key_type type );

} // namespace eosiosystem
