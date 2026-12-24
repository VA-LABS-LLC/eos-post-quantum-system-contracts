#include <eosio.system/pq_keys.hpp>

#include <eosio/check.hpp>
#include <eosio/privileged.hpp>

#include <algorithm>
#include <array>
#include <string_view>

namespace eosiosystem {

   namespace {
      // Feature digests of Spring's builtin protocol features for post-quantum keys. They are the same on every chain
      // that keeps the default activation restrictions.
      constexpr std::string_view PQ_KEYS               = "7fed0dab89f29a4aa20b0447aa154a0636cc990bc5dfc08bda2bab13b04a2688";
      constexpr std::string_view PQ_FNDSA_PRESTANDARD  = "b85c8619c13edc487463b8e1a53dd8d3c01492856b60366ebb1c7a48dfc46ce5";
      constexpr std::string_view PQ_BLOCK_SIGNING_KEYS = "a2fd0dafeaa787f0f23187f70d7c9e55f20924a01e62f4d2652c543061bb99e8";
      constexpr std::string_view PQ_FINALIZER_KEYS     = "33a89744ed372785e4a4dae1b6fd70c796512bd1837e71bb87264652d68f8b34";
      constexpr std::string_view PQ_MLDSA44            = "4c7c8f4d0a416db271d57cf019cc69cba375d490f4c4cd94635a13dd040c4236";
      constexpr std::string_view PQ_MLDSA87            = "a7dbe261e27f7dcca0adf7b824eb8c9fd1b448907043e18ec680aa06ab7705f1";
      constexpr std::string_view PQ_CANDIDATES         = "ac20d4e2e56b903c309f441cc7ff929fbffcc375de98bd0c336a6ea02542b1ac";
      constexpr std::string_view DISABLE_CLASSIC_KEYS_STAGE_2 = "44971e0b6c1c269a9211c1875ffd8c6ade2ec87c3680aa6337c769aeb51a16e6";

      constexpr uint8_t hex_digit( char c ) { return c <= '9' ? c - '0' : c - 'a' + 10; }

      bool is_active( std::string_view feature_digest ) {
         std::array<uint8_t, 32> bytes{};
         for( size_t i = 0; i < bytes.size(); ++i )
            bytes[i] = hex_digit( feature_digest[2*i] ) << 4 | hex_digit( feature_digest[2*i + 1] );
         return eosio::is_feature_activated( eosio::checksum256( bytes ) );
      }

      std::string_view feature_of( eosio::pq_key_type type ) {
         switch( type ) {
            case eosio::pq_key_type::mldsa65:
            case eosio::pq_key_type::slhdsa128s: return PQ_KEYS;
            case eosio::pq_key_type::fndsa512:
            case eosio::pq_key_type::fndsa1024:  return PQ_FNDSA_PRESTANDARD;
            case eosio::pq_key_type::mldsa44:    return PQ_MLDSA44;
            case eosio::pq_key_type::mldsa87:    return PQ_MLDSA87;
            case eosio::pq_key_type::mayo1:
            case eosio::pq_key_type::mayo2:      return PQ_CANDIDATES;
         }
         return PQ_CANDIDATES; // the feature that is activated last
      }
   }

   std::string to_string( eosio::pq_key_type type ) {
      constexpr const char* names[eosio::pq_key_type_count] = {
         "ML-DSA-65", "SLH-DSA-SHA2-128s", "FN-DSA-512", "FN-DSA-1024", "ML-DSA-44", "ML-DSA-87", "MAYO-1", "MAYO-2" };
      return names[static_cast<size_t>(type)];
   }

   void check_pq_key_type_active( eosio::pq_key_type type ) {
      if( !is_active( feature_of(type) ) )
         eosio::check( false, "the protocol feature for " + to_string(type) + " keys is not activated" );
   }

   void check_pq_finalizer_keys_active() {
      eosio::check( is_active( PQ_FINALIZER_KEYS ), "the protocol feature PQ_FINALIZER_KEYS is not activated" );
   }

   void check_block_signing_keys( const eosio::block_signing_authority& authority ) {
      std::visit( []( const auto& auth ) {
         uint32_t num_pq_keys = 0;
         for( const auto& k : auth.keys ) {
            const auto type = eosio::get_pq_key_type( k.key );
            if( !type ) {
               eosio::check( k.key.index() <= 2, "this key type cannot sign blocks" ); // K1, R1, WebAuthn
               continue;
            }
            eosio::check( *type != eosio::pq_key_type::slhdsa128s,
                          "SLH-DSA-SHA2-128s keys cannot sign blocks: one signature takes longer to make than a block lasts" );
            eosio::check( is_active( PQ_BLOCK_SIGNING_KEYS ), "the protocol feature PQ_BLOCK_SIGNING_KEYS is not activated" );
            check_pq_key_type_active( *type );
            eosio::check( ++num_pq_keys <= max_pq_block_signing_keys, "too many post-quantum keys: every block carries a signature of each" );
         }
      }, authority );
   }

   bool has_only_pq_keys( const eosio::block_signing_authority& authority ) {
      return std::visit( []( const auto& auth ) {
         return std::all_of( auth.keys.begin(), auth.keys.end(), []( const auto& k ) { return eosio::get_pq_key_type( k.key ).has_value(); } );
      }, authority );
   }

   bool are_classic_keys_disabled() {
      return is_active( DISABLE_CLASSIC_KEYS_STAGE_2 );
   }

   void check_peer_key( const eosio::public_key& key ) {
      if( key.index() < 2 ) return; // K1, R1
      const auto type = eosio::get_pq_key_type( key );
      eosio::check( type.has_value(), "only K1, R1 and post-quantum keys are allowed in regpeerkey action" );
      eosio::check( *type != eosio::pq_key_type::slhdsa128s, "SLH-DSA-SHA2-128s keys are too slow for peer-to-peer messages" );
      check_pq_key_type_active( *type );
   }

} // namespace eosiosystem
