// Post-quantum keys (Spring protocol features PQ_KEYS and later) on a chain that runs this system contract.
//
// updateauth is declared with its arguments by value, so the contract reads the whole authority before the chain
// changes the account. A contract built with a CDT that knows three key types refuses every other one, and existing
// accounts cannot move to post-quantum keys.
//
// Producer and finalizer keys end in a schedule or policy that onblock proposes. Nodes refuse one that holds a key they
// do not accept, so these tests also check that such a key is refused when it is registered, and that onblock keeps
// updating the schedule whatever is registered.

#include "eosio.system_tester.hpp"

#include <fc/crypto/elliptic_pq.hpp>

#include <eosio/chain/finalizer_policy.hpp>
#include <eosio/testing/bls_utils.hpp>

#include <boost/mpl/list.hpp>
#include <boost/test/unit_test.hpp>

using namespace eosio_system;
namespace pq = fc::crypto::pq;

namespace {

using all_pq_shims = boost::mpl::list<pq::mldsa65_private_key, pq::slhdsa128s_private_key, pq::fndsa512_private_key,
                                      pq::fndsa1024_private_key, pq::mldsa44_private_key, pq::mldsa87_private_key,
                                      pq::mayo1_private_key, pq::mayo2_private_key>;

struct pq_keys_tester : eosio_system_tester {
   using eosio_system_tester::eosio_system_tester;

   action updateauth_act( name acct, name perm, name parent, const authority& auth ) {
      return action( {{acct, config::owner_name}},
                     eosio::chain::updateauth{.account = acct, .permission = perm, .parent = parent, .auth = auth} );
   }

   transaction_trace_ptr push( vector<action> acts, const vector<private_key_type>& keys ) {
      signed_transaction trx;
      trx.actions = std::move(acts);
      set_transaction_headers(trx);
      for( const auto& k : keys ) trx.sign( k, control->get_chain_id() );
      return push_transaction( trx, fc::time_point::maximum(), DEFAULT_BILLED_CPU_TIME_US );
   }
};

using bpf = builtin_protocol_feature_t;

const std::vector<bpf> pq_features{ bpf::pq_keys, bpf::pq_fndsa_prestandard, bpf::pq_fndsa_verify, bpf::pq_block_signing_keys,
                                    bpf::pq_finalizer_keys, bpf::pq_mldsa44, bpf::pq_mldsa87, bpf::pq_candidates,
                                    bpf::disable_classic_keys_stage_1, bpf::disable_classic_keys_stage_2 };

// 21 elected producers
struct pq_producers_tester : pq_keys_tester {
   std::vector<name> producers;

   explicit pq_producers_tester( uint32_t n = 21, setup_policy policy = setup_policy::full )
   : pq_keys_tester( eosio_system_tester::setup_level::full, policy ) { elect(n); }

   // a chain, still under legacy consensus, with every protocol feature but the post-quantum ones
   struct without_pq {};
   explicit pq_producers_tester( without_pq )
   : pq_keys_tester( eosio_system_tester::setup_level::none, setup_policy::preactivate_feature_and_new_bios ) {
      std::vector<bpf> classical;
      for( const auto& f : builtin_protocol_feature_codenames )
         if( std::find(pq_features.begin(), pq_features.end(), f.first) == pq_features.end() && f.first != bpf::preactivate_feature )
            classical.push_back(f.first);
      std::sort( classical.begin(), classical.end() );
      preactivate_builtin_protocol_features( classical );
      produce_block();
      set_bios_contract();
      basic_setup();
      create_core_token();
      deploy_contract();
      remaining_setup();
      elect(21);
   }

   void elect( uint32_t n ) {
      producers = active_and_vote_producers(n);
      signed_transaction trx;
      for( const auto& p : producers )
         trx.actions.push_back( get_action( config::system_account_name, "buyrambytes"_n, {{config::system_account_name, config::active_name}},
                                            mvo()("payer", "eosio")("receiver", p)("bytes", 20000) ) );
      set_transaction_headers(trx);
      trx.sign( get_private_key( config::system_account_name, "active" ), control->get_chain_id() );
      push_transaction( trx, fc::time_point::maximum(), DEFAULT_BILLED_CPU_TIME_US );
      produce_block();
   }

   action_result regproducer_key( name p, const public_key_type& key ) {
      return push_action( p, "regproducer"_n, mvo()("producer", p)("producer_key", key)("url", "")("location", 0) );
   }

   action_result regproducer2_keys( name p, const std::vector<public_key_type>& keys, uint32_t threshold ) {
      fc::variants ks;
      for( const auto& k : keys ) ks.push_back( mvo()("key", k)("weight", 1) );
      return push_action( p, "regproducer2"_n, mvo()("producer", p)("url", "")("location", 0)
                             ("producer_authority", fc::variants{ "block_signing_authority_v0", mvo()("threshold", threshold)("keys", ks) }) );
   }

   // a new FN-DSA-512 block signing key, which the tester signs blocks with from then on
   action_result move_block_key( name p ) {
      const auto k = private_key_type::generate<pq::fndsa512_private_key>();
      block_signing_private_keys.emplace( k.get_public_key(), k );
      return regproducer_key( p, k.get_public_key() );
   }
   action_result switchpqblk() { return push_action( config::system_account_name, "switchpqblk"_n, mvo() ); }

   bool in_schedule( name p ) {
      const auto& s = control->active_producers().producers;
      return std::any_of( s.begin(), s.end(), [&]( const auto& a ) { return a.producer_name == p; } );
   }
   // a schedule change that onblock makes within a minute takes effect within two rounds
   void let_schedule_change() {
      require_onblock_works();
      produce_blocks( 2 * 21 * config::producer_repetitions );
   }

   action_result regpeerkey( name p, const public_key_type& key ) {
      return push_action( p, "regpeerkey"_n, mvo()("proposer_finalizer_name", p)("key", key) );
   }

   // onblock updates the producer schedule once a minute. If it fails, this time stops moving.
   void require_onblock_works() {
      const auto last = [&]{ return get_global_state()["last_producer_schedule_update"].as<block_timestamp_type>().slot; };
      const auto before = last();
      produce_blocks( 125 );
      BOOST_REQUIRE_GT( last(), before );
      BOOST_REQUIRE_LE( control->head().block()->timestamp.slot - last(), 125u );
   }
};

template<typename Shim, uint8_t Type>
struct finalizer_kind { using shim = Shim; static constexpr uint8_t type = Type; };
using fn512 = finalizer_kind<pq::fndsa512_private_key, 0>;
using finalizer_kinds = boost::mpl::list<fn512, finalizer_kind<pq::fndsa1024_private_key, 1>,
                                         finalizer_kind<pq::mldsa65_private_key, 2>, finalizer_kind<pq::mldsa44_private_key, 4>,
                                         finalizer_kind<pq::mldsa87_private_key, 5>, finalizer_kind<pq::mayo1_private_key, 6>,
                                         finalizer_kind<pq::mayo2_private_key, 7>>;

// Finalizers with real keys on this node, so that policies take effect and finality can be watched
struct pq_finalizers_tester : pq_producers_tester {
   struct fin_key {
      std::string             pub, pop;
      std::vector<char>       binary;
   };
   std::multimap<std::string, std::string> pq_by_bls;

   // still under legacy consensus; the node can be given BLS keys only once, so it gets all that a test may use
   explicit pq_finalizers_tester( uint32_t n = 21 )
   : pq_producers_tester( n, setup_policy::full_except_do_not_transition_to_savanna ) {
      auto seeds = producers;
      seeds.push_back( "newkeya"_n );
      set_node_finalizers( seeds );
   }
   explicit pq_finalizers_tester( without_pq w ) : pq_producers_tester( w ) {}

   static fin_key make_bls( name seed ) {
      auto [priv, pub, pop] = get_bls_key(seed);
      const auto& a = pub.affine_non_montgomery_le();
      return { pub.to_string(), pop.to_string(), { a.begin(), a.end() } };
   }

   void give_pq_keys_to_node() {
      control->set_node_finalizer_pq_keys( pq_by_bls );
   }

   action_result regfinkey( name fin, const fin_key& k ) {
      return push_action( fin, "regfinkey"_n, mvo()("finalizer_name", fin)("finalizer_key", k.pub)("proof_of_possession", k.pop) );
   }
   action_result actfinkey( name fin, const fin_key& k ) {
      return push_action( fin, "actfinkey"_n, mvo()("finalizer_name", fin)("finalizer_key", k.pub) );
   }
   action_result delfinkey( name fin, const fin_key& k ) {
      return push_action( fin, "delfinkey"_n, mvo()("finalizer_name", fin)("finalizer_key", k.pub) );
   }

   static signature_type prove( const private_key_type& key, name fin, const fin_key& k ) {
      std::vector<char> m;
      const auto append = [&]( const auto& v ) { const auto p = fc::raw::pack(v); m.insert( m.end(), p.begin(), p.end() ); };
      append( std::string("regfinpqkey") );
      append( config::system_account_name );
      append( fin );
      append( k.binary );
      return key.sign( fc::sha256::hash( m.data(), m.size() ) );
   }
   action_result regfinpqkey( name fin, const fin_key& k, const signature_type& proof ) {
      return push_action( fin, "regfinpqkey"_n, mvo()("finalizer_name", fin)("finalizer_key", k.pub)("proof_of_possession", proof) );
   }
   // proves, registers and gives the key to the node
   action_result bind( name fin, const fin_key& k, const private_key_type& key ) {
      const auto r = regfinpqkey( fin, k, prove( key, fin, k ) );
      if( r == success() ) pq_by_bls.emplace( k.pub, key.to_string({}) );
      return r;
   }

   // every producer registers a BLS key made from its name, and the chain switches to those finalizers
   void start_bls_finality() {
      for( const auto& p : producers ) BOOST_REQUIRE_EQUAL( success(), regfinkey( p, make_bls(p) ) );
      BOOST_REQUIRE_EQUAL( success(), push_action( config::system_account_name, "switchtosvnn"_n, mvo() ) );
      produce_blocks( 2 * 21 * config::producer_repetitions ); // two rounds for legacy finality
      BOOST_REQUIRE( control->head_finality_data().has_value() );
      BOOST_REQUIRE_EQUAL( 21u, control->head_active_finalizer_policy()->finalizers.size() );
      require_finality();
   }

   void require_finality() {
      const auto before = lib_block->block_num();
      produce_blocks( 20 );
      BOOST_REQUIRE_GE( lib_block->block_num(), before + 17 );
   }

   action_result switchpqfin() { return push_action( config::system_account_name, "switchpqfin"_n, mvo() ); }

   bool in_active_policy( const fin_key& k ) {
      const auto p = control->head_active_finalizer_policy();
      return std::any_of( p->finalizers.begin(), p->finalizers.end(), [&]( const auto& f ) { return f.public_key.to_string() == k.pub; } );
   }
};

// The memory a contract starts with. A string constant can be cut in two in the wasm file, where the linker or CDT
// begins a new data segment, but it is whole here.
std::vector<char> initial_memory( const std::vector<uint8_t>& wasm ) {
   size_t pos = 8; // after the magic number and the version
   const auto leb = [&]() {
      uint64_t v = 0;
      for( uint32_t shift = 0; ; shift += 7 ) {
         const uint8_t b = wasm.at(pos++);
         v |= uint64_t(b & 0x7f) << shift;
         if( !(b & 0x80) ) return v;
         BOOST_REQUIRE_LT( shift, 28u );
      }
   };
   std::vector<char> memory;
   while( pos < wasm.size() ) {
      const uint8_t id   = wasm.at(pos++);
      const size_t  size = leb();
      const size_t  end  = pos + size;
      BOOST_REQUIRE_LE( end, wasm.size() );
      if( id == 11 ) { // the data section
         for( auto n = leb(); n > 0; --n ) {
            BOOST_REQUIRE_EQUAL( 0u, leb() );             // memory index
            BOOST_REQUIRE_EQUAL( 0x41, wasm.at(pos++) );  // i32.const
            const size_t offset = leb();
            BOOST_REQUIRE_EQUAL( 0x0b, wasm.at(pos++) );  // end
            const size_t length = leb();
            BOOST_REQUIRE_LE( pos + length, end );
            BOOST_REQUIRE_LE( offset + length, 33u * 1024 * 1024 );
            if( memory.size() < offset + length ) memory.resize( offset + length );
            std::copy_n( wasm.begin() + pos, length, memory.begin() + offset );
            pos += length;
         }
      }
      pos = end;
   }
   return memory;
}

} // namespace

BOOST_AUTO_TEST_SUITE(eosio_pq_keys_tests)

// The digests compiled into the contract are those of the chain
BOOST_AUTO_TEST_CASE( feature_digests ) try {
   tester c( setup_policy::none );
   const auto& pfm = c.control->get_protocol_feature_manager();
   const auto memory = initial_memory( eosio::testing::contracts::system_wasm() );
   for( auto f : pq_features ) {
      const auto d = pfm.get_builtin_digest(f);
      BOOST_REQUIRE(d);
      BOOST_TEST_MESSAGE( builtin_protocol_feature_codename(f) << " " << d->str() );
      if( f == bpf::pq_fndsa_verify || f == bpf::disable_classic_keys_stage_1 ) continue; // the contract does not use them
      const auto hex = d->str();
      BOOST_CHECK_MESSAGE( std::search( memory.begin(), memory.end(), hex.begin(), hex.end() ) != memory.end(),
                           builtin_protocol_feature_codename(f) << " is not in the contract" );
   }
} FC_LOG_AND_RETHROW()

// An account made with K1 keys moves active and owner to a post-quantum key, then uses it.
BOOST_AUTO_TEST_CASE_TEMPLATE( existing_account_moves, Shim, all_pq_shims ) try {
   pq_keys_tester t;
   const name acct = "alice1111111"_n;
   t.transfer( config::system_account_name, acct, core_sym::from_string("1000.0000"), config::system_account_name );
   t.push( { t.get_action( config::system_account_name, "buyrambytes"_n, {{acct, config::active_name}},
                           mvo()("payer", acct)("receiver", acct)("bytes", 20000) ),
             t.get_action( config::system_account_name, "delegatebw"_n, {{acct, config::active_name}},
                           mvo()("from", acct)("receiver", acct)
                                ("stake_net_quantity", core_sym::from_string("300.0000"))
                                ("stake_cpu_quantity", core_sym::from_string("300.0000"))("transfer", 0) ) },
           { t.get_private_key( acct, "active" ) } );
   t.produce_block();

   const auto key = private_key_type::generate<Shim>();
   t.push( { t.updateauth_act( acct, config::active_name, config::owner_name, authority(key.get_public_key()) ),
             t.updateauth_act( acct, config::owner_name, name(), authority(key.get_public_key()) ) },
           { t.get_private_key( acct, "owner" ) } );
   t.produce_block();

   const auto send = t.get_action( "eosio.token"_n, "transfer"_n, {{acct, config::active_name}},
                                   mvo()("from", acct)("to", "bob111111111")
                                        ("quantity", core_sym::from_string("1.0000"))("memo", "") );
   t.push( { send }, { key } );
   t.produce_block();
   BOOST_REQUIRE_THROW( t.push( { send }, { t.get_private_key( acct, "active" ) } ), unsatisfied_authorization );
} FC_LOG_AND_RETHROW()

// A new account can be made with a post-quantum key: the contract does not read the keys of newaccount.
BOOST_AUTO_TEST_CASE_TEMPLATE( new_account, Shim, all_pq_shims ) try {
   pq_keys_tester t;
   const auto key = private_key_type::generate<Shim>();
   const authority auth( key.get_public_key() );
   const name creator = config::system_account_name;
   t.push( { action( {{creator, config::active_name}},
                     newaccount{.creator = creator, .name = "quantum11111"_n, .owner = auth, .active = auth} ),
             t.get_action( creator, "buyrambytes"_n, {{creator, config::active_name}},
                           mvo()("payer", creator)("receiver", "quantum11111")("bytes", 8000) ) },
           { t.get_private_key( creator, "active" ) } );
   t.produce_block();
} FC_LOG_AND_RETHROW()

// Elected producers register post-quantum keys, are put in the schedule by onblock, and sign blocks with them.
BOOST_AUTO_TEST_CASE( producers_sign_blocks ) try {
   pq_producers_tester t;
   std::map<name, private_key_type> keys;
   const std::vector<private_key_type> made{
      private_key_type::generate<pq::mldsa65_private_key>(), private_key_type::generate<pq::fndsa512_private_key>(),
      private_key_type::generate<pq::fndsa1024_private_key>(), private_key_type::generate<pq::mldsa44_private_key>(),
      private_key_type::generate<pq::mldsa87_private_key>(), private_key_type::generate<pq::mayo1_private_key>(),
      private_key_type::generate<pq::mayo2_private_key>() };
   for( size_t i = 0; i < made.size(); ++i ) {
      const auto p = t.producers.at(i);
      keys.emplace( p, made[i] );
      t.block_signing_private_keys.emplace( made[i].get_public_key(), made[i] );
      BOOST_REQUIRE_EQUAL( t.success(), t.regproducer_key( p, made[i].get_public_key() ) );
   }
   // one producer needs two keys of different families
   const auto both = t.producers.at(made.size());
   const std::vector<private_key_type> pair{ private_key_type::generate<pq::fndsa512_private_key>(), private_key_type::generate<pq::mldsa44_private_key>() };
   for( const auto& k : pair ) t.block_signing_private_keys.emplace( k.get_public_key(), k );
   BOOST_REQUIRE_EQUAL( t.success(), t.regproducer2_keys( both, { pair[0].get_public_key(), pair[1].get_public_key() }, 2 ) );

   t.require_onblock_works();
   t.produce_blocks( 2 * 21 * config::producer_repetitions );

   std::map<name, size_t> made_blocks;
   bool both_signed = false;
   for( int i = 0; i < 21 * config::producer_repetitions; ++i ) {
      const auto b = t.produce_block();
      const auto k = keys.find( b->producer );
      if( k != keys.end() ) {
         BOOST_REQUIRE_EQUAL( b->producer_signature.which(), k->second.get_public_key().which() );
         ++made_blocks[b->producer];
      }
      if( b->producer == both ) {
         both_signed = true;
         // the header holds the last signature, the block extension the others
         BOOST_REQUIRE_EQUAL( b->producer_signature.which(), pair[1].get_public_key().which() );
         BOOST_REQUIRE( b->contains_extension( additional_block_signatures_extension::extension_id() ) );
      }
   }
   BOOST_REQUIRE( both_signed );
   for( const auto& k : keys ) BOOST_REQUIRE_EQUAL( size_t(config::producer_repetitions), made_blocks[k.first] );
   t.require_onblock_works();
} FC_LOG_AND_RETHROW()

// SLH-DSA is refused as a block signing key, alone or in an authority, and as a peer key.
BOOST_AUTO_TEST_CASE( keys_refused_for_producers ) try {
   pq_producers_tester t;
   const auto p   = t.producers.front();
   const auto slh = private_key_type::generate<pq::slhdsa128s_private_key>().get_public_key();
   const auto fn  = private_key_type::generate<pq::fndsa512_private_key>().get_public_key();
   const auto why = t.wasm_assert_msg( "SLH-DSA-SHA2-128s keys cannot sign blocks: one signature takes longer to make than a block lasts" );
   BOOST_REQUIRE_EQUAL( why, t.regproducer_key( p, slh ) );
   BOOST_REQUIRE_EQUAL( why, t.regproducer2_keys( p, { fn, slh }, 1 ) );
   // at most two post-quantum keys; classical ones do not count
   const auto k1 = [&]( const char* role ) { return t.get_public_key( p, role ); };
   const std::vector<public_key_type> two{ fn, private_key_type::generate<pq::mldsa44_private_key>().get_public_key(), k1("active"), k1("owner") };
   auto three = two;
   three.push_back( private_key_type::generate<pq::mldsa65_private_key>().get_public_key() );
   BOOST_REQUIRE_EQUAL( t.success(), t.regproducer2_keys( p, two, 3 ) );
   BOOST_REQUIRE_EQUAL( t.wasm_assert_msg( "too many post-quantum keys: every block carries a signature of each" ), t.regproducer2_keys( p, three, 1 ) );
   BOOST_REQUIRE_EQUAL( t.success(), t.regproducer_key( p, k1("active") ) );

   BOOST_REQUIRE_EQUAL( t.wasm_assert_msg( "SLH-DSA-SHA2-128s keys are too slow for peer-to-peer messages" ), t.regpeerkey( p, slh ) );
   BOOST_REQUIRE_EQUAL( t.success(), t.regpeerkey( p, fn ) );
   t.require_onblock_works();
} FC_LOG_AND_RETHROW()

// A producer registers a peer key of each type, and nodes get it from the action they run for it.
BOOST_AUTO_TEST_CASE( peer_keys ) try {
   pq_producers_tester t;
   const std::vector<public_key_type> keys{
      private_key_type::generate<pq::mldsa65_private_key>().get_public_key(), private_key_type::generate<pq::fndsa512_private_key>().get_public_key(),
      private_key_type::generate<pq::fndsa1024_private_key>().get_public_key(), private_key_type::generate<pq::mldsa44_private_key>().get_public_key(),
      private_key_type::generate<pq::mldsa87_private_key>().get_public_key(), private_key_type::generate<pq::mayo1_private_key>().get_public_key(),
      private_key_type::generate<pq::mayo2_private_key>().get_public_key() };
   for( size_t i = 0; i < keys.size(); ++i )
      BOOST_REQUIRE_EQUAL( t.success(), t.regpeerkey( t.producers[i], keys[i] ) );
   const auto p = t.producers.front();
   BOOST_REQUIRE_EQUAL( t.success(), t.regpeerkey( p, keys[1] ) );
   BOOST_REQUIRE_EQUAL( t.success(), t.regpeerkey( p, keys[0] ) );
   t.produce_block();

   signed_transaction trx;
   trx.actions.emplace_back( std::vector<permission_level>{}, config::system_account_name, "getpeerkeys"_n, std::vector<char>{} );
   t.set_transaction_headers( trx );
   const auto trace = t.push_transaction( trx, fc::time_point::maximum(), t.DEFAULT_BILLED_CPU_TIME_US, false, transaction_metadata::trx_type::read_only );
   const auto rows  = fc::raw::unpack<eosio::chain::getpeerkeys_res_t>( trace->action_traces.at(0).return_value );
   size_t found = 0;
   for( const auto& row : rows )
      for( size_t i = 0; i < keys.size(); ++i )
         if( row.producer_name == t.producers[i] ) {
            ++found;
            BOOST_REQUIRE( row.peer_key && *row.peer_key == keys[i] );
         }
   BOOST_REQUIRE_EQUAL( keys.size(), found );
   BOOST_REQUIRE_EQUAL( t.success(), t.push_action( p, "delpeerkey"_n, mvo()("proposer_finalizer_name", p)("key", keys[0]) ) );
} FC_LOG_AND_RETHROW()

// Before the protocol features are active, the contract refuses the keys, so that no schedule or policy with them reaches
// the chain; each key works once its features are active.
BOOST_AUTO_TEST_CASE( features_not_active ) try {
   pq_finalizers_tester t{ pq_producers_tester::without_pq{} };
   const auto p    = t.producers.front();
   const auto ml65 = private_key_type::generate<pq::mldsa65_private_key>();
   const auto fn   = private_key_type::generate<pq::fndsa512_private_key>();
   const auto ml44 = private_key_type::generate<pq::mldsa44_private_key>();
   const auto bls  = t.make_bls(p);
   BOOST_REQUIRE_EQUAL( t.success(), t.regfinkey( p, bls ) );

   const auto no_block_keys = t.wasm_assert_msg( "the protocol feature PQ_BLOCK_SIGNING_KEYS is not activated" );
   const auto no_fin_keys   = t.wasm_assert_msg( "the protocol feature PQ_FINALIZER_KEYS is not activated" );
   const auto no_type       = [&]( const std::string& n ) { return t.wasm_assert_msg( "the protocol feature for " + n + " keys is not activated" ); };
   const auto activate      = [&]( bpf f ) { t.preactivate_builtin_protocol_features({f}); t.produce_block(); };

   for( const auto& k : { ml65, fn, ml44 } ) {
      BOOST_REQUIRE_EQUAL( no_block_keys, t.regproducer_key( p, k.get_public_key() ) );
      BOOST_REQUIRE_EQUAL( no_fin_keys, t.regfinpqkey( p, bls, t.prove( k, p, bls ) ) );
   }
   BOOST_REQUIRE_EQUAL( no_type("ML-DSA-65"), t.regpeerkey( p, ml65.get_public_key() ) );
   BOOST_REQUIRE_EQUAL( no_fin_keys, t.switchpqfin() );
   t.require_onblock_works();

   activate( bpf::pq_keys );
   BOOST_REQUIRE_EQUAL( no_block_keys, t.regproducer_key( p, ml65.get_public_key() ) );
   BOOST_REQUIRE_EQUAL( t.success(), t.regpeerkey( p, ml65.get_public_key() ) );
   BOOST_REQUIRE_EQUAL( no_type("FN-DSA-512"), t.regpeerkey( p, fn.get_public_key() ) );
   activate( bpf::pq_block_signing_keys );
   BOOST_REQUIRE_EQUAL( no_type("FN-DSA-512"), t.regproducer_key( p, fn.get_public_key() ) );
   BOOST_REQUIRE_EQUAL( no_type("ML-DSA-44"), t.regproducer2_keys( p, { ml65.get_public_key(), ml44.get_public_key() }, 1 ) );
   activate( bpf::pq_finalizer_keys );
   BOOST_REQUIRE_EQUAL( no_type("FN-DSA-512"), t.regfinpqkey( p, bls, t.prove( fn, p, bls ) ) );
   t.require_onblock_works();

   t.block_signing_private_keys.emplace( ml65.get_public_key(), ml65 );
   BOOST_REQUIRE_EQUAL( t.success(), t.regproducer_key( p, ml65.get_public_key() ) );
   t.require_onblock_works();

   activate( bpf::pq_fndsa_prestandard );
   t.block_signing_private_keys.emplace( fn.get_public_key(), fn );
   BOOST_REQUIRE_EQUAL( t.success(), t.regproducer_key( p, fn.get_public_key() ) );
   BOOST_REQUIRE_EQUAL( t.success(), t.regfinpqkey( p, bls, t.prove( fn, p, bls ) ) );
   t.require_onblock_works();
} FC_LOG_AND_RETHROW()

// 21 finalizers register post-quantum keys, the policy switches to them, and finality goes on.
BOOST_AUTO_TEST_CASE_TEMPLATE( finality_with_pq_keys, K, finalizer_kinds ) try {
   pq_finalizers_tester t;
   BOOST_REQUIRE_EQUAL( t.wasm_assert_msg( "switchtosvnn must be run before switchpqfin" ), t.switchpqfin() );
   t.start_bls_finality();

   for( size_t i = 0; i < t.producers.size(); ++i ) {
      if( i == 20 )
         BOOST_REQUIRE_EQUAL( t.wasm_assert_msg( "not enough top producers have post-quantum finalizer keys, has 20, require 21" ), t.switchpqfin() );
      const auto p = t.producers[i];
      BOOST_REQUIRE_EQUAL( t.success(), t.bind( p, t.make_bls(p), private_key_type::generate<typename K::shim>() ) );
   }
   t.give_pq_keys_to_node();
   t.require_onblock_works(); // registering keys changes nothing yet
   BOOST_REQUIRE( !t.control->head_active_finalizer_policy()->requires_pq() );

   BOOST_REQUIRE_EQUAL( t.success(), t.switchpqfin() );
   t.produce_blocks( 10 );
   const auto policy = t.control->head_active_finalizer_policy();
   BOOST_REQUIRE( policy->requires_pq() );
   BOOST_REQUIRE_EQUAL( 21u, policy->finalizers.size() );
   BOOST_REQUIRE_EQUAL( 15u, policy->threshold );
   for( const auto& k : policy->pq_keys ) BOOST_REQUIRE_EQUAL( int(K::type), int(k.type) );
   t.require_finality();
   BOOST_REQUIRE_EQUAL( t.wasm_assert_msg( "switchpqfin can be run only once" ), t.switchpqfin() );
   t.require_onblock_works();
   t.require_finality();
} FC_LOG_AND_RETHROW()

// What regfinpqkey refuses
BOOST_AUTO_TEST_CASE( bad_finalizer_registrations ) try {
   pq_finalizers_tester t;
   const auto a = t.producers[0], b = t.producers[1];
   const auto bls_a = t.make_bls(a), bls_b = t.make_bls(b), bls_x = t.make_bls("unknown"_n);
   BOOST_REQUIRE_EQUAL( t.success(), t.regfinkey( a, bls_a ) );
   BOOST_REQUIRE_EQUAL( t.success(), t.regfinkey( b, bls_b ) );
   const auto key = private_key_type::generate<pq::fndsa512_private_key>();

   // somebody else's authority
   BOOST_REQUIRE_EQUAL( t.error( "missing authority of " + a.to_string() ),
                        t.push_action( b, "regfinpqkey"_n, mvo()("finalizer_name", a)("finalizer_key", bls_a.pub)("proof_of_possession", t.prove( key, a, bls_a )) ) );
   // a finalizer key that is not registered, or is another finalizer's
   BOOST_REQUIRE_EQUAL( t.wasm_assert_msg( "finalizer key was not registered: " + bls_x.pub ), t.regfinpqkey( a, bls_x, t.prove( key, a, bls_x ) ) );
   BOOST_REQUIRE_EQUAL( t.wasm_assert_msg( "finalizer key was not registered by the finalizer: " + bls_b.pub ), t.regfinpqkey( a, bls_b, t.prove( key, a, bls_b ) ) );
   // a classical key, and a key too slow to vote
   BOOST_REQUIRE_EQUAL( t.wasm_assert_msg( "proof of possession is not a post-quantum signature" ),
                        t.regfinpqkey( a, bls_a, t.prove( t.get_private_key( a, "active" ), a, bls_a ) ) );
   BOOST_REQUIRE_EQUAL( t.wasm_assert_msg( "SLH-DSA-SHA2-128s is too slow for finalizer votes" ),
                        t.regfinpqkey( a, bls_a, t.prove( private_key_type::generate<pq::slhdsa128s_private_key>(), a, bls_a ) ) );
   // a proof made for another finalizer, as someone who copies b's proof would have, or for another finalizer key
   BOOST_REQUIRE_NE( t.success(), t.regfinpqkey( a, bls_a, t.prove( key, b, bls_a ) ) );
   BOOST_REQUIRE_NE( t.success(), t.regfinpqkey( a, bls_a, t.prove( key, a, bls_b ) ) );

   BOOST_REQUIRE_EQUAL( t.success(), t.regfinpqkey( a, bls_a, t.prove( key, a, bls_a ) ) );
   // one binding for good, both ways
   const auto other = private_key_type::generate<pq::fndsa512_private_key>();
   const auto bound = t.wasm_assert_msg( "finalizer key already has a post-quantum key, which cannot be changed; register a new finalizer key: " + bls_a.pub );
   BOOST_REQUIRE_EQUAL( bound, t.regfinpqkey( a, bls_a, t.prove( other, a, bls_a ) ) );
   BOOST_REQUIRE_EQUAL( t.wasm_assert_msg( "duplicate post-quantum finalizer key" ), t.regfinpqkey( b, bls_b, t.prove( key, b, bls_b ) ) );
   // and deleting the finalizer key does not undo it
   BOOST_REQUIRE_EQUAL( t.success(), t.delfinkey( a, bls_a ) );
   BOOST_REQUIRE_EQUAL( t.success(), t.regfinkey( a, bls_a ) );
   BOOST_REQUIRE_EQUAL( bound, t.regfinpqkey( a, bls_a, t.prove( other, a, bls_a ) ) );
   BOOST_REQUIRE_EQUAL( t.wasm_assert_msg( "duplicate post-quantum finalizer key" ), t.regfinpqkey( b, bls_b, t.prove( key, b, bls_b ) ) );
} FC_LOG_AND_RETHROW()

// After the switch: changing keys, deleting and registering again, and a producer without a post-quantum key.
BOOST_AUTO_TEST_CASE( key_changes_after_the_switch ) try {
   pq_finalizers_tester t( 22 );
   // every finalizer chooses its own algorithm
   auto new_key = [n = 0]() mutable {
      switch( n++ % 7 ) {
         case 0:  return private_key_type::generate<pq::fndsa512_private_key>();
         case 1:  return private_key_type::generate<pq::fndsa1024_private_key>();
         case 2:  return private_key_type::generate<pq::mldsa44_private_key>();
         case 3:  return private_key_type::generate<pq::mldsa65_private_key>();
         case 4:  return private_key_type::generate<pq::mldsa87_private_key>();
         case 5:  return private_key_type::generate<pq::mayo1_private_key>();
         default: return private_key_type::generate<pq::mayo2_private_key>();
      }
   };
   t.start_bls_finality();
   // all but the last have one; every producer has the same votes, so 21 of the first 21 are chosen
   for( size_t i = 0; i < 21; ++i )
      BOOST_REQUIRE_EQUAL( t.success(), t.bind( t.producers[i], t.make_bls(t.producers[i]), new_key() ) );
   t.give_pq_keys_to_node();
   BOOST_REQUIRE_EQUAL( t.success(), t.switchpqfin() );
   t.produce_blocks( 10 );
   BOOST_REQUIRE( t.control->head_active_finalizer_policy()->requires_pq() );
   t.require_finality();

   // a finalizer moves to a new pair of keys: not before the new BLS key has its post-quantum key
   const auto a      = t.producers[0];
   const auto old_a  = t.make_bls(a), new_a = t.make_bls("newkeya"_n);
   BOOST_REQUIRE_EQUAL( t.success(), t.regfinkey( a, new_a ) );
   BOOST_REQUIRE_EQUAL( t.wasm_assert_msg( "finalizer key has no post-quantum key, which switchpqfin made a requirement: " + new_a.pub ), t.actfinkey( a, new_a ) );
   BOOST_REQUIRE_EQUAL( t.success(), t.bind( a, new_a, new_key() ) );
   t.give_pq_keys_to_node();
   BOOST_REQUIRE_EQUAL( t.success(), t.actfinkey( a, new_a ) );
   t.produce_blocks( 10 );
   BOOST_REQUIRE( t.in_active_policy( new_a ) );
   BOOST_REQUIRE( !t.in_active_policy( old_a ) );
   t.require_finality();

   // a finalizer in the active policy deletes its only key and registers it again within the minute. It cannot come back
   // with another post-quantum key, which nodes would refuse in the next policy, and onblock goes on.
   const auto b     = t.producers[1];
   const auto bls_b = t.make_bls(b);
   BOOST_REQUIRE_EQUAL( t.success(), t.delfinkey( b, bls_b ) );
   BOOST_REQUIRE_EQUAL( t.success(), t.regfinkey( b, bls_b ) );
   BOOST_REQUIRE_NE( t.success(), t.bind( b, bls_b, new_key() ) );
   t.require_onblock_works();
   t.require_finality();
   BOOST_REQUIRE( t.in_active_policy( bls_b ) );

   // two finalizers leave: the producer without a post-quantum key does not take a place, and with fewer than 21
   // candidates the schedule and the policy stay as they are
   const auto c = t.producers[2], last = t.producers[21];
   BOOST_REQUIRE_EQUAL( t.success(), t.delfinkey( c, t.make_bls(c) ) );
   t.require_onblock_works();
   BOOST_REQUIRE( t.in_active_policy( t.make_bls(c) ) );
   BOOST_REQUIRE( !t.in_active_policy( t.make_bls(last) ) );
   // once it binds one, it does
   BOOST_REQUIRE_EQUAL( t.success(), t.bind( last, t.make_bls(last), new_key() ) );
   t.give_pq_keys_to_node();
   t.require_onblock_works();
   t.produce_blocks( 10 );
   BOOST_REQUIRE( !t.in_active_policy( t.make_bls(c) ) );
   BOOST_REQUIRE( t.in_active_policy( t.make_bls(last) ) );
   t.require_finality();
   t.require_onblock_works();
} FC_LOG_AND_RETHROW()

// switchpqblk: from then on producers with K1 block keys are passed over.
BOOST_AUTO_TEST_CASE( block_key_switch ) try {
   pq_producers_tester t( 22 );
   const auto last = t.producers[21];
   const auto few  = [&]( int n ) { return t.wasm_assert_msg( "not enough top producers have post-quantum block signing keys only, has " + std::to_string(n) + ", require 21" ); };
   BOOST_REQUIRE_EQUAL( few(0), t.switchpqblk() );
   for( size_t i = 0; i < 20; ++i ) BOOST_REQUIRE_EQUAL( t.success(), t.move_block_key( t.producers[i] ) );
   // a K1 key next to a post-quantum one does not count
   const auto mixed = private_key_type::generate<pq::mldsa44_private_key>();
   t.block_signing_private_keys.emplace( mixed.get_public_key(), mixed );
   BOOST_REQUIRE_EQUAL( t.success(), t.regproducer2_keys( t.producers[20], { t.get_public_key( t.producers[20], "active" ), mixed.get_public_key() }, 1 ) );
   BOOST_REQUIRE_EQUAL( few(20), t.switchpqblk() );
   BOOST_REQUIRE_EQUAL( t.error( "missing authority of eosio" ), t.push_action( last, "switchpqblk"_n, mvo() ) );
   BOOST_REQUIRE_EQUAL( t.success(), t.move_block_key( t.producers[20] ) );
   BOOST_REQUIRE_EQUAL( t.success(), t.switchpqblk() );
   t.produce_block();
   BOOST_REQUIRE_EQUAL( t.wasm_assert_msg( "switchpqblk can be run only once" ), t.switchpqblk() );
   t.let_schedule_change();
   BOOST_REQUIRE( !t.in_schedule( last ) );

   const auto k1 = t.wasm_assert_msg( "only post-quantum keys can sign blocks, which switchpqblk made a requirement" );
   BOOST_REQUIRE_EQUAL( k1, t.regproducer_key( last, t.get_public_key( last, "active" ) ) );
   BOOST_REQUIRE_EQUAL( k1, t.regproducer2_keys( t.producers[0], { t.get_public_key( t.producers[0], "active" ), mixed.get_public_key() }, 1 ) );

   // one leaves: the K1 producer does not take the place, and the schedule stays as it is until that producer has moved
   const auto gone = t.producers[2];
   BOOST_REQUIRE_EQUAL( t.success(), t.push_action( gone, "unregprod"_n, mvo()("producer", gone) ) );
   t.let_schedule_change();
   BOOST_REQUIRE( t.in_schedule( gone ) );
   BOOST_REQUIRE( !t.in_schedule( last ) );
   BOOST_REQUIRE_EQUAL( t.success(), t.move_block_key( last ) );
   t.let_schedule_change();
   BOOST_REQUIRE( !t.in_schedule( gone ) );
   BOOST_REQUIRE( t.in_schedule( last ) );
} FC_LOG_AND_RETHROW()

// DISABLE_CLASSIC_KEYS_STAGE_2 with this contract: refused until the producers have moved everything; afterwards K1 keys sign
// nothing and elections go on. switchpqblk is left out, so that a producer with a K1 block key could still be elected.
BOOST_AUTO_TEST_CASE( classic_keys_disabled ) try {
   pq_finalizers_tester t( 22 );
   t.start_bls_finality();
   const auto last = t.producers[21];
   // all 22 finalizers, and all but the last producer, have post-quantum keys
   for( const auto& p : t.producers ) {
      BOOST_REQUIRE_EQUAL( t.success(), t.bind( p, t.make_bls(p), private_key_type::generate<pq::fndsa512_private_key>() ) );
      if( p != last ) BOOST_REQUIRE_EQUAL( t.success(), t.move_block_key( p ) );
   }
   t.give_pq_keys_to_node();

   // eosio@active is the producers': 15 of 21
   const auto digest   = *t.control->get_protocol_feature_manager().get_builtin_digest( bpf::disable_classic_keys_stage_2 );
   const auto activate = [&]( const std::vector<private_key_type>& signers ) {
      t.push( { action( {{config::system_account_name, config::active_name}}, config::system_account_name, "activate"_n, fc::raw::pack(digest) ) }, signers );
   };
   authority by_producers;
   by_producers.threshold = 1;
   by_producers.accounts.push_back( { { config::system_account_name, config::eosio_code_name }, 1 } ); // for its inline actions
   by_producers.accounts.push_back( { { "eosio.prods"_n, config::active_name }, 1 } );
   t.push( { t.updateauth_act( config::system_account_name, config::active_name, config::owner_name, by_producers ) },
           { t.get_private_key( config::system_account_name, "active" ) } ); // one key for both permissions
   std::map<name, private_key_type> accounts;
   const auto move_account = [&]( name p ) {
      const auto k = private_key_type::generate<pq::mldsa44_private_key>();
      t.push( { t.updateauth_act( p, config::active_name, config::owner_name, authority( k.get_public_key() ) ) }, { t.get_private_key( p, "owner" ) } );
      accounts.emplace( p, k );
   };
   const auto signers = [&] {
      std::vector<private_key_type> r;
      for( size_t i = 0; i < 15; ++i ) {
         const auto p = t.producers[i];
         r.push_back( accounts.contains(p) ? accounts.at(p) : t.get_private_key( p, "active" ) );
      }
      return r;
   };
   const auto refused = [&]( const std::string& why ) {
      BOOST_REQUIRE_EXCEPTION( activate( signers() ), protocol_feature_exception,
                               [&]( const auto& e ) { return e.to_detail_string().find(why) != std::string::npos; } );
      t.produce_block();
   };

   t.push( { action( {{config::system_account_name, config::active_name}}, config::system_account_name, "activate"_n,
                     fc::raw::pack( *t.control->get_protocol_feature_manager().get_builtin_digest( bpf::disable_classic_keys_stage_1 ) ) ) }, signers() );
   t.produce_block();
   refused( "in the active schedule" );
   t.let_schedule_change();
   BOOST_REQUIRE( !t.in_schedule( last ) );
   refused( "finalizer policy names none" );
   t.push( { action( {{config::system_account_name, config::active_name}}, config::system_account_name, "switchpqfin"_n, bytes{} ) }, signers() );
   t.produce_blocks( 10 );
   BOOST_REQUIRE( t.control->head_active_finalizer_policy()->requires_pq() );
   for( size_t i = 0; i < 14; ++i ) move_account( t.producers[i] );
   refused( "nobody could act for the chain" );
   move_account( t.producers[14] );

   // a place in the schedule becomes free just before: without a rule in the contract, onblock would now propose the last
   // producer's K1 key, be refused, and fail from then on
   t.require_onblock_works();
   const auto gone = t.producers[20];
   BOOST_REQUIRE_EQUAL( t.success(), t.push_action( gone, "unregprod"_n, mvo()("producer", gone) ) );
   activate( signers() );
   t.produce_block();
   BOOST_REQUIRE( t.control->is_builtin_activated( bpf::disable_classic_keys_stage_2 ) );

   BOOST_REQUIRE_THROW( t.push( { action( {{last, config::active_name}}, config::system_account_name, "unregprod"_n, fc::raw::pack(last) ) },
                                { t.get_private_key( last, "active" ) } ), disabled_signature_type );
   t.let_schedule_change();
   BOOST_REQUIRE( t.in_schedule( gone ) );
   BOOST_REQUIRE( !t.in_schedule( last ) );
   t.require_finality();
   // the producers still run the chain
   t.push( { action( {{config::system_account_name, config::active_name}}, config::system_account_name, "setpriv"_n,
                     fc::raw::pack( std::make_pair( t.producers[0], uint8_t(1) ) ) ) }, signers() );
} FC_LOG_AND_RETHROW()

BOOST_AUTO_TEST_SUITE_END()
