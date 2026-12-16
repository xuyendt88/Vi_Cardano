const noopObj = new Proxy(
  {},
  {
    get(_t, prop) {
      if (prop === 'len') return () => 0;
      if (prop === 'to_bytes') return () => new Uint8Array();
      if (prop === 'to_hex') return () => '';
      if (prop === 'to_bech32') return () => '';
      if (prop === 'to_str') return () => '0';
      if (prop === 'network_id') return () => 0;
      if (
        prop === 'certs' ||
        prop === 'withdrawals' ||
        prop === 'outputs' ||
        prop === 'vkeys' ||
        prop === 'auxiliary_data' ||
        prop === 'auxiliary_data_hash' ||
        prop === 'mint' ||
        prop === 'collateral' ||
        prop === 'collateral_return' ||
        prop === 'total_collateral' ||
        prop === 'reference_inputs' ||
        prop === 'required_signers' ||
        prop === 'script_data_hash' ||
        prop === 'voting_procedures' ||
        prop === 'voting_proposals' ||
        prop === 'donation' ||
        prop === 'current_treasury_value' ||
        prop === 'network_id' ||
        prop === 'validity_start_interval_bignum' ||
        prop === 'multiasset' ||
        prop === 'native_scripts' ||
        prop === 'plutus_scripts' ||
        prop === 'plutus_data' ||
        prop === 'redeemers' ||
        prop === 'bootstraps'
      ) {
        return () => null;
      }
      return () => noopObj;
    },
  }
);

function makeCls(extra = {}) {
  return new Proxy(function () {}, {
    get(_t, prop) {
      if (prop in extra) return extra[prop];
      return () => noopObj;
    },
    construct() {
      return noopObj;
    },
  });
}

export const MetadataJsonSchema = { BasicConversions: 0 };
export const CoinSelectionStrategyCIP2 = {
  LargestFirst: 0,
  LargestFirstMultiAsset: 2,
};
export const NetworkIdKind = { Testnet: 0, Mainnet: 1 };
export const DRepKind = {
  KeyHash: 0,
  ScriptHash: 1,
  AlwaysAbstain: 2,
  AlwaysNoConfidence: 3,
};
export const NetworkId = makeCls({
  mainnet: () => noopObj,
  testnet: () => noopObj,
});

export const NetworkInfo = makeCls({
  mainnet: () => noopObj,
  testnet: () => noopObj,
  testnet_preprod: () => noopObj,
});
export const Credential = makeCls();
export const BaseAddress = makeCls();
export const EnterpriseAddress = makeCls();
export const RewardAddress = makeCls();
export const Address = makeCls();
export const Ed25519KeyHash = makeCls();
export const Bip32PrivateKey = makeCls();
export const Bip32PublicKey = makeCls();
export const PrivateKey = makeCls();
export const PublicKey = makeCls();
export const BigNum = makeCls();
export const LinearFee = makeCls();
export const TransactionBuilderConfigBuilder = makeCls();
export const TransactionBuilder = makeCls();
export const TransactionUnspentOutputs = makeCls();
export const TransactionUnspentOutput = makeCls();
export const TransactionInput = makeCls();
export const TransactionOutput = makeCls();
export const Value = makeCls();
export const MultiAsset = makeCls();
export const Assets = makeCls();
export const ScriptHash = makeCls();
export const AssetName = makeCls();
export const Certificates = makeCls();
export const Certificate = makeCls();
export const Withdrawals = makeCls();
export const RewardAddressWasm = makeCls();
export const AuxiliaryData = makeCls();
export const GeneralTransactionMetadata = makeCls();
export const TransactionWitnessSet = makeCls();
export const Transaction = makeCls();
export const Vkeywitnesses = makeCls();
export const StakeRegistration = makeCls();
export const StakeDeregistration = makeCls();
export const StakeDelegation = makeCls();
export const DRep = makeCls();
export const VoteDelegation = makeCls();

export function encode_json_str_to_metadatum() {
  return noopObj;
}
export function hash_transaction() {
  return noopObj;
}
export function make_vkey_witness() {
  return noopObj;
}

const cls = {
  MetadataJsonSchema,
  CoinSelectionStrategyCIP2,
  NetworkIdKind,
  NetworkId,
  NetworkInfo,
  Credential,
  BaseAddress,
  EnterpriseAddress,
  RewardAddress,
  Address,
  Ed25519KeyHash,
  Bip32PrivateKey,
  Bip32PublicKey,
  PrivateKey,
  PublicKey,
  BigNum,
  LinearFee,
  TransactionBuilderConfigBuilder,
  TransactionBuilder,
  TransactionUnspentOutputs,
  TransactionUnspentOutput,
  TransactionInput,
  TransactionOutput,
  Value,
  MultiAsset,
  Assets,
  ScriptHash,
  AssetName,
  Certificates,
  Certificate,
  Withdrawals,
  AuxiliaryData,
  GeneralTransactionMetadata,
  TransactionWitnessSet,
  Transaction,
  Vkeywitnesses,
  StakeRegistration,
  StakeDeregistration,
  StakeDelegation,
  DRep,
  DRepKind,
  VoteDelegation,
  encode_json_str_to_metadatum,
  hash_transaction,
  make_vkey_witness,
};

export default cls;

export const CertificateKind = {
  StakeRegistration: 0,
  StakeDeregistration: 1,
  StakeDelegation: 2,
  PoolRegistration: 3,
  PoolRetirement: 4,
  GenesisKeyDelegation: 5,
  MoveInstantaneousRewardsCert: 6,
  CommitteeHotAuth: 7,
  CommitteeColdResign: 8,
  DRepDeregistration: 11,
  DRepRegistration: 12,
  DRepUpdate: 13,
  StakeAndVoteDelegation: 10,
  StakeRegistrationAndDelegation: 7,
  StakeVoteRegistrationAndDelegation: 10,
  VoteDelegation: 9,
  VoteRegistrationAndDelegation: 8,
};

export const TransactionHash = makeCls();