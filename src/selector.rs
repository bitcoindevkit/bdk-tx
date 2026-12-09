use bdk_coin_select::{
    float::Ordf64, metrics::LowestFee, BnbMetric, CoinSelector, Drain, NoBnbSolution, Replace,
    SelectError, Target, TargetFee, TargetOutputs,
};
use bitcoin::{policy::MAX_STANDARD_TX_WEIGHT, Amount, FeeRate, ScriptBuf, Transaction, Weight};
use miniscript::bitcoin;

use crate::{
    DefiniteDescriptor, FeeRateExt, Input, InputCandidates, InputGroup, Output, ScriptSource,
    Selection,
};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt::{self, Debug};

/// A coin selector
#[derive(Debug, Clone)]
pub struct Selector<'c> {
    candidates: &'c InputCandidates,
    target_outputs: Vec<Output>,
    change_policy: bdk_coin_select::ChangePolicy,
    change_script: ScriptSource,
    /// Dust relay feerate [`LowestFee`] uses to judge change as dust.
    dust_relay_feerate: bdk_coin_select::FeeRate,
    /// Change decided by [`Selector::run_lowest_fee_bnb`].
    ///
    /// Cleared whenever the selection may change, so it never applies to a different selection.
    drain: Option<Drain>,
    /// Dust threshold or `change_min_value`, whichever is larger. [`LowestFee`] enforces it.
    min_change_value: u64,
    inner: bdk_coin_select::CoinSelector<'c>,
}

/// Parameters for creating tx.
///
/// TODO: Create a builder interface on this that does checks. I.e.
/// * Error if recipient is dust.
/// * Error on multi OP_RETURN outputs.
/// * Error on anything that does not satisfy mempool policy.
///   If the caller wants to create non-mempool-policy conforming txs, they can just fill in the
///   fields directly.
#[derive(Debug)]
pub struct SelectorParams {
    /// Target feerate.
    ///
    /// The actual feerate of the resulting transaction may be higher due to RBF requirements or
    /// rounding.
    pub target_feerate: FeeRate,

    /// Outputs that must be included.
    pub target_outputs: Vec<Output>,

    /// Source of the change output script.
    ///
    /// The satisfaction weight (cost of spending the change output in the future) is derived from
    /// this. For descriptors it is computed automatically; for raw scripts it must be provided.
    pub change_script: ChangeScript,

    /// Dust relay feerate used to calculate the dust threshold for change outputs.
    ///
    /// If `None`, defaults to 3 sat/vB (the Bitcoin Core default for `-dustrelayfee`).
    pub change_dust_relay_feerate: Option<FeeRate>,

    /// Minimum change value.
    ///
    /// A change value below this is forgone as fee. `None` means only the dust threshold applies.
    pub change_min_value: Option<Amount>,

    /// Long-term feerate for waste optimization when deciding whether to include change.
    ///
    /// `None` means no waste optimization - just enforce `change_min_value` (if specified) and the
    /// dust threshold.
    ///
    /// Ignored by [`Selector::run_lowest_fee_bnb`], which decides change with its own
    /// `long_term_feerate`. Applies to every other selection through the change policy.
    pub change_longterm_feerate: Option<FeeRate>,

    /// Params for replacing tx(s).
    pub replace: Option<RbfParams>,

    /// Maximum allowed weight of the transaction.
    ///
    /// Defaults to the standard relay limit ([`MAX_STANDARD_TX_WEIGHT`], 400,000 WU).
    pub max_weight: Weight,
}

/// Source of the change output script and its spending cost.
///
/// For a [`DefiniteDescriptor`], the satisfaction weight is derived automatically. For a raw
/// script (e.g. silent payments), the caller provides it.
#[derive(Debug)]
pub enum ChangeScript {
    /// A raw script pubkey.
    Script {
        /// The output script.
        script: ScriptBuf,
        /// The weight of the witness/scriptSig data needed to spend this script in a future
        /// transaction.
        ///
        /// This is the same value as
        /// [`Plan::satisfaction_weight`](miniscript::plan::Plan::satisfaction_weight) and is used
        /// by coin selection to estimate the cost of spending the change output.
        ///
        /// Always used by [`Selector::run_lowest_fee_bnb`]. Elsewhere it is only used for waste,
        /// so it can be `Weight::ZERO` if [`SelectorParams::change_longterm_feerate`] is `None`.
        satisfaction_weight: Weight,
    },
    /// A definite descriptor from which the script and satisfaction weight are both derived.
    Descriptor {
        /// The descriptor.
        descriptor: Box<DefiniteDescriptor>,
        /// Assets available for satisfying the descriptor.
        ///
        /// If provided, the satisfaction weight is computed via [`Plan`](miniscript::plan::Plan)
        /// for a tighter estimate. If `None`, falls back to
        /// [`max_weight_to_satisfy`](DefiniteDescriptor::max_weight_to_satisfy).
        satisfaction_assets: Option<miniscript::plan::Assets>,
    },
}

impl ChangeScript {
    /// Create from a [`DefiniteDescriptor`].
    ///
    /// The satisfaction weight is derived via
    /// [`max_weight_to_satisfy`](DefiniteDescriptor::max_weight_to_satisfy).
    pub fn from_descriptor(descriptor: DefiniteDescriptor) -> Self {
        Self::Descriptor {
            descriptor: Box::new(descriptor),
            satisfaction_assets: None,
        }
    }

    /// Create from a [`DefiniteDescriptor`] with known assets.
    ///
    /// The satisfaction weight is derived via [`Plan`](miniscript::plan::Plan) for a tighter
    /// estimate based on the provided assets.
    pub fn from_descriptor_with_assets(
        descriptor: DefiniteDescriptor,
        assets: miniscript::plan::Assets,
    ) -> Self {
        Self::Descriptor {
            descriptor: Box::new(descriptor),
            satisfaction_assets: Some(assets),
        }
    }

    /// Create from a raw script.
    pub fn from_script(script: ScriptBuf, satisfaction_weight: Weight) -> Self {
        Self::Script {
            script,
            satisfaction_weight,
        }
    }

    /// Convert to a [`ScriptSource`], discarding the satisfaction weight.
    pub fn source(&self) -> ScriptSource {
        match self {
            ChangeScript::Script { script, .. } => ScriptSource::Script(script.clone()),
            ChangeScript::Descriptor { descriptor, .. } => {
                ScriptSource::Descriptor(descriptor.clone())
            }
        }
    }

    fn satisfaction_weight(&self) -> Result<Weight, SelectorError> {
        match &self {
            ChangeScript::Script {
                satisfaction_weight,
                ..
            } => Ok(*satisfaction_weight),
            ChangeScript::Descriptor {
                descriptor,
                satisfaction_assets,
            } => match satisfaction_assets {
                Some(assets) => descriptor
                    .clone()
                    .plan(assets)
                    .map(|p| Weight::from_wu_usize(p.satisfaction_weight()))
                    .map_err(|_| SelectorError::InsufficientAssets),
                None => descriptor
                    .max_weight_to_satisfy()
                    .map_err(SelectorError::Miniscript),
            },
        }
    }
}

/// Rbf original tx stats.
#[derive(Debug, Clone, Copy)]
pub struct OriginalTxStats {
    /// Total weight of the original tx.
    pub weight: Weight,
    /// Total fee amount of the original tx.
    pub fee: Amount,
}

impl From<(Weight, Amount)> for OriginalTxStats {
    fn from((weight, fee): (Weight, Amount)) -> Self {
        Self { weight, fee }
    }
}

impl From<(&Transaction, Amount)> for OriginalTxStats {
    fn from((tx, fee): (&Transaction, Amount)) -> Self {
        let weight = tx.weight();
        Self { weight, fee }
    }
}

/// Rbf params.
#[derive(Debug, Clone)]
pub struct RbfParams {
    /// Original txs that are to be replaced.
    pub original_txs: Vec<OriginalTxStats>,
    /// Sum of fees from evicted descendants.
    pub descendant_fee: Amount,
    /// Incremental relay feerate.
    pub incremental_relay_feerate: FeeRate,
}

impl OriginalTxStats {
    /// Return the [`FeeRate`] of the original tx.
    pub fn feerate(&self) -> FeeRate {
        self.fee / self.weight
    }
}

impl RbfParams {
    /// Construct RBF parameters.
    pub fn new<I>(tx_to_replace: I, descendant_fee: Amount) -> Self
    where
        I: IntoIterator,
        I::Item: Into<OriginalTxStats>,
    {
        Self {
            original_txs: tx_to_replace.into_iter().map(Into::into).collect(),
            descendant_fee,
            incremental_relay_feerate: FeeRate::from_sat_per_vb(1).expect("valid fee rate"),
        }
    }

    /// To coin select `Replace` params.
    pub fn to_cs_replace(&self) -> Replace {
        Replace {
            fee: self
                .original_txs
                .iter()
                .map(|otx| otx.fee.to_sat())
                .sum::<u64>()
                + self.descendant_fee.to_sat(),
            incremental_relay_feerate: self.incremental_relay_feerate.into_cs_feerate(),
        }
    }

    /// Max feerate of all the original txs.
    ///
    /// The replacement tx must have a feerate larger than this value.
    pub fn max_feerate(&self) -> FeeRate {
        self.original_txs
            .iter()
            .map(|otx| otx.feerate())
            .max()
            .unwrap_or(FeeRate::ZERO)
    }
}

impl SelectorParams {
    /// Construct params from the required fields.
    pub fn new(
        target_feerate: FeeRate,
        target_outputs: Vec<Output>,
        change_script: ChangeScript,
    ) -> Self {
        Self {
            target_feerate,
            target_outputs,
            change_script,
            change_min_value: None,
            change_longterm_feerate: None,
            replace: None,
            change_dust_relay_feerate: None,
            max_weight: Weight::from_wu(u64::from(MAX_STANDARD_TX_WEIGHT)),
        }
    }

    /// To coin select target.
    pub fn to_cs_target(&self) -> Target {
        let feerate_lb = self
            .replace
            .as_ref()
            .map_or(FeeRate::ZERO, |r| r.max_feerate());
        Target {
            fee: TargetFee {
                rate: self.target_feerate.max(feerate_lb).into_cs_feerate(),
                replace: self.replace.as_ref().map(|r| r.to_cs_replace()),
                ..TargetFee::ZERO
            },
            outputs: TargetOutputs::fund_outputs(
                self.target_outputs
                    .iter()
                    .map(|o| (o.txout().weight().to_wu(), o.value.to_sat())),
            ),
            max_weight: Some(self.max_weight.to_wu()),
        }
    }

    /// Compute the [`bdk_coin_select::ChangePolicy`] from the current params.
    ///
    /// # Errors
    ///
    /// Returns [`SelectorError::InsufficientAssets`] if the provided assets cannot satisfy the
    /// change descriptor.
    ///
    /// Returns [`SelectorError::Miniscript`] if the change descriptor is inherently unsatisfiable.
    pub fn to_cs_change_policy(&self) -> Result<bdk_coin_select::ChangePolicy, SelectorError> {
        let change_script = self.change_script.source().script();

        let min_value = self.min_change_value(&change_script);

        let change_weights = bdk_coin_select::DrainWeights {
            output_weight: {
                let temp_txout = bitcoin::TxOut {
                    value: Amount::ZERO,
                    script_pubkey: change_script,
                };
                temp_txout.weight().to_wu()
            },
            // This code assumes that the change spend transaction is segwit.
            spend_weight: bitcoin::TxIn::default().segwit_weight().to_wu()
                + self.change_script.satisfaction_weight()?.to_wu(),
            n_outputs: 1,
        };

        Ok(
            if let Some(longterm_feerate) = self.change_longterm_feerate {
                bdk_coin_select::ChangePolicy::min_value_and_waste(
                    change_weights,
                    min_value,
                    self.target_feerate.into_cs_feerate(),
                    longterm_feerate.into_cs_feerate(),
                )
            } else {
                bdk_coin_select::ChangePolicy::min_value(change_weights, min_value)
            },
        )
    }

    /// Smallest change value worth creating: the dust threshold or `change_min_value`, whichever
    /// is larger. Excludes any waste-based threshold.
    fn min_change_value(&self, change_script: &ScriptBuf) -> u64 {
        let min_non_dust = self.change_dust_relay_feerate.map_or_else(
            || change_script.minimal_non_dust(),
            |r| change_script.minimal_non_dust_custom(r),
        );
        min_non_dust
            .max(self.change_min_value.unwrap_or(Amount::ZERO))
            .to_sat()
    }
}

/// Error when the selection is impossible with the input candidates
#[derive(Debug)]
pub struct CannotMeetTarget;

impl fmt::Display for CannotMeetTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "meeting the target is not possible with the input candidates"
        )
    }
}

#[cfg(feature = "std")]
impl std::error::Error for CannotMeetTarget {}

/// Selector error
#[derive(Debug)]
pub enum SelectorError {
    /// Miniscript error (e.g. the change descriptor is inherently unsatisfiable).
    Miniscript(miniscript::Error),
    /// Meeting the target is not possible with the input candidates.
    CannotMeetTarget(CannotMeetTarget),
    /// The provided assets cannot satisfy the change descriptor.
    InsufficientAssets,
    /// Input candidates have absolute timelocks of mixed units (some height-based, others
    /// time-based).
    ///
    /// Such a set is unbuildable since `nLockTime` is a single field on a transaction.
    /// Filter the [`InputCandidates`] down to a single-unit subset before constructing the
    /// [`Selector`].
    LockTypeMismatch,
    /// The selection exceeds the maximum allowed transaction weight.
    MaxWeightExceeded,
}

impl fmt::Display for SelectorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Miniscript(err) => write!(f, "{err}"),
            Self::CannotMeetTarget(err) => write!(f, "{err}"),
            Self::InsufficientAssets => {
                write!(f, "provided assets cannot satisfy the change descriptor")
            }
            Self::LockTypeMismatch => {
                write!(f, "input candidates have absolute timelocks of mixed units")
            }
            Self::MaxWeightExceeded => write!(
                f,
                "selection exceeds the maximum allowed transaction weight"
            ),
        }
    }
}

impl From<SelectError> for SelectorError {
    fn from(e: SelectError) -> Self {
        match e {
            SelectError::InsufficientFunds(_) => Self::CannotMeetTarget(CannotMeetTarget),
            SelectError::MaxWeightExceeded => Self::MaxWeightExceeded,
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for SelectorError {}

impl<'c> Selector<'c> {
    /// Create new input selector.
    ///
    /// # Errors
    ///
    /// - If we are unable to create a change policy from the `params`.
    /// - If the target is unreachable given the total input value.
    pub fn new(
        candidates: &'c InputCandidates,
        params: SelectorParams,
    ) -> Result<Self, SelectorError> {
        let target = params.to_cs_target();
        let change_policy = params.to_cs_change_policy()?;

        let change_script = params.change_script.source();
        let min_change_value = params.min_change_value(&change_script.script());

        let dust_relay_feerate = params
            .change_dust_relay_feerate
            .unwrap_or(FeeRate::DUST)
            .into_cs_feerate();

        let target_outputs = params.target_outputs;

        if target.value() > candidates.groups().map(|grp| grp.value().to_sat()).sum() {
            return Err(SelectorError::CannotMeetTarget(CannotMeetTarget));
        }

        // Verify that all inputs agree on absolute timelock unit (height vs time).
        // Downstream stages (create_psbt, apply_anti_fee_sniping) rely on this invariant.
        let mut unit: Option<bitcoin::absolute::LockTime> = None;
        for lt in candidates.inputs().filter_map(Input::absolute_timelock) {
            match unit {
                Some(existing_unit) => {
                    if !existing_unit.is_same_unit(lt) {
                        return Err(SelectorError::LockTypeMismatch);
                    }
                }
                None => unit = Some(lt),
            }
        }

        let mut inner =
            bdk_coin_select::CoinSelector::new(candidates.coin_select_candidates(), target);
        if candidates.must_select().is_some() {
            inner.select_next();
        }
        Ok(Self {
            candidates,
            target_outputs,
            change_policy,
            change_script,
            dust_relay_feerate,
            drain: None,
            min_change_value,
            inner,
        })
    }

    /// Get the inner coin selector.
    pub fn inner(&self) -> &bdk_coin_select::CoinSelector<'c> {
        &self.inner
    }

    /// Get a mutable reference to the inner coin selector.
    ///
    /// Discards any change decided by a previous search, since the selection may be modified.
    pub fn inner_mut(&mut self) -> &mut bdk_coin_select::CoinSelector<'c> {
        self.drain = None;
        &mut self.inner
    }

    /// Coin selection target.
    pub fn target(&self) -> Target {
        self.inner.target()
    }

    /// Coin selection change policy.
    pub fn cs_change_policy(&self) -> bdk_coin_select::ChangePolicy {
        self.change_policy
    }

    /// Select with the provided `algorithm`.
    pub fn select_with_algorithm<F, E>(&mut self, mut algorithm: F) -> Result<(), E>
    where
        F: FnMut(&mut Selector) -> Result<(), E>,
    {
        algorithm(self)
    }

    /// Select all.
    pub fn select_all(&mut self) {
        self.drain = None;
        self.inner.select_all();
    }

    /// Select in order until target is met.
    ///
    /// # Errors
    ///
    /// - [`SelectorError::CannotMeetTarget`] if the candidates can't cover the target value.
    /// - [`SelectorError::MaxWeightExceeded`] if the selection exceeds
    ///   [`SelectorParams::max_weight`] even without change.
    pub fn select_until_target_met(&mut self) -> Result<(), SelectorError> {
        self.drain = None;
        self.inner.select_until_target_met()?;
        Ok(())
    }

    /// Whether we added the change output to the selection.
    ///
    /// Return `None` if target is not met yet.
    pub fn has_change(&self) -> Option<bool> {
        if !self.inner.is_funded() {
            return None;
        }
        Some(self.effective_drain().is_some())
    }

    /// The change for the current selection.
    ///
    /// Uses the change decided by the last metric-driven search if it is still valid, otherwise
    /// falls back to the change policy.
    fn effective_drain(&self) -> Drain {
        self.drain
            .unwrap_or_else(|| self.inner.drain(self.change_policy))
    }

    /// Estimated weight of the transaction.
    pub fn weight(&self) -> Weight {
        Weight::from_wu(self.inner.weight(self.effective_drain().weights))
    }

    /// Maximum allowed transaction weight, if any.
    pub fn max_weight(&self) -> Option<Weight> {
        self.inner.target().max_weight.map(Weight::from_wu)
    }

    /// Run branch and bound with [`LowestFee`], keeping the change decision it makes.
    ///
    /// `long_term_feerate` decides the change, not [`SelectorParams::change_longterm_feerate`].
    /// Selections that fit [`SelectorParams::max_weight`] only by dropping worthwhile change are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`NoBnbSolution::MaxWeightExceeded`] if every selection that meets the target either
    /// exceeds [`SelectorParams::max_weight`] or only fits it by dropping change worth keeping.
    pub fn run_lowest_fee_bnb(
        &mut self,
        long_term_feerate: FeeRate,
        max_rounds: usize,
    ) -> Result<(), NoBnbSolution> {
        let metric = NoCappedBurn(LowestFee {
            long_term_feerate: long_term_feerate.into_cs_feerate(),
            dust_relay_feerate: self.dust_relay_feerate,
            drain_weights: self.change_policy.drain_weights,
            min_change_value: self.min_change_value,
        });

        let (_, drain) = self.inner.run_bnb(metric, max_rounds)?;
        self.drain = Some(drain);
        Ok(())
    }

    /// Try get final selection.
    ///
    /// # Errors
    ///
    /// - [`SelectorError::CannotMeetTarget`] if the target is not met yet.
    /// - [`SelectorError::MaxWeightExceeded`] if the estimated transaction weight exceeds [`SelectorParams::max_weight`].
    pub fn try_finalize(&self) -> Result<Selection, SelectorError> {
        if !self.inner.is_funded() {
            return Err(SelectorError::CannotMeetTarget(CannotMeetTarget));
        }

        let drain = self.effective_drain();
        if !self.inner.is_within_max_weight(drain.weights) {
            return Err(SelectorError::MaxWeightExceeded);
        }

        let to_apply = self.candidates.groups().collect::<Vec<_>>();
        let inputs = self
            .inner
            .apply_selection(&to_apply)
            .copied()
            .flat_map(InputGroup::inputs)
            .cloned()
            .collect();
        let mut outputs = self.target_outputs.clone();
        if drain.is_some() {
            outputs.push(Output::from((
                self.change_script.clone(),
                Amount::from_sat(drain.value),
            )));
        }

        Ok(Selection::new(inputs, outputs))
    }
}

/// [`LowestFee`] that rejects a selection when its change only fits `max_weight` by being dropped.
///
/// `LowestFee` drops change that would exceed `max_weight` and pays it as fee. Rejecting those
/// selections while scoring lets branch and bound keep searching instead of returning one.
/// Scores are either `LowestFee`'s or `None`, so `LowestFee::bound` stays a valid lower bound.
#[derive(Clone, Copy)]
struct NoCappedBurn(LowestFee);

impl BnbMetric for NoCappedBurn {
    fn score(&mut self, cs: &CoinSelector<'_>) -> Option<Ordf64> {
        let score = self.0.score(cs)?;
        // Only the cap can be the reason for no change if the change output doesn't fit it.
        if self.0.drain(cs).is_none() && !cs.is_within_max_weight(self.0.drain_weights) {
            let uncapped = cs.with_target(Target {
                max_weight: None,
                ..cs.target()
            });
            if self.0.drain(&uncapped).is_some() {
                return None;
            }
        }
        Some(score)
    }

    fn bound(&mut self, cs: &CoinSelector<'_>) -> Option<Ordf64> {
        self.0.bound(cs)
    }

    fn drain(&mut self, cs: &CoinSelector<'_>) -> Drain {
        self.0.drain(cs)
    }

    fn requires_ordering_by_descending_value_pwu(&self) -> bool {
        self.0.requires_ordering_by_descending_value_pwu()
    }
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use crate::*;
    use bitcoin::{
        absolute, key::Secp256k1, secp256k1::SecretKey, transaction, Amount, FeeRate, PrivateKey,
        ScriptBuf, Transaction, TxIn, TxOut, Weight,
    };
    use miniscript::{plan::Assets, DescriptorPublicKey};
    use std::{string::ToString, vec::Vec};

    fn setup_cltv_input(cltv: absolute::LockTime) -> anyhow::Result<Input> {
        let secp = Secp256k1::new();
        let secret_key = SecretKey::from_slice(&[1_u8; 32])?;
        let public_key = PrivateKey::new(secret_key, bitcoin::Network::Regtest).public_key(&secp);
        let desc_str = format!("wsh(and_v(v:pk({public_key}),after({cltv})))");
        let desc_pk: DescriptorPublicKey = public_key.to_string().parse()?;
        let (desc, _) = Descriptor::parse_descriptor(&secp, &desc_str)?;
        let plan = desc
            .at_derivation_index(0)?
            .plan(&Assets::new().add(desc_pk).after(cltv))
            .expect("locktime asset must satisfy descriptor");
        let prev_tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                script_pubkey: desc.at_derivation_index(0)?.script_pubkey(),
                value: Amount::ONE_BTC,
            }],
        };
        Ok(Input::from_prev_tx(plan, prev_tx, 0, None)?)
    }

    /// Params paying `amount` to `spk` at 2 sat/vB, with change back to `spk`.
    fn setup_params(spk: &ScriptBuf, amount: Amount) -> SelectorParams {
        SelectorParams::new(
            FeeRate::from_sat_per_vb_u32(2),
            vec![Output::with_script(spk.clone(), amount)],
            ChangeScript::from_script(spk.clone(), Weight::ZERO),
        )
    }

    /// A P2WPKH input worth `value`. Inputs of different values have different outpoints.
    fn setup_input(value: Amount) -> anyhow::Result<Input> {
        let secp = Secp256k1::new();
        let secret_key = SecretKey::from_slice(&[1_u8; 32])?;
        let public_key = PrivateKey::new(secret_key, bitcoin::Network::Regtest).public_key(&secp);
        let desc_pk: DescriptorPublicKey = public_key.to_string().parse()?;
        let (desc, _) = Descriptor::parse_descriptor(&secp, &format!("wpkh({public_key})"))?;
        let desc = desc.at_derivation_index(0)?;
        let plan = desc
            .clone()
            .plan(&Assets::new().add(desc_pk))
            .expect("key must satisfy descriptor");
        let prev_tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                script_pubkey: desc.script_pubkey(),
                value,
            }],
        };
        Ok(Input::from_prev_tx(plan, prev_tx, 0, None)?)
    }

    #[test]
    fn test_selector_rejects_mixed_absolute_locktime_units() -> anyhow::Result<()> {
        let height_locked_input = setup_cltv_input(absolute::LockTime::from_consensus(10_000))?;
        let time_locked_input = setup_cltv_input(absolute::LockTime::from_consensus(500_000_001))?;
        let candidates = InputCandidates::new([], [height_locked_input, time_locked_input]);
        let params = SelectorParams::new(
            FeeRate::ZERO,
            vec![],
            ChangeScript::from_script(ScriptBuf::new(), Weight::ZERO),
        );
        assert!(matches!(
            Selector::new(&candidates, params),
            Err(SelectorError::LockTypeMismatch)
        ));
        Ok(())
    }

    #[test]
    fn lowest_fee_bnb_errors_instead_of_burning_change() -> anyhow::Result<()> {
        let input = setup_cltv_input(absolute::LockTime::from_consensus(10_000))?;
        let spk = input.prev_txout().script_pubkey.clone();
        let candidates = InputCandidates::new([], [input]);

        // Weight of the transaction with no change.
        let without_change = {
            let mut selector =
                Selector::new(&candidates, setup_params(&spk, Amount::from_sat(10_000)))?;
            selector.select_all();
            selector.inner().weight(bdk_coin_select::DrainWeights::NONE)
        };

        // The changeless transaction fits, but the change output does not. Dropping change here
        // would pay almost the whole 1 BTC input as fee.
        let mut params = setup_params(&spk, Amount::from_sat(10_000));
        params.max_weight = Weight::from_wu(without_change);

        let err = candidates
            .into_selection(
                selection_algorithm_lowest_fee_bnb(FeeRate::from_sat_per_vb_u32(1), 100_000),
                params,
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                IntoSelectionError::SelectionAlgorithm(
                    bdk_coin_select::NoBnbSolution::MaxWeightExceeded
                )
            ),
            "expected MaxWeightExceeded, got {err:?}"
        );
        Ok(())
    }

    #[test]
    fn lowest_fee_bnb_keeps_change_that_fits_max_weight() -> anyhow::Result<()> {
        let input = setup_cltv_input(absolute::LockTime::from_consensus(10_000))?;
        let spk = input.prev_txout().script_pubkey.clone();
        let candidates = InputCandidates::new([], [input]);

        // Cap exactly at the weight with change.
        let with_change = {
            let mut selector =
                Selector::new(&candidates, setup_params(&spk, Amount::from_sat(10_000)))?;
            selector.select_all();
            selector
                .inner()
                .weight(selector.cs_change_policy().drain_weights)
        };
        let mut params = setup_params(&spk, Amount::from_sat(10_000));
        params.max_weight = Weight::from_wu(with_change);

        let selection = candidates.into_selection(
            selection_algorithm_lowest_fee_bnb(FeeRate::from_sat_per_vb_u32(1), 100_000),
            params,
        )?;
        assert_eq!(selection.outputs().len(), 2, "change must be kept");
        Ok(())
    }

    #[test]
    fn into_selection_errors_when_max_weight_exceeded() -> anyhow::Result<()> {
        let input = setup_cltv_input(absolute::LockTime::from_consensus(10_000))?;
        let recipient_spk = input.prev_txout().script_pubkey.clone();
        let candidates = InputCandidates::new([], [input]);

        let mut params = SelectorParams::new(
            FeeRate::from_sat_per_vb_u32(2),
            vec![Output::with_script(recipient_spk, Amount::from_sat(10_000))],
            ChangeScript::from_script(ScriptBuf::new(), Weight::ZERO),
        );
        params.max_weight = Weight::from_wu(100);

        let err = candidates
            .into_selection(|selector| selector.select_until_target_met(), params)
            .unwrap_err();

        assert!(
            matches!(
                err,
                IntoSelectionError::SelectionAlgorithm(SelectorError::MaxWeightExceeded)
            ),
            "expected MaxWeightExceeded, got {err:?}"
        );

        Ok(())
    }

    #[test]
    fn max_weight_is_none_when_target_has_no_cap() -> anyhow::Result<()> {
        let input = setup_cltv_input(absolute::LockTime::from_consensus(10_000))?;
        let spk = input.prev_txout().script_pubkey.clone();
        let candidates = InputCandidates::new([], [input]);
        let params = setup_params(&spk, Amount::from_sat(10_000));
        let mut selector = Selector::new(&candidates, params)?;

        let mut target = selector.target();
        target.max_weight = None;
        let uncapped = selector.inner().with_target(target);
        *selector.inner_mut() = uncapped;

        assert_eq!(selector.max_weight(), None);
        selector.select_all();
        assert!(selector.try_finalize().is_ok());
        Ok(())
    }

    #[test]
    fn try_finalize_checks_weight_with_change() -> anyhow::Result<()> {
        let input = setup_cltv_input(absolute::LockTime::from_consensus(10_000))?;
        let spk = input.prev_txout().script_pubkey.clone();
        let candidates = InputCandidates::new([], [input]);

        // The changeless transaction fits, but the change output does not.
        let without_change = {
            let mut selector =
                Selector::new(&candidates, setup_params(&spk, Amount::from_sat(10_000)))?;
            selector.select_all();
            selector.inner().weight(bdk_coin_select::DrainWeights::NONE)
        };
        let mut params = setup_params(&spk, Amount::from_sat(10_000));
        params.max_weight = Weight::from_wu(without_change);

        let mut selector = Selector::new(&candidates, params)?;
        selector.select_until_target_met()?;
        assert!(matches!(
            selector.try_finalize(),
            Err(SelectorError::MaxWeightExceeded)
        ));
        Ok(())
    }

    #[test]
    fn lowest_fee_bnb_drops_change_below_change_min_value() -> anyhow::Result<()> {
        let input = setup_cltv_input(absolute::LockTime::from_consensus(10_000))?;
        let spk = input.prev_txout().script_pubkey.clone();
        let candidates = InputCandidates::new([], [input]);

        // About 19,000 sats of change, below `change_min_value`.
        let mut params = setup_params(&spk, Amount::ONE_BTC - Amount::from_sat(20_000));
        params.change_min_value = Some(Amount::from_sat(50_000));

        let selection = candidates.into_selection(
            selection_algorithm_lowest_fee_bnb(FeeRate::from_sat_per_vb_u32(1), 100_000),
            params,
        )?;
        assert_eq!(
            selection.outputs().len(),
            1,
            "change below change_min_value must be dropped"
        );
        Ok(())
    }

    #[test]
    fn input_group_weight_counts_legacy_empty_witness() -> anyhow::Result<()> {
        let secp = Secp256k1::new();
        let secret_key = SecretKey::from_slice(&[1_u8; 32])?;
        let public_key = PrivateKey::new(secret_key, bitcoin::Network::Regtest).public_key(&secp);
        let desc_pk: DescriptorPublicKey = public_key.to_string().parse()?;

        // Weight of a single-input group, minus the input's satisfaction weight.
        let base_weight = |desc_str: &str| -> anyhow::Result<u64> {
            let (desc, _) = Descriptor::parse_descriptor(&secp, desc_str)?;
            let desc = desc.at_derivation_index(0)?;
            let plan = desc
                .clone()
                .plan(&Assets::new().add(desc_pk.clone()))
                .expect("key must satisfy descriptor");
            let prev_tx = Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn::default()],
                output: vec![TxOut {
                    script_pubkey: desc.script_pubkey(),
                    value: Amount::ONE_BTC,
                }],
            };
            let input = Input::from_prev_tx(plan, prev_tx, 0, None)?;
            let satisfaction_weight = input.satisfaction_weight();
            let candidates = InputCandidates::new([], [input]);
            let group = candidates.groups().next().expect("one group");
            Ok(group.weight() - satisfaction_weight)
        };

        // A legacy input's empty witness adds 1 WU in a segwit transaction.
        assert_eq!(
            base_weight(&format!("pkh({public_key})"))?,
            base_weight(&format!("wpkh({public_key})"))? + 1
        );
        Ok(())
    }

    #[test]
    fn lowest_fee_bnb_keeps_change_equal_to_change_min_value() -> anyhow::Result<()> {
        let input = setup_cltv_input(absolute::LockTime::from_consensus(10_000))?;
        let spk = input.prev_txout().script_pubkey.clone();
        let candidates = InputCandidates::new([], [input]);
        let algorithm =
            || selection_algorithm_lowest_fee_bnb(FeeRate::from_sat_per_vb_u32(1), 100_000);

        // The change value with no minimum.
        let change = candidates
            .clone()
            .into_selection(algorithm(), setup_params(&spk, Amount::from_sat(10_000)))?
            .outputs()[1]
            .value;

        // A minimum equal to the change keeps it: only change below the minimum is forgone.
        let mut params = setup_params(&spk, Amount::from_sat(10_000));
        params.change_min_value = Some(change);
        let selection = candidates.into_selection(algorithm(), params)?;
        assert_eq!(
            selection.outputs().len(),
            2,
            "change equal to change_min_value must be kept"
        );
        Ok(())
    }

    #[test]
    fn try_finalize_reports_unfunded_before_max_weight() -> anyhow::Result<()> {
        let input = setup_cltv_input(absolute::LockTime::from_consensus(10_000))?;
        let spk = input.prev_txout().script_pubkey.clone();
        let candidates = InputCandidates::new([], [input]);

        // The output leaves 10 sats for fees, which can't pay 2 sat/vB, and the cap is too small
        // for any transaction. Not meeting the target is the reason to report.
        let mut params = setup_params(&spk, Amount::ONE_BTC - Amount::from_sat(10));
        params.max_weight = Weight::from_wu(100);

        let mut selector = Selector::new(&candidates, params)?;
        selector.select_all();
        assert!(matches!(
            selector.try_finalize(),
            Err(SelectorError::CannotMeetTarget(_))
        ));
        Ok(())
    }

    fn capped_selector_with_excess<'a>(
        candidates: &'a InputCandidates,
        spk: &ScriptBuf,
        excess: u64,
        change_longterm_feerate: Option<FeeRate>,
    ) -> anyhow::Result<Selector<'a>> {
        let mut selector = Selector::new(candidates, setup_params(spk, Amount::from_sat(10_000)))?;
        selector.select_all();
        let full_excess = selector.inner().excess(bdk_coin_select::Drain::NONE) as u64;
        let weight = selector.inner().weight(bdk_coin_select::DrainWeights::NONE);

        let mut params = setup_params(spk, Amount::from_sat(10_000 + full_excess - excess));
        params.change_longterm_feerate = change_longterm_feerate;
        params.max_weight = Weight::from_wu(weight);
        Ok(Selector::new(candidates, params)?)
    }

    #[test]
    fn lowest_fee_bnb_allows_changeless_when_change_is_not_worth_it() -> anyhow::Result<()> {
        let input = setup_cltv_input(absolute::LockTime::from_consensus(10_000))?;
        let spk = input.prev_txout().script_pubkey.clone();
        let candidates = InputCandidates::new([], [input]);

        // 2,000 sats of excess is above the dust limit, but at 100 sat/vB the change costs more to
        // spend than it recovers, so LowestFee goes changeless on its own. The cap is not the
        // reason, so this must not be `MaxWeightExceeded`.
        let mut selector = capped_selector_with_excess(&candidates, &spk, 2_000, None)?;
        selector.run_lowest_fee_bnb(FeeRate::from_sat_per_vb_u32(100), 100_000)?;
        assert_eq!(selector.has_change(), Some(false));
        Ok(())
    }

    #[test]
    fn lowest_fee_bnb_errors_when_cap_drops_change_it_would_keep() -> anyhow::Result<()> {
        let input = setup_cltv_input(absolute::LockTime::from_consensus(10_000))?;
        let spk = input.prev_txout().script_pubkey.clone();
        let candidates = InputCandidates::new([], [input]);

        // At a 1 sat/vB long-term feerate LowestFee would keep 3,000 sats of change, and only the
        // cap drops it. `change_longterm_feerate` is set high so the change policy alone would not
        // add change, which must not hide the error.
        let mut selector = capped_selector_with_excess(
            &candidates,
            &spk,
            3_000,
            Some(FeeRate::from_sat_per_vb_u32(100)),
        )?;
        let err = selector
            .run_lowest_fee_bnb(FeeRate::from_sat_per_vb_u32(1), 100_000)
            .unwrap_err();
        assert_eq!(err, bdk_coin_select::NoBnbSolution::MaxWeightExceeded);
        // Like `CoinSelector::run_bnb`, an error leaves the selection untouched.
        assert!(selector.inner().selected_indices().is_empty());
        Ok(())
    }

    #[test]
    fn lowest_fee_bnb_combines_inputs_to_reach_change_min_value() -> anyhow::Result<()> {
        let inputs = [30_000, 40_000, 55_000]
            .into_iter()
            .map(|sats| setup_input(Amount::from_sat(sats)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let spk = inputs[0].prev_txout().script_pubkey.clone();
        let candidates = InputCandidates::new([], inputs);
        let select = |change_min_value| {
            let mut params = setup_params(&spk, Amount::from_sat(10_000));
            params.change_min_value = change_min_value;
            candidates.clone().into_selection(
                selection_algorithm_lowest_fee_bnb(FeeRate::from_sat_per_vb_u32(1), 100_000),
                params,
            )
        };

        // With no minimum, a single input with change is cheapest.
        let selection = select(None)?;
        assert_eq!(selection.inputs().len(), 1);
        assert_eq!(selection.outputs().len(), 2);

        // No single input leaves 50,000 sats of change, so alone it would pay its whole excess as
        // fee. Two inputs keep change above the minimum for a few hundred sats of fee.
        let selection = select(Some(Amount::from_sat(50_000)))?;
        assert_eq!(selection.inputs().len(), 2, "must combine two inputs");
        assert_eq!(selection.outputs().len(), 2, "change must be kept");
        assert!(
            selection.outputs()[1].value >= Amount::from_sat(50_000),
            "change must be at least change_min_value"
        );
        Ok(())
    }

    /// A P2TR key-spend input worth `value`. Lighter than [`setup_input`]'s P2WPKH input.
    fn setup_tr_input(value: Amount) -> anyhow::Result<Input> {
        let secp = Secp256k1::new();
        let secret_key = SecretKey::from_slice(&[1_u8; 32])?;
        let public_key = PrivateKey::new(secret_key, bitcoin::Network::Regtest).public_key(&secp);
        let x_only = public_key.inner.x_only_public_key().0;
        let desc_pk: DescriptorPublicKey = x_only.to_string().parse()?;
        let (desc, _) = Descriptor::parse_descriptor(&secp, &format!("tr({x_only})"))?;
        let desc = desc.at_derivation_index(0)?;
        let plan = desc
            .clone()
            .plan(&Assets::new().add(desc_pk))
            .expect("key must satisfy descriptor");
        let prev_tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![TxOut {
                script_pubkey: desc.script_pubkey(),
                value,
            }],
        };
        Ok(Input::from_prev_tx(plan, prev_tx, 0, None)?)
    }

    #[test]
    fn lowest_fee_bnb_skips_selection_that_fits_cap_only_by_burning_change() -> anyhow::Result<()> {
        let amount = Amount::from_sat(10_000);
        let spk = setup_tr_input(Amount::ZERO)?
            .prev_txout()
            .script_pubkey
            .clone();

        // The value an input needs to pay `amount` on its own and leave `excess`.
        let value_for_excess = |input: Input, excess: u64| -> anyhow::Result<Amount> {
            let value = input.prev_txout().value;
            let candidates = InputCandidates::new([], [input]);
            let mut selector = Selector::new(&candidates, setup_params(&spk, amount))?;
            selector.select_all();
            let probe_excess = selector.inner().excess(bdk_coin_select::Drain::NONE) as u64;
            Ok(value - Amount::from_sat(probe_excess) + Amount::from_sat(excess))
        };

        // A (P2TR) is lighter than B (P2WPKH). With change, A's tx exceeds the cap, so A only
        // fits by burning 430 sats that LowestFee would keep as change (the keep threshold is
        // about 416). B's 410 sats are below that threshold, so spending B burns nothing worth
        // keeping.
        let a = setup_tr_input(value_for_excess(setup_tr_input(Amount::ONE_BTC)?, 430)?)?;
        let b = setup_input(value_for_excess(setup_input(Amount::ONE_BTC)?, 410)?)?;

        // Cap at the changeless tx spending B alone.
        let cap = {
            let candidates = InputCandidates::new([], [b.clone()]);
            let mut selector = Selector::new(&candidates, setup_params(&spk, amount))?;
            selector.select_all();
            selector.inner().weight(bdk_coin_select::DrainWeights::NONE)
        };
        let mut params = setup_params(&spk, amount);
        params.max_weight = Weight::from_wu(cap);

        let selection = InputCandidates::new([], [a, b.clone()]).into_selection(
            selection_algorithm_lowest_fee_bnb(FeeRate::from_sat_per_vb_u32(1), 100_000),
            params,
        )?;
        assert_eq!(selection.inputs().len(), 1);
        assert_eq!(selection.inputs()[0].prev_outpoint(), b.prev_outpoint());
        Ok(())
    }
}
