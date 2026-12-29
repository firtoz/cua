// SPDX-License-Identifier: MIT

//! Readonly range proof for numeric controls; mutations use guarded native input.
use super::*;
use atspi::proxy::value::ValueProxy;

#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct NumericControl {
    pub minimum: f64,
    pub maximum: f64,
    pub proof: Option<WriteProof>,
}

#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct WriteProof {
    pub increment: f64,
    pub read_only: bool,
    pub horizontal: bool,
    pub vertical: bool,
}

pub(super) fn supported_role(role: &str) -> bool {
    matches!(role, "slider" | "spin button" | "spin box")
}

impl NumericControl {
    pub(super) fn valid(&self, current: f64) -> bool {
        self.minimum.is_finite()
            && self.maximum.is_finite()
            && self
                .proof
                .is_none_or(|proof| proof.increment.is_finite() && proof.increment >= 0.0)
            && current.is_finite()
            && self.minimum <= self.maximum
            && (self.minimum..=self.maximum).contains(&current)
    }
}

/// Read the range once. Only the isolated backend needs a mutation witness.
/// The caller reads CurrentValue concurrently and checks it against this range.
pub(super) async fn observe(
    value: &ValueProxy<'_>,
    states: Option<&StateSet>,
) -> Result<NumericControl> {
    let proof = async {
        let Some(states) = states else {
            return Ok::<_, anyhow::Error>(None);
        };
        let increment = call(value.minimum_increment())
            .await
            .ok_or_else(|| anyhow!("numeric increment timeout"))??;
        Ok(Some(WriteProof {
            increment,
            read_only: states.contains(State::ReadOnly),
            horizontal: states.contains(State::Horizontal),
            vertical: states.contains(State::Vertical),
        }))
    };
    let (minimum, maximum, proof) = tokio::join!(
        call(value.minimum_value()),
        call(value.maximum_value()),
        proof
    );
    Ok(NumericControl {
        minimum: minimum.ok_or_else(|| anyhow!("numeric minimum timeout"))??,
        maximum: maximum.ok_or_else(|| anyhow!("numeric maximum timeout"))??,
        proof: proof?,
    })
}

#[cfg(feature = "kwin-mvp")]
pub(super) fn validate(
    observed: &NumericControl,
    current: &NumericControl,
    states: &StateSet,
) -> Result<()> {
    anyhow::ensure!(
        observed == current,
        "numeric range/step/state changed; observe again"
    );
    anyhow::ensure!(
        current.proof.is_some_and(|proof| !proof.read_only)
            && !states.contains(State::ReadOnly)
            && states.contains(State::Enabled)
            && states.contains(State::Sensitive),
        "numeric control is readonly or disabled"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bounds() -> NumericControl {
        NumericControl {
            minimum: -10.,
            maximum: 20.,
            proof: Some(WriteProof {
                increment: 3.,
                read_only: false,
                horizontal: false,
                vertical: false,
            }),
        }
    }
    #[test]
    fn finite_inclusive_bounds_never_authorize_unknown_or_out_of_range_values() {
        let b = bounds();
        for value in [-10., 4., 20.] {
            assert!(b.valid(value));
        }
        for value in [-11., 21., f64::NAN, f64::INFINITY] {
            assert!(!b.valid(value));
        }
        for bad in [
            NumericControl { minimum: 30., ..b },
            NumericControl {
                proof: Some(WriteProof {
                    increment: -1.,
                    ..b.proof.unwrap()
                }),
                ..b
            },
            NumericControl {
                minimum: f64::NEG_INFINITY,
                ..b
            },
            NumericControl {
                maximum: f64::NAN,
                ..b
            },
            NumericControl {
                proof: Some(WriteProof {
                    increment: f64::INFINITY,
                    ..b.proof.unwrap()
                }),
                ..b
            },
        ] {
            assert!(!bad.valid(4.));
        }
    }
    #[cfg(feature = "kwin-mvp")]
    #[test]
    fn changed_range_or_readonly_and_insensitive_controls_refuse_before_native_input() {
        let b = bounds();
        let states = StateSet::from(State::Enabled) | StateSet::from(State::Sensitive);
        assert!(validate(&b, &b, &states).is_ok());
        let read_only_observation = NumericControl { proof: None, ..b };
        assert!(read_only_observation.valid(4.0));
        assert!(validate(&read_only_observation, &read_only_observation, &states).is_err());
        assert!(validate(&b, &b, &(states | StateSet::from(State::ReadOnly))).is_err());
        for changed in [
            NumericControl { maximum: 18., ..b },
            NumericControl {
                proof: Some(WriteProof {
                    increment: 2.,
                    ..b.proof.unwrap()
                }),
                ..b
            },
            NumericControl {
                proof: Some(WriteProof {
                    horizontal: true,
                    ..b.proof.unwrap()
                }),
                ..b
            },
            NumericControl {
                proof: Some(WriteProof {
                    read_only: true,
                    ..b.proof.unwrap()
                }),
                ..b
            },
        ] {
            assert_eq!(
                validate(&b, &changed, &states).unwrap_err().to_string(),
                "numeric range/step/state changed; observe again"
            );
        }
        let readonly = NumericControl {
            proof: Some(WriteProof {
                read_only: true,
                ..b.proof.unwrap()
            }),
            ..b
        };
        assert_eq!(
            validate(&readonly, &readonly, &states)
                .unwrap_err()
                .to_string(),
            "numeric control is readonly or disabled"
        );
        assert_eq!(
            validate(&b, &b, &StateSet::from(State::Enabled))
                .unwrap_err()
                .to_string(),
            "numeric control is readonly or disabled"
        );
    }
}
