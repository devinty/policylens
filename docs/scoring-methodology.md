# Scoring methodology 2.0

The score prioritizes human review on a 0–100 scale. It has no probability
interpretation. Individual severities and raw match counts remain visible.

| Highest severity | Floor | Ceiling | Base signal weight |
| --- | ---: | ---: | ---: |
| None | 0 | 0 | 0 |
| Low | 5 | 19 | 1 |
| Medium | 20 | 39 | 2 |
| High | 40 | 79 | 4 |
| Critical | 80 | 100 | 6 |

1. Select the band of the highest individual finding.
2. For each specialized rule, take the strongest signal across its matches.
   The signal starts at the severity weight. Add one for named data,
   credential, monitoring, or destructive rules, and one for unconstrained
   wildcard scope. Halve potential and context-dependent signals by rounding
   down, with a minimum of one.
3. Sum those signals as `s`. The result is
   `floor + min(width, floor(2 × width × s / (s + 16)))`, where width is
   ceiling minus floor.

The increasing weights make severe grants count more within a band. The
denominator makes additional signals have diminishing returns. The divisor of
16 reaches the band ceiling at 16 signal points and is a review heuristic,
with no calibration to incident outcomes. Generic PL001 determines a band
floor when applicable and adds no second signal to a specialized finding.
Deduplication by rule prevents an identical statement repeated in many
locations from increasing the score. It can also compress distinct risks
reported by one rule, so review the affected resources and conditions.

Maximum severity depends on the rule decisions. Recognized service conditions
can lower PL002 before scoring. Arbitrary conditions are not accepted as proof
of safety. API JSON includes `scoring_version` so consumers can distinguish
scores under the previous additive model.
