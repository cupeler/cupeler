//! Order-preserving ranking and bounded relational projection helpers for
//! constructing sound, finite `EsrModel::StateKey` projections.
//!
//! These helpers collapse unbounded monotonic revisions, counters, and raw
//! timestamps while keeping behaviorally distinct states (such as absent vs.
//! `"0"`, `live == persisted + 1` vs. `live >= persisted + 2`, or `due` vs.
//! non-`due` deadlines) strictly separate.

/// Order-preserving relative rank table for values ordered by [`Ord`].
///
/// Present values receive 1-based ranks (`1..=len`) matching their [`Ord`]
/// order; [`RankTable::rank_opt`] reserves `0` strictly for `None`, ensuring
/// absent values never collide with `"0"` or `0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankTable<T: Ord> {
    values: Vec<T>,
}

impl<T: Ord> Default for RankTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Ord> FromIterator<T> for RankTable<T> {
    fn from_iter<I: IntoIterator<Item = T>>(iter: I) -> Self {
        let mut values: Vec<T> = iter.into_iter().collect();
        values.sort();
        values.dedup();
        Self { values }
    }
}

impl<T: Ord> RankTable<T> {
    /// Creates an empty [`RankTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self { values: Vec::new() }
    }

    /// Inserts `value` if not already present, maintaining sorted uniqueness.
    pub fn insert(&mut self, value: T) {
        if let Err(idx) = self.values.binary_search(&value) {
            self.values.insert(idx, value);
        }
    }

    /// Ensures internal sorted/deduplicated order is finalized.
    ///
    /// [`Self::insert`] and [`Self::from_iter`] already maintain sorted
    /// uniqueness, so calling `build` is idempotent.
    pub fn build(&mut self) {
        self.values.sort();
        self.values.dedup();
    }

    /// Returns the 1-based rank (`1..=len`) of `value`, or `None` if `value`
    /// was not inserted into this table.
    #[must_use]
    pub fn rank(&self, value: &T) -> Option<u32> {
        self.values
            .binary_search(value)
            .ok()
            .map(|idx| u32::try_from(idx + 1).expect("RankTable size exceeds u32::MAX"))
    }

    /// Returns `0` for `None` and the 1-based rank (`>= 1`) for `Some(v)`.
    ///
    /// # Panics
    ///
    /// Panics if `value` is `Some(v)` and `v` is absent from this table, so a
    /// missing value can never silently collide with `None` (`0`).
    #[must_use]
    pub fn rank_opt(&self, value: Option<&T>) -> u32 {
        match value {
            None => 0,
            Some(v) => self
                .rank(v)
                .expect("value passed to RankTable::rank_opt was not registered"),
        }
    }

    /// Returns the number of distinct values in this table.
    #[must_use]
    pub fn len(&self) -> usize {
        self.values.len()
    }

    /// Returns `true` if this table contains no values.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }
}

/// Bounded small-difference bucket for comparing a live monotonic counter
/// (such as `metadata.generation`) against a persisted value when controller
/// logic distinguishes `live <= persisted + 1` from `live > persisted + 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SmallDiffBucket {
    /// `live < persisted`
    Lt,
    /// `live == persisted`
    Zero,
    /// `live == persisted + 1`
    One,
    /// `live > persisted + 1`
    GtOne,
}

impl SmallDiffBucket {
    /// Classifies `live - persisted` without signed integer overflow.
    #[must_use]
    pub const fn from_live_and_persisted(live: i64, persisted: i64) -> Self {
        if live < persisted {
            Self::Lt
        } else if live == persisted {
            Self::Zero
        } else if (live as i128) - (persisted as i128) == 1 {
            Self::One
        } else {
            Self::GtOne
        }
    }
}

/// Bounded relation between the current clock tick and a scheduled deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DeadlineRelation {
    /// `now < deadline`
    Before,
    /// `now >= deadline`
    Due,
}

impl DeadlineRelation {
    /// Compares `now` against `deadline`.
    #[must_use]
    pub const fn from_now_and_deadline(now: u64, deadline: u64) -> Self {
        if now >= deadline {
            Self::Due
        } else {
            Self::Before
        }
    }
}

/// Bounded ordering relation between a stored timestamp and the current clock
/// tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TimestampRelation {
    /// `stamp < now`
    Before,
    /// `stamp == now`
    Equal,
    /// `stamp > now`
    After,
}

impl TimestampRelation {
    /// Compares `stamp` against `now`.
    #[must_use]
    pub const fn from_stamp_and_now(stamp: u64, now: u64) -> Self {
        if stamp < now {
            Self::Before
        } else if stamp == now {
            Self::Equal
        } else {
            Self::After
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rank_table_keeps_absent_distinct_from_zero_and_preserves_order() {
        let mut table = RankTable::new();
        assert!(table.is_empty());
        assert_eq!(table.len(), 0);
        assert_eq!(table.rank_opt(None), 0);

        table.insert(20u64);
        table.insert(0u64);
        table.insert(10u64);
        table.insert(10u64);
        table.build();

        assert!(!table.is_empty());
        assert_eq!(table.len(), 3);
        assert_eq!(table.rank(&0), Some(1));
        assert_eq!(table.rank(&10), Some(2));
        assert_eq!(table.rank(&20), Some(3));
        assert_eq!(table.rank(&99), None);

        assert_eq!(table.rank_opt(None), 0);
        assert_eq!(table.rank_opt(Some(&0)), 1);
        assert_ne!(table.rank_opt(None), table.rank_opt(Some(&0)));

        let str_table = RankTable::from_iter(["2", "0", "1", "0"]);
        assert_eq!(str_table.len(), 3);
        assert_eq!(str_table.rank_opt(None), 0);
        assert_eq!(str_table.rank_opt(Some(&"0")), 1);
        assert_eq!(str_table.rank_opt(Some(&"1")), 2);
        assert_eq!(str_table.rank_opt(Some(&"2")), 3);
    }

    #[test]
    fn rank_table_default_and_collect_work() {
        let empty: RankTable<&str> = RankTable::default();
        assert!(empty.is_empty());
        assert_eq!(empty.rank(&"a"), None);

        let collected: RankTable<i32> = [5, -1, 0, 5, -1].into_iter().collect();
        assert_eq!(collected.rank(&-1), Some(1));
        assert_eq!(collected.rank(&0), Some(2));
        assert_eq!(collected.rank(&5), Some(3));
    }

    #[test]
    #[should_panic(expected = "not registered")]
    fn rank_opt_panics_for_unregistered_some_value() {
        let table = RankTable::from_iter([1u64, 2]);
        let _ = table.rank_opt(Some(&3));
    }

    #[test]
    fn small_diff_bucket_classifies_all_cases_without_overflow() {
        assert_eq!(
            SmallDiffBucket::from_live_and_persisted(2, 3),
            SmallDiffBucket::Lt
        );
        assert_eq!(
            SmallDiffBucket::from_live_and_persisted(3, 3),
            SmallDiffBucket::Zero
        );
        assert_eq!(
            SmallDiffBucket::from_live_and_persisted(4, 3),
            SmallDiffBucket::One
        );
        assert_eq!(
            SmallDiffBucket::from_live_and_persisted(5, 3),
            SmallDiffBucket::GtOne
        );
        assert_eq!(
            SmallDiffBucket::from_live_and_persisted(i64::MAX, i64::MIN),
            SmallDiffBucket::GtOne
        );
        assert_eq!(
            SmallDiffBucket::from_live_and_persisted(i64::MIN, i64::MAX),
            SmallDiffBucket::Lt
        );
    }

    #[test]
    fn deadline_and_timestamp_relations_match_boundaries() {
        assert_eq!(
            DeadlineRelation::from_now_and_deadline(9, 10),
            DeadlineRelation::Before
        );
        assert_eq!(
            DeadlineRelation::from_now_and_deadline(10, 10),
            DeadlineRelation::Due
        );
        assert_eq!(
            DeadlineRelation::from_now_and_deadline(11, 10),
            DeadlineRelation::Due
        );

        assert_eq!(
            TimestampRelation::from_stamp_and_now(9, 10),
            TimestampRelation::Before
        );
        assert_eq!(
            TimestampRelation::from_stamp_and_now(10, 10),
            TimestampRelation::Equal
        );
        assert_eq!(
            TimestampRelation::from_stamp_and_now(11, 10),
            TimestampRelation::After
        );
    }
}
