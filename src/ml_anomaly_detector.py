"""
ML Anomaly Detection Engine for Hybrid NIDS.

Uses Isolation Forest for unsupervised network anomaly detection on flow features.
Operates on the same FlowFeatures dataclass as the RuleEngine, without modifying
or depending on it. Designed for Milestone 4.

Design:
- Three features: total_bytes, total_packets, duration
- np.log1p() transform applied fit-time only
- No StandardScaler (Isolation Forest is tree-based)
- No clipping initially
- One-to-one input/output mapping
- Contamination parameter is a prior; operational threshold calibrated separately
"""

from typing import List, Optional, Tuple

import numpy as np

from sklearn.ensemble import IsolationForest

from src.flow_extractor import FlowFeatures


# ---------------------------------------------------------------------------
# MLAnomalyDetector
# ---------------------------------------------------------------------------


class MLAnomalyDetector:
    """
    Isolation Forest-based unsupervised anomaly detector for network flows.

    Uses exactly three features extracted from FlowFeatures:
        - total_bytes
        - total_packets
        - duration

    Preprocessing:
        - np.log1p() applied to each feature (log(1+x), maps 0 -> 0)
        - No StandardScaler (Isolation Forest is tree-based, scale-invariant)
        - No clipping initially

    The contamination parameter is a prior on the proportion of anomalies;
    it does not set the operational decision threshold. An independent
    threshold is calibrated via calibrate_threshold() on a normal normal set.

    The model is trained on normal (non-attack) flows only.
    """

    # ------------------------------------------------------------------
    # Constructor
    # ------------------------------------------------------------------

    def __init__(
        self,
        n_estimators: int = 200,
        contamination: str = "auto",
        random_state: int = 42,
        use_log_transform: bool = True,
    ):
        """
        Initialize the MLAnomalyDetector.

        Parameters
        ----------
        n_estimators : int, default 200
            The number of isolation trees in the forest.
        contamination : str or float, default "auto"
            Proportion of anomalies to expect. "auto" lets IsolationForest
            estimate from the data. This is a prior and does not directly
            control the operational threshold; use calibrate_threshold()
            for that purpose.
        random_state : int, default 42
            Seed for random number generation; ensures reproducibility.
        use_log_transform : bool, default True
            If True, apply np.log1p() (log(1+x)) to the three features
            before fitting and scoring. Zeros are preserved (log1p(0)=0).
        """
        # Validate n_estimators BEFORE any model state checks
        if not isinstance(n_estimators, int) or n_estimators <= 0:
            raise ValueError(
                f"n_estimators must be a positive integer, got {n_estimators}"
            )
        # Validate contamination
        if contamination == "auto":
            pass
        elif isinstance(contamination, float) and (contamination <= 0 or contamination >= 1):
            raise ValueError(
                f"contraction must be 'auto' or a float in (0, 1), got {contamination}"
            )
        elif not isinstance(contamination, (str, float)):
            raise ValueError(
                f"contamination must be 'auto' or a float, got {type(contamination)}"
            )
        # Validate random_state
        if not isinstance(random_state, int):
            raise ValueError(
                f"random_state must be an integer, got {type(random_state)}"
            )
        # Validate use_log_transform
        if not isinstance(use_log_transform, bool):
            raise ValueError(
                f"use_log_transform must be a bool, got {type(use_log_transform)}"
            )

        self.n_estimators = n_estimators
        self.contamination = contamination
        self.random_state = random_state
        self.use_log_transform = use_log_transform

        # Fitted state
        self.model: Optional[IsolationForest] = None
        self._training_scores: Optional[np.ndarray] = None
        self._calibrated_threshold: Optional[float] = None

    # ------------------------------------------------------------------
    # Feature extraction
    # ------------------------------------------------------------------

    def _extract_features(self, flows: List[FlowFeatures]) -> np.ndarray:
        """
        Extract a numerical feature matrix from a list of FlowFeatures.

        Returns a 2-D NumPy array with shape (n_flows, 3) where columns are:
            - total_bytes
            - total_packets
            - duration

        Every input flow receives exactly one output row. Even flows with
        zero values for all three features are included (a row of zeros)
        so that the one-to-one mapping is preserved.

        Parameters
        ----------
        flows : List[FlowFeatures]
            The flow features list.

        Returns
        -------
        np.ndarray
            Feature matrix of shape (n_flows, 3).
        """
        n = len(flows)
        X = np.zeros((n, 3), dtype=float)

        for i, f in enumerate(flows):
            X[i, 0] = float(f.total_bytes) if f.total_bytes is not None else 0.0
            X[i, 1] = float(f.total_packets) if f.total_packets is not None else 0.0
            X[i, 2] = float(f.duration) if f.duration is not None else 0.0

        return X

    # ------------------------------------------------------------------
    # Fitting
    # ------------------------------------------------------------------

    def fit(self, normal_flows: List[FlowFeatures]) -> None:
        """
        Fit the Isolation Forest on normal-flow features.

        Parameters
        ----------
        normal_flows : List[FlowFeatures]
            List of FlowFeatures presumed to represent normal network traffic.
            Must contain at least 2 flows; more is recommended for a
            meaningful model.

        Raises
        ------
        ValueError
            If normal_flows is empty, or if fewer than 2 flows are provided.
        """
        # 1. Input validation BEFORE model state checks
        if normal_flows is None:
            raise ValueError("normal_flows must be a list, got None")
        if not isinstance(normal_flows, list):
            raise ValueError(
                f"normal_flows must be a List[FlowFeatures], got {type(normal_flows)}"
            )

        if len(normal_flows) == 0:
            raise ValueError(
                "normal_flows must contain at least one flow; got an empty list"
            )

        if len(normal_flows) < 2:
            raise ValueError(
                f"normal_flows must contain at least 2 flows to fit IsolationForest, "
                f"got {len(normal_flows)}"
            )

        # 2. Extract features
        X = self._extract_features(normal_flows)

        # 3. Apply log1p transform (if enabled)
        if self.use_log_transform:
            # log1p is safe for zeros: log1p(0) = 0
            with np.errstate(divide="ignore", invalid="ignore"):
                X = np.log1p(X)

        # 3. Fit Isolation Forest
        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
        )
        self.model.fit(X)

        # 4. Store training scores for threshold calibration
        self._training_scores = self.model.score_samples(X)

        # 4. Reset any previously calibrated operational threshold
        self._calibrated_threshold = None

    # ------------------------------------------------------------------
    # Anomaly scoring
    # ------------------------------------------------------------------

    def score_samples(self, flows: List[FlowFeatures]) -> np.ndarray:
        """
        Return the anomaly score for each flow.

        Lower scores indicate more anomalous observations. The scores are
        the average isolation depth from the Isolation Forest; smaller depths
        mean the observation is "easier to isolate," i.e., more anomalous.

        Parameters
        ----------
        flows : List[FlowFeatures]
            List of FlowFeatures for which to compute scores.

        Returns
        -------
        np.ndarray
            Array of shape (n_flows,) containing anomaly scores.

        Raises
        ------
        ValueError
            If the model has not been fitted yet OR if flows is None/non-list.
        """
        # 1. Input validation BEFORE model state check
        if flows is None:
            raise ValueError("flows must be a list, got None")
        if not isinstance(flows, list):
            raise ValueError(
                f"flows must be a List[FlowFeatures], got {type(flows)}"
            )

        if len(flows) == 0:
            return np.array([], dtype=float)

        # 2. Model state check
        if self.model is None:
            raise ValueError(
                "MLAnomalyDetector not fitted yet. Call fit() before score_samples()."
            )

        # 3. Extract features
        X = self._extract_features(flows)

        # 4. Apply the same log1p transform that was used during fit()
        if self.use_log_transform:
            with np.errstate(divide="ignore", invalid="ignore"):
                X = np.log1p(X)

        # 4. Score using the fitted model
        scores = self.model.score_samples(X)

        return scores

    # ------------------------------------------------------------------
    # Operational predictions
    # ------------------------------------------------------------------

    def predict(self, flows: List[FlowFeatures]) -> np.ndarray:
        """
        Return an array of 1 (normal) and -1 (anomalous) for each flow.

        Uses the calibrated operational threshold. A flow with a score
        strictly below the threshold is classified as anomalous (-1);
        a flow with a score equal to or above the threshold is classified
        as normal (1).

        The model's internal contamination parameter is NOT used for this
        decision; the operational threshold is set independently via
        calibrate_threshold().

        Parameters
        ----------
        flows : List[FlowFeatures]
            List of FlowFeatures for which to predict normality/anomaly.

        Returns
        -------
        np.ndarray
            Array of shape (n_flows,) with values 1 (normal) or -1 (anomalous).

        Raises
        ------
        ValueError
            If the model has not been fitted, or if the operational threshold
            has not been calibrated.
        """
        # 1. Input validation BEFORE model state check
        if flows is None:
            raise ValueError("flows must be a list, got None")
        if not isinstance(flows, list):
            raise ValueError(
                f"flows must be a List[FlowFeatures], got {type(flows)}"
            )

        if len(flows) == 0:
            return np.array([], dtype=int)

        # 2. Model state check
        if self.model is None:
            raise ValueError(
                "MLAnomalyDetector not fitted yet. Call fit() before predict()."
            )

        # 3. Threshold check
        if self._calibrated_threshold is None:
            raise ValueError(
                "Operational threshold has not been calibrated. "
                "Call calibrate_threshold() before predict()."
            )

        # 3. Compute scores
        scores = self.score_samples(flows)

        # 4. Apply operational threshold
        #    score < threshold  -> anomalous (-1)
        #    score >= threshold  -> normal (1)
        predictions = np.where(scores < self._calibrated_threshold, -1, 1)

        return predictions

    # ------------------------------------------------------------------
    # Threshold calibration
    # ------------------------------------------------------------------

    def calibrate_threshold(
        self,
        normal_validation_flows: List[FlowFeatures],
        percentile: float = 5.0,
    ) -> float:
        """
        Calibrate an operational threshold using a validation set of normal flows.

        The threshold is set to the *percentile* of the anomaly scores
        computed on normal validation data. A lower percentile flags more
        flows as anomalous (higher sensitivity); a higher percentile flags
        fewer flows (higher specificity).

        This percentile is an operational false-positive target approximation
        on the provided normal validation data, not a guaranteed rate.
        Score ties and distribution changes can affect the achieved rate.

        Parameters
        ----------
        normal_validation_flows : List[FlowFeatures]
            Non-empty list of FlowFeatures presumed to represent normal traffic.
            Must be separate from the training data used in fit().
        percentile : float, default 5.0
            The percentile of validation scores to use as the threshold.
            Must be in the range (0, 100). Smaller values flag more flows
            as anomalous; larger values flag fewer.

        Returns
        -------
        float
            The calibrated threshold value. Flows with scores strictly
            below this threshold are considered anomalous in predict().

        Raises
        ------
        ValueError
            If the model is not fitted.
            If normal_validation_flows is empty or None.
            If percentile is not in (0, 100).
        """
        # 1. Input validation BEFORE model state check
        if normal_validation_flows is None:
            raise ValueError("normal_validation_flows must be a list, got None")
        if not isinstance(normal_validation_flows, list):
            raise ValueError(
                f"normal_validation_flows must be a List[FlowFeatures], got {type(normal_validation_flows)}"
            )
        if len(normal_validation_flows) == 0:
            raise ValueError(
                "normal_validation_flows must be a non-empty list; got an empty list"
            )

        # 2. Percentile validation
        if not isinstance(percentile, (int, float)):
            raise ValueError(
                f"percentile must be a number, got {type(percentile)}"
            )
        if percentile <= 0 or percentile >= 100:
            raise ValueError(
                f"percentile must be in (0, 100), got {percentile}"
            )

        # 3. Model state check
        if self.model is None:
            raise ValueError(
                "MLAnomalyDetector not fitted yet. Call fit() before calibrate_threshold()."
            )

        # 3. Compute scores on validation flows
        scores = self.score_samples(normal_validation_flows)

        # 4. Set threshold at the requested percentile
        threshold = float(np.percentile(scores, percentile))

        # 4. Store the calibrated threshold
        self._calibrated_threshold = threshold

        # 4. Do NOT refit or use training data automatically

        return threshold

    # ------------------------------------------------------------------
    # Utility methods
    # ------------------------------------------------------------------

    def is_fitted(self) -> bool:
        """Return True if the model has been fitted."""
        return self.model is not None

    def is_threshold_calibrated(self) -> bool:
        """Return True if the operational threshold has been calibrated."""
        return self._calibrated_threshold is not None