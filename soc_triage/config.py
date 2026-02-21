from dataclasses import dataclass


@dataclass
class TriageConfig:
    # BruteForceDetector
    brute_force_window_minutes: int = 10
    brute_force_threshold_medium: int = 5
    brute_force_threshold_high: int = 10
    brute_force_threshold_critical: int = 20

    # RepeatedAuthDetector
    repeated_auth_threshold: int = 10

    # InvalidUserDetector
    invalid_user_threshold_medium: int = 3
    invalid_user_threshold_high: int = 10

    # Risk scoring weights
    score_weight_low: int = 1
    score_weight_medium: int = 3
    score_weight_high: int = 7
    score_weight_critical: int = 15

    # Risk label thresholds (score boundaries)
    risk_label_medium_min: int = 5
    risk_label_high_min: int = 15
    risk_label_critical_min: int = 30

    # HighVolumeDetector
    high_volume_window_minutes: int = 5
    high_volume_threshold_medium: int = 100
    high_volume_threshold_high: int = 300
    high_volume_threshold_critical: int = 500

    # EndpointProbingDetector
    endpoint_probing_window_minutes: int = 10
    endpoint_probing_404_threshold_medium: int = 20
    endpoint_probing_404_threshold_high: int = 50
    endpoint_probing_404_threshold_critical: int = 100
    endpoint_probing_path_diversity_threshold: int = 30
