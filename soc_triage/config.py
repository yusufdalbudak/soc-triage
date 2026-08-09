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

    # Risk scoring weights (legacy analyze command)
    score_weight_low: int = 1
    score_weight_medium: int = 3
    score_weight_high: int = 7
    score_weight_critical: int = 15

    # Risk label thresholds (legacy analyze score boundaries)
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

    # Investigation risk model (0–100) — used only by `investigate`
    investigation_severity_critical: int = 50
    investigation_severity_high: int = 35
    investigation_severity_medium: int = 20
    investigation_severity_low: int = 10
    investigation_frequency_per_event: int = 1
    investigation_frequency_cap: int = 20
    investigation_account_per_user: int = 2
    investigation_account_cap: int = 10
    investigation_diversity_per_detector: int = 5
    investigation_diversity_cap: int = 10
    investigation_burst_window_minutes: int = 5
    investigation_burst_min_events: int = 5
    investigation_burst_per_event: int = 2
    investigation_burst_cap: int = 10
    investigation_medium_min: int = 25
    investigation_high_min: int = 50
    investigation_critical_min: int = 75
    investigation_low_data_event_threshold: int = 5
    investigation_timeline_limit: int = 200
