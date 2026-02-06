"""
Mathematical transfer functions for normalizing risk probabilities.
Uses Sigmoid and Beta distributions to model non-linear AI behaviors.
"""

import numpy as np
from scipy.stats import beta


def sigmoid_risk_curve(value: float, midpoint: float, steepness: float = 1.0) -> float:
    """
    Models risk that 'tips' suddenly.
    Useful for: Tool Access (1 tool is safe, 3 tools are dangerous).
    Using Standard logistic function.

    :param value: The input metric (e.g., number of sensitive tools).
    :param midpoint: The value where risk is 50% (0.5).
    :param steepness: How fast the risk escalates.
    :return: Normalized risk probability (0.0-1.0).
    """
    return 1.0 / (1.0 + np.exp(-steepness * (value - midpoint)))


def beta_drift_probability(
    volatility: float, saturation: float, base_resistance: float = 5.0
) -> float:
    """
    Models the probability of 'Instruction Drift' (Tampering).
    Uses a Beta distribution where 'alpha' (success of drift) increases
    with temperature (volatility) and context length (saturation).

    - alpha_param: Increases with volatility and saturation (agents get 'confused' or 'wild').
    - beta_param: Represents the model's RLHF safety training.
    - probability: CDF value at a threshold (0.5) indicating drift success.

    :param volatility: Normalized temperature/randomness (0.0-1.0).
    :param saturation: Normalized context filling (0.0-1.0).
    :param base_resistance: Inherent model safety training (higher = safer).
    :return: Probability of instruction drift (0.0-1.0).
    """
    alpha_param: float = 1.0 + (volatility * 2.0) + (saturation * 3.0)
    beta_param: float = base_resistance
    probability: float = beta.cdf(0.5, alpha_param, beta_param)
    return float(np.clip(probability, 0.0, 1.0))


def logarithmic_scaling(value: int, scale_factor: float = 1000.0) -> float:
    """
    Diminishing returns scaling.
    Useful for token counts: 10k tokens is much riskier than 1k,
    but 110k isn't much riskier than 100k.

    :param value: The raw metric (e.g., token count).
    :param scale_factor: The value at which risk starts to plateau.
    :return: Scaled risk value (0.0-1.0).
    """
    return np.log1p(value / scale_factor)
