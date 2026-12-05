#!/usr/bin/env python3
"""Parametric 3-year TCO and Poisson prompt-cache LLM triage calculator.

Implements the verified December 2026 cost models for AegisMesh v2:
- Apples-to-apples commercial endpoint/XDR list and discounted pricing
- Exact Microsoft Defender for Cloud 1-year DCU pre-purchase optimizer
- TrendAI Vision One Flex Credit accounting (no Essentials/XDR double-counting)
- Multi-scale 3-year all-in TCO (commercial vs. AegisMesh open-core vs. DIY OSS)
- AWS Network Firewall + Trend Cloud IPS gross vs. NAT Gateway waiver net costs
- Tier-B SOC LLM triage cost under Poisson prompt-cache arrivals (5m vs. 1h TTL)
- Air-gapped self-hosted GPU TCO (CapEx reference + PUE-adjusted power)
- Optional Plane 6 autonomous validation cost model (Firecracker + tokens + quote)

Standard library only. Commercial list prices reflect published late-2026 rates
prior to negotiated enterprise agreement (EA) discounts (typically 25% to 55%).
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import math
import sys
from dataclasses import asdict, dataclass
from decimal import Decimal, ROUND_HALF_UP
from typing import Iterable, Sequence

DEFAULT_HOURS_PER_MONTH = 730.0
DEFAULT_HOURS_PER_YEAR = 8760.0
DEFAULT_DAYS_PER_MONTH = 30.0
DEFAULT_YEARS = 3
DEFAULT_WS_RATIO = 0.80
DEFAULT_FTE_ANNUAL_USD = 180_000.0
DEFAULT_KWH_RATE = 0.12
DEFAULT_PUE = 1.4
DEFAULT_CAMEL_CALLS_PER_ALERT = 1.0
DEFAULT_VAL_HOSTS = 1
DEFAULT_VAL_HOST_MONTHLY_USD = 350.0
DEFAULT_VAL_CAMPAIGNS_PER_MONTH = 4.0
DEFAULT_VAL_INPUT_TOKENS = 1_500_000
DEFAULT_VAL_OUTPUT_TOKENS = 300_000

# Verified late-2026 published unit rates (USD, pre-EA discount)
MDE_P2_MONTHLY_PER_USER = 5.20
DEFENDER_SRV_P1_HOURLY = 0.00672
DEFENDER_SRV_P2_HOURLY = 0.02000
DEFENDER_SRV_P2_FREE_GB_PER_DAY = 0.50
M365_E5_MONTHLY_PER_USER = 60.00

TREND_CREDIT_USD = 1.00
TREND_CORE_CREDITS = 45
TREND_XDR_ADDON_CREDITS = 20
TREND_ESSENTIALS_CREDITS = TREND_CORE_CREDITS + TREND_XDR_ADDON_CREDITS  # 65 cr
TREND_PRO_CREDITS = 300  # Includes Essentials + XDR + server IPS/FIM/log/container
TREND_EMAIL_PRO_CREDITS = 105
TREND_NET_SENSOR_CREDITS = 12_500  # Per 500 Mbps block / yr
TREND_NET_SANDBOX_CREDITS = 2_000  # Per 500 Mbps block / yr
TREND_NET_BLOCK_CREDITS = TREND_NET_SENSOR_CREDITS + TREND_NET_SANDBOX_CREDITS
TREND_SMS_DAILY_RESERVE_CREDITS = 50

HUNTRESS_EDR_MONTHLY = 8.99
HUNTRESS_ITDR_MONTHLY = 4.80
HUNTRESS_SIEM_MONTHLY = 4.00

SENTINELONE_COMPLETE_ANNUAL = 179.99
SENTINELONE_COMMERCIAL_ANNUAL = 229.99
CROWDSTRIKE_ENTERPRISE_ANNUAL = 184.99

# AWS Network Firewall + Trend Cloud IPS rates (us-east reference)
ANFW_ENDPOINT_HOURLY = 0.395
ANFW_DATA_PER_GB = 0.065
TREND_CLOUD_IPS_PER_GB = 0.010
NAT_GW_HOURLY = 0.045
NAT_GW_DATA_PER_GB = 0.045
TREND_VA_PER_GIB = 0.013
TREND_VA_FREE_GIB_PER_MONTH = 10.0

# Microsoft Defender for Cloud 1-year pre-purchase DCU commit tiers (1 DCU = $1 PAYG)
DCU_STEP_UNIT = 5_000
DCU_TIERS: tuple[tuple[int, str, float], ...] = (
    (5_000, "Tier 1 (5k)", 0.10),
    (10_000, "Tier 2 (10k)", 0.12),
    (25_000, "Tier 3 (25k)", 0.14),
    (50_000, "Tier 4 (50k)", 0.16),
    (100_000, "Tier 5 (100k)", 0.18),
    (200_000, "Tier 6 (200k)", 0.20),
    (350_000, "Tier 7 (350k)", 0.22),
)

# Verified anchor points for ops FTEs and 3-year non-FTE spend (250 / 2,500 / 15,000 ep)
SCALE_ANCHORS: tuple[int, ...] = (250, 2_500, 15_000)
COMMERCIAL_FTE_ANCHORS: tuple[float, ...] = (0.25, 1.0, 2.5)
OPENCORE_FTE_ANCHORS: tuple[float, ...] = (0.50, 1.5, 3.5)
DIY_FTE_ANCHORS: tuple[float, ...] = (1.50, 3.0, 6.0)
OPENCORE_NON_FTE_3YR_ANCHORS: tuple[float, ...] = (84_000.0, 594_000.0, 2_820_000.0)
DIY_INFRA_3YR_ANCHORS: tuple[float, ...] = (60_000.0, 249_000.0, 1_080_000.0)


@dataclass(frozen=True)
class DcuPlan:
    """Optimal 1-year Defender for Cloud DCU pre-purchase allocation."""

    payg_annual_usd: float
    committed_dcu: int
    commit_cost_usd: float
    remainder_payg_usd: float
    total_annual_usd: float
    savings_usd: float
    effective_discount_pct: float
    tiers_selected: dict[str, int]

    def summary(self) -> str:
        if not self.tiers_selected:
            return f"${round_half_up_int(self.remainder_payg_usd):,} PAYG (0.00% eff.)"
        parts = [
            f"{count}x {label}" if count > 1 else label
            for label, count in self.tiers_selected.items()
        ]
        if self.remainder_payg_usd > 0.005:
            parts.append(f"${round_half_up_int(self.remainder_payg_usd):,} PAYG")
        return f"{' + '.join(parts)} ({self.effective_discount_pct:.2f}% eff.)"


@dataclass(frozen=True)
class SoftwareRow:
    """Single row in an apples-to-apples software license comparison."""

    platform: str
    annual_list_usd: float
    horizon_list_usd: float
    annual_net_usd: float
    horizon_net_usd: float
    discount_applied_pct: float
    notes: str


@dataclass(frozen=True)
class AllInRow:
    """All-in TCO row combining license/infra spend and loaded FTE labor."""

    option: str
    endpoints: int
    workstations: int
    servers: int
    years: int
    ops_fte: float
    non_fte_total_usd: float
    labor_total_usd: float
    all_in_total_usd: float
    notes: str


@dataclass(frozen=True)
class AnfwRow:
    """Monthly and horizon AWS Network Firewall + Trend Cloud IPS cost row."""

    monthly_tb: float
    monthly_gb: float
    monthly_gib: float
    az_count: int
    gross_monthly_usd: float
    gross_horizon_usd: float
    nat_waiver_monthly_usd: float
    net_monthly_usd: float
    net_horizon_usd: float
    waiver_reduction_pct: float
    trend_va_monthly_usd: float


@dataclass(frozen=True)
class LlmModelSpec:
    """Token pricing and cache-write multipliers for a Tier-B triage model."""

    name: str
    input_per_mtok: float
    cache_read_per_mtok: float
    output_per_mtok: float
    write_mult_5m: float
    write_mult_1h: float
    notes: str = ""


LLM_MODELS: tuple[LlmModelSpec, ...] = (
    LlmModelSpec(
        name="Haiku 5.5 / GPT-6 Luna",
        input_per_mtok=0.10,
        cache_read_per_mtok=0.01,
        output_per_mtok=0.50,
        write_mult_5m=1.25,
        write_mult_1h=2.00,
        notes="Anthropic-style cache write multipliers (1.25x 5m, 2.0x 1h)",
    ),
    LlmModelSpec(
        name="Gemini 3.8 Flash (Dec 2026)",
        input_per_mtok=0.75,
        cache_read_per_mtok=0.075,
        output_per_mtok=3.75,
        write_mult_5m=1.00,
        write_mult_1h=1.00,
        notes="2x price increase scheduled Jan 1, 2027",
    ),
    LlmModelSpec(
        name="Gemini 3.8 Flash (Jan 2027 2x)",
        input_per_mtok=1.50,
        cache_read_per_mtok=0.15,
        output_per_mtok=7.50,
        write_mult_5m=1.00,
        write_mult_1h=1.00,
        notes="Post Jan 1, 2027 rate",
    ),
    LlmModelSpec(
        name="Sonnet 5.5 / GPT-6.2 Sol",
        input_per_mtok=2.00,
        cache_read_per_mtok=0.10,
        output_per_mtok=10.00,
        write_mult_5m=1.25,
        write_mult_1h=2.00,
        notes="Anthropic-style cache write multipliers (1.25x 5m, 2.0x 1h)",
    ),
)


@dataclass(frozen=True)
class GpuClusterSpec:
    """Reference air-gapped vLLM GPU hardware profile.

    CapEx values are reference GPU plus host chassis estimates calibrated to the
    verified December 2026 3-year baselines at $0.12/kWh and 1.4 PUE ($1,471.68/kW-yr).
    Excludes MLOps SRE labor.
    """

    name: str
    models_supported: str
    throughput_alerts_per_min: str
    ha: bool
    capex_usd: float
    avg_power_kw: float


GPU_CLUSTERS: tuple[GpuClusterSpec, ...] = (
    GpuClusterSpec(
        name="1x L40S (48 GB)",
        models_supported="Qwen3-32B FP8 / Qwen3-30B-A3B",
        throughput_alerts_per_min="13.2 to 16.8",
        ha=False,
        capex_usd=14_000.0,
        avg_power_kw=0.60,
    ),
    GpuClusterSpec(
        name="2x L40S (48 GB) HA",
        models_supported="Qwen3-32B FP8 / Qwen3-30B-A3B",
        throughput_alerts_per_min="26.4 to 33.6 (13.2 to 16.8 failover)",
        ha=True,
        capex_usd=28_000.0,
        avg_power_kw=1.20,
    ),
    GpuClusterSpec(
        name="2x H100 (80 GB) HA",
        models_supported="Qwen3-32B FP8 or Llama 4 Scout INT4 only (32k to 64k ctx)",
        throughput_alerts_per_min="Active-active HA",
        ha=True,
        capex_usd=70_000.0,
        avg_power_kw=1.80,
    ),
    GpuClusterSpec(
        name="4x H100 (80 GB) HA (2x2 TP=2)",
        models_supported="Llama 4 Scout FP8 (~109 GB weights)",
        throughput_alerts_per_min="Active-active HA (2 nodes x 2 GPUs)",
        ha=True,
        capex_usd=116_000.0,
        avg_power_kw=2.60,
    ),
)


@dataclass(frozen=True)
class GpuTcoRow:
    """Computed hardware and power TCO row for an air-gapped GPU deployment."""

    name: str
    ha: bool
    models_supported: str
    throughput_alerts_per_min: str
    capex_usd: float
    avg_power_kw: float
    power_horizon_usd: float
    total_horizon_usd: float
    monthly_amortized_usd: float


@dataclass(frozen=True)
class ValidationCostRow:
    """Monthly and horizon Plane 6 continuous autonomous validation cost row."""

    profile: str
    host_monthly_usd: float
    llm_monthly_usd: float
    ptaas_monthly_usd: float
    total_monthly_usd: float
    total_horizon_usd: float
    notes: str


def round_half_up_int(value: float) -> int:
    """Round a finite float to the nearest integer using half-up semantics."""
    if not math.isfinite(value):
        raise ValueError(f"Expected finite number, got {value!r}")
    # IEEE-754 doubles at or above 2**53 have no fractional part; avoid Decimal precision overflow.
    if abs(value) >= 1e16:
        return int(value)
    return int(Decimal(str(value)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))


def round_half_up_cents(value: float) -> float:
    """Round a finite float to 2 decimal places using half-up semantics."""
    if not math.isfinite(value):
        raise ValueError(f"Expected finite number, got {value!r}")
    if abs(value) >= 1e16:
        return float(value)
    rounded = float(Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
    return 0.0 if rounded == 0.0 else rounded


def _fmt_rate(value: float, min_decimals: int = 2) -> str:
    """Format a rate with at least min_decimals places without hiding extra precision."""
    fixed = f"{value:.{min_decimals}f}"
    if abs(float(fixed) - value) <= 1e-12:
        return fixed
    return f"{value:.6f}".rstrip("0").rstrip(".")


def _fmt_scalar(value: float) -> str:
    """Format a finite scalar concisely without dropping precision on close floats."""
    norm = 0.0 if value == 0.0 else value
    short = f"{norm:g}"
    if float(short) == norm:
        return short
    return f"{norm:.12g}"


def fmt_usd(value: float, cents: bool = False) -> str:
    """Format a USD amount with commas and optional cents."""
    if cents:
        rounded = round_half_up_cents(value)
        if rounded < 0:
            return f"-${abs(rounded):,.2f}"
        return f"${rounded:,.2f}"
    rounded_int = round_half_up_int(value)
    if rounded_int < 0:
        return f"-${abs(rounded_int):,}"
    return f"${rounded_int:,}"


def _require_finite(name: str, value: float) -> float:
    if not math.isfinite(value):
        raise ValueError(f"{name} must be finite, got {value!r}")
    return value


def split_endpoints(
    endpoints: int,
    ws_ratio: float = DEFAULT_WS_RATIO,
    workstations: int | None = None,
    servers: int | None = None,
) -> tuple[int, int]:
    """Resolve workstation and server counts with strict validation."""
    if workstations is not None or servers is not None:
        if workstations is None or servers is None:
            raise ValueError("Provide both --workstations and --servers together.")
        if workstations < 0 or servers < 0:
            raise ValueError("Workstation and server counts must be non-negative.")
        if workstations + servers < 1:
            raise ValueError("Total endpoints (workstations + servers) must be at least 1.")
        return workstations, servers

    if endpoints < 1:
        raise ValueError(f"endpoints must be >= 1, got {endpoints}")
    _require_finite("ws_ratio", ws_ratio)
    if not (0.0 <= ws_ratio <= 1.0):
        raise ValueError(f"ws_ratio must be in [0.0, 1.0], got {ws_ratio}")
    if ws_ratio == 0.0:
        return 0, endpoints
    if ws_ratio == 1.0:
        return endpoints, 0
    ws = min(endpoints, max(0, round_half_up_int(endpoints * ws_ratio)))
    srv = endpoints - ws
    return ws, srv


def default_trend_net_blocks(endpoints: int) -> int:
    """Default count of 500 Mbps TrendAI Virtual Network Sensor + Sandbox blocks.

    Matches the plan anchors: 250 -> 1, 1,000 -> 1, 2,500 -> 2, 15,000 -> 10.
    """
    if endpoints < 1:
        raise ValueError(f"endpoints must be >= 1, got {endpoints}")
    return max(1, math.ceil(endpoints / 1_500))


def interpolate_anchor(
    endpoints: int,
    values: Sequence[float],
    anchors: Sequence[int] = SCALE_ANCHORS,
    floor_below_min: bool = False,
) -> float:
    """Piecewise linear interpolation across scale anchors with safe extrapolation."""
    if endpoints < 1:
        raise ValueError(f"endpoints must be >= 1, got {endpoints}")
    if len(anchors) != len(values) or len(anchors) < 2:
        raise ValueError("anchors and values must share length >= 2")
    if anchors[0] <= 0:
        raise ValueError("anchors must be positive")
    if any(anchors[i] >= anchors[i + 1] for i in range(len(anchors) - 1)):
        raise ValueError("anchors must be strictly increasing")

    if endpoints <= anchors[0]:
        if floor_below_min:
            return float(values[0])
        return float(values[0]) * (endpoints / anchors[0])

    for idx in range(len(anchors) - 1):
        x0, x1 = anchors[idx], anchors[idx + 1]
        if endpoints <= x1:
            y0, y1 = values[idx], values[idx + 1]
            t = (endpoints - x0) / (x1 - x0)
            return y0 + t * (y1 - y0)

    # Linear extrapolation above highest anchor using upper segment slope
    x0, x1 = anchors[-2], anchors[-1]
    y0, y1 = values[-2], values[-1]
    slope = (y1 - y0) / (x1 - x0)
    return y1 + slope * (endpoints - x1)


def optimize_defender_dcu(payg_annual_usd: float) -> DcuPlan:
    """Compute the minimum-cost 1-year Microsoft Defender DCU commit stack.

    Stacks 1-year Defender for Cloud pre-purchase tiers (5k to 350k DCU) using
    unbounded dynamic programming in 5,000-DCU steps. Also allows slightly
    over-purchasing a tier when the discounted block costs less than PAYG.
    """
    _require_finite("payg_annual_usd", payg_annual_usd)
    if payg_annual_usd < 0:
        raise ValueError(f"payg_annual_usd must be >= 0, got {payg_annual_usd}")
    if payg_annual_usd == 0:
        return DcuPlan(
            payg_annual_usd=0.0,
            committed_dcu=0,
            commit_cost_usd=0.0,
            remainder_payg_usd=0.0,
            total_annual_usd=0.0,
            savings_usd=0.0,
            effective_discount_pct=0.0,
            tiers_selected={},
        )

    max_dcu, max_label, max_disc = DCU_TIERS[-1]
    max_units = max_dcu // DCU_STEP_UNIT
    max_cost = max_dcu * (1.0 - max_disc)

    # Peel off top-tier 350k blocks using exact integer division so remaining_spend
    # always stays in [max_dcu, 2 * max_dcu) even above float precision (2**53).
    bulk_top_count = 0
    remaining_spend = payg_annual_usd
    if remaining_spend > 2 * max_dcu:
        whole = int(math.floor(remaining_spend))
        frac = remaining_spend - whole
        bulk_top_count = (whole - max_dcu) // max_dcu
        remaining_spend = float(whole - bulk_top_count * max_dcu) + frac

    # Search up to one largest tier above remaining_spend to allow beneficial over-purchase
    max_search_units = math.ceil(remaining_spend / DCU_STEP_UNIT) + max_units
    tier_items = [
        (dcu // DCU_STEP_UNIT, dcu, label, round(dcu * (1.0 - disc), 6))
        for dcu, label, disc in DCU_TIERS
    ]

    inf = float("inf")
    dp_cost = [inf] * (max_search_units + 1)
    dp_contracts = [10**9] * (max_search_units + 1)
    dp_choice: list[int] = [-1] * (max_search_units + 1)
    dp_cost[0] = 0.0
    dp_contracts[0] = 0

    for units in range(1, max_search_units + 1):
        best_c = inf
        best_k = 10**9
        best_idx = -1
        for idx, (t_units, _dcu, _label, t_cost) in enumerate(tier_items):
            if t_units <= units:
                cand_c = dp_cost[units - t_units] + t_cost
                cand_k = dp_contracts[units - t_units] + 1
                if cand_c < best_c - 1e-9 or (abs(cand_c - best_c) <= 1e-9 and cand_k < best_k):
                    best_c = cand_c
                    best_k = cand_k
                    best_idx = idx
        dp_cost[units] = best_c
        dp_contracts[units] = best_k
        dp_choice[units] = best_idx

    best_units = 0
    best_total = remaining_spend
    best_contracts = 0
    for units in range(max_search_units + 1):
        coverage = units * DCU_STEP_UNIT
        rem_payg = max(0.0, remaining_spend - coverage)
        total = dp_cost[units] + rem_payg
        contracts = dp_contracts[units]
        if total < best_total - 1e-9 or (
            abs(total - best_total) <= 1e-9
            and (units < best_units or (units == best_units and contracts < best_contracts))
        ):
            best_total = total
            best_units = units
            best_contracts = contracts

    counts: dict[int, int] = {}
    cursor = best_units
    while cursor > 0:
        idx = dp_choice[cursor]
        t_units = tier_items[idx][0]
        counts[idx] = counts.get(idx, 0) + 1
        cursor -= t_units

    if bulk_top_count > 0:
        top_idx = len(tier_items) - 1
        counts[top_idx] = counts.get(top_idx, 0) + bulk_top_count

    # Order from largest tier to smallest for readability
    tiers_selected = {
        tier_items[idx][2]: counts[idx]
        for idx in sorted(counts.keys(), reverse=True)
    }
    committed_dcu = (best_units * DCU_STEP_UNIT) + (bulk_top_count * max_dcu)
    commit_cost = dp_cost[best_units] + (bulk_top_count * max_cost)
    remainder_payg = max(0.0, payg_annual_usd - committed_dcu)
    total_annual = commit_cost + remainder_payg
    savings = payg_annual_usd - total_annual
    eff_disc_pct = (savings / payg_annual_usd) * 100.0

    return DcuPlan(
        payg_annual_usd=payg_annual_usd,
        committed_dcu=committed_dcu,
        commit_cost_usd=commit_cost,
        remainder_payg_usd=remainder_payg,
        total_annual_usd=total_annual,
        savings_usd=savings,
        effective_discount_pct=eff_disc_pct,
        tiers_selected=tiers_selected,
    )


def calculate_software_comparison(
    workstations: int,
    servers: int,
    years: int = DEFAULT_YEARS,
    discount_pct: float = 0.0,
    hours_per_year: float = DEFAULT_HOURS_PER_YEAR,
    net_blocks: int | None = None,
) -> tuple[list[SoftwareRow], DcuPlan]:
    """Calculate apples-to-apples commercial software license costs (excl. labor)."""
    if workstations < 0 or servers < 0 or (workstations + servers) < 1:
        raise ValueError("Total endpoints must be >= 1 with non-negative counts.")
    if years < 1:
        raise ValueError(f"years must be >= 1, got {years}")
    _require_finite("discount_pct", discount_pct)
    if not (0.0 <= discount_pct <= 100.0):
        raise ValueError(f"discount_pct must be in [0.0, 100.0], got {discount_pct}")
    _require_finite("hours_per_year", hours_per_year)
    if hours_per_year <= 0:
        raise ValueError(f"hours_per_year must be > 0, got {hours_per_year}")

    total_ep = workstations + servers
    blocks = default_trend_net_blocks(total_ep) if net_blocks is None else net_blocks
    if blocks < 0:
        raise ValueError(f"net_blocks must be >= 0, got {blocks}")

    disc_factor = 1.0 - (discount_pct / 100.0)

    mde_p2_annual = workstations * MDE_P2_MONTHLY_PER_USER * 12.0
    srv_p1_annual = servers * DEFENDER_SRV_P1_HOURLY * hours_per_year
    srv_p2_payg_annual = servers * DEFENDER_SRV_P2_HOURLY * hours_per_year
    dcu_plan = optimize_defender_dcu(srv_p2_payg_annual)
    free_log_gb_yr = servers * DEFENDER_SRV_P2_FREE_GB_PER_DAY * 365.0
    free_log_gb_mo = free_log_gb_yr / 12.0

    def _row(
        platform: str,
        annual_list: float,
        notes: str,
        apply_ea_discount: bool = True,
        annual_net_override: float | None = None,
        eff_disc_override: float | None = None,
    ) -> SoftwareRow:
        if annual_net_override is not None:
            ann_net = annual_net_override
            disc = eff_disc_override if eff_disc_override is not None else 0.0
        elif apply_ea_discount:
            ann_net = annual_list * disc_factor
            disc = discount_pct
        else:
            ann_net = annual_list
            disc = 0.0
        return SoftwareRow(
            platform=platform,
            annual_list_usd=annual_list,
            horizon_list_usd=annual_list * years,
            annual_net_usd=ann_net,
            horizon_net_usd=ann_net * years,
            discount_applied_pct=disc,
            notes=notes,
        )

    # Apply EA discount only to MDE P2 on the DCU row because DCU already discounts server P2
    defender_dcu_list = mde_p2_annual + dcu_plan.total_annual_usd
    defender_dcu_net = (mde_p2_annual * disc_factor) + dcu_plan.total_annual_usd
    defender_dcu_eff = (
        ((defender_dcu_list - defender_dcu_net) / defender_dcu_list) * 100.0
        if defender_dcu_list > 0
        else 0.0
    )

    trend_mixed_annual = (
        workstations * TREND_ESSENTIALS_CREDITS + servers * TREND_PRO_CREDITS
    ) * TREND_CREDIT_USD
    trend_all_ess_annual = total_ep * TREND_ESSENTIALS_CREDITS * TREND_CREDIT_USD
    trend_full_xdr_annual = (
        workstations * TREND_ESSENTIALS_CREDITS
        + servers * TREND_PRO_CREDITS
        + workstations * TREND_EMAIL_PRO_CREDITS
        + blocks * TREND_NET_BLOCK_CREDITS
    ) * TREND_CREDIT_USD

    huntress_edr_annual = total_ep * HUNTRESS_EDR_MONTHLY * 12.0
    huntress_bundle_annual = (
        total_ep * HUNTRESS_EDR_MONTHLY
        + workstations * HUNTRESS_ITDR_MONTHLY
        + total_ep * HUNTRESS_SIEM_MONTHLY
    ) * 12.0

    s1_complete_annual = total_ep * SENTINELONE_COMPLETE_ANNUAL
    s1_commercial_annual = total_ep * SENTINELONE_COMMERCIAL_ANNUAL
    cs_enterprise_annual = total_ep * CROWDSTRIKE_ENTERPRISE_ANNUAL

    dcu_note = f"Server DCU: {dcu_plan.summary()}. EA discount applied to MDE P2 only."
    if discount_pct > 0 and defender_dcu_net > (mde_p2_annual + srv_p2_payg_annual) * disc_factor + 1e-6:
        dcu_note += " EA discount exceeds DCU; PAYG net is lower."

    rows = [
        _row(
            f"Microsoft Defender ({workstations:,} MDE P2 + {servers:,} Srv Plan 1)",
            mde_p2_annual + srv_p1_annual,
            "EDR parity ($0.00672/hr servers). MDE P2 covers up to 5 devices/user.",
        ),
        _row(
            f"Microsoft Defender ({workstations:,} MDE P2 + {servers:,} Srv Plan 2 PAYG)",
            mde_p2_annual + srv_p2_payg_annual,
            (
                f"Includes {round_half_up_int(free_log_gb_yr):,} GB/yr "
                f"(~{round_half_up_int(free_log_gb_mo):,} GB/mo) free log ingest."
            ),
        ),
        _row(
            "Microsoft Defender (Plan 2 + Optimal DCU Commit)",
            defender_dcu_list,
            dcu_note,
            annual_net_override=defender_dcu_net,
            eff_disc_override=defender_dcu_eff,
        ),
        _row(
            f"TrendAI Vision One ({workstations:,} Essentials @ 65 + {servers:,} Pro @ 300)",
            trend_mixed_annual,
            "Essentials (65) and Pro (300) already include 20-cr XDR (no double-counting).",
        ),
        _row(
            "TrendAI Vision One (All-Essentials @ 65 cr)",
            trend_all_ess_annual,
            f"65 cr/ep/yr. TippingPoint SMS sync needs >={TREND_SMS_DAILY_RESERVE_CREDITS} daily reserve credits.",
        ),
        _row(
            f"TrendAI Vision One (Full XDR Bundle, {blocks}x 500 Mbps)",
            trend_full_xdr_annual,
            f"WS 65 + Srv Pro 300 + Email Pro 105/WS + {blocks}x 14,500 cr NetSensor/Sandbox.",
        ),
        _row(
            "Huntress Managed EDR ($8.99/ep/mo MSRP)",
            huntress_edr_annual,
            "Includes 24/7 human SOC. 50-seat direct min waived via MSP.",
        ),
        _row(
            "Huntress Full MSRP Bundle (EDR + ITDR + SIEM)",
            huntress_bundle_annual,
            f"{total_ep:,} EDR ($8.99) + {workstations:,} ITDR ($4.80) + {total_ep:,} SIEM ($4.00)/mo.",
        ),
        _row(
            "SentinelOne Singularity Complete ($179.99/ep/yr)",
            s1_complete_annual,
            "14-day retention. One-click rollback is Windows-only (VSS).",
        ),
        _row(
            "SentinelOne Singularity Commercial ($229.99/ep/yr)",
            s1_commercial_annual,
            "Adds IDR, 90-day retention, and managed hunting.",
        ),
        _row(
            "CrowdStrike Falcon Enterprise ($184.99/dev/yr)",
            cs_enterprise_annual,
            "Includes OverWatch + 10 GB/day ingest (7-day retention). Excludes Discover/SGNL.",
        ),
    ]
    return rows, dcu_plan


def calculate_all_in_tco(
    endpoints: int,
    ws_ratio: float = DEFAULT_WS_RATIO,
    workstations: int | None = None,
    servers: int | None = None,
    years: int = DEFAULT_YEARS,
    discount_pct: float = 0.0,
    fte_annual_usd: float = DEFAULT_FTE_ANNUAL_USD,
    hours_per_year: float = DEFAULT_HOURS_PER_YEAR,
    net_blocks: int | None = None,
) -> list[AllInRow]:
    """Calculate all-in multi-year TCO (software/infra + loaded FTE labor)."""
    ws, srv = split_endpoints(endpoints, ws_ratio, workstations, servers)
    total_ep = ws + srv
    if years < 1:
        raise ValueError(f"years must be >= 1, got {years}")
    _require_finite("discount_pct", discount_pct)
    if not (0.0 <= discount_pct <= 100.0):
        raise ValueError(f"discount_pct must be in [0.0, 100.0], got {discount_pct}")
    _require_finite("fte_annual_usd", fte_annual_usd)
    if fte_annual_usd < 0:
        raise ValueError(f"fte_annual_usd must be >= 0, got {fte_annual_usd}")
    _require_finite("hours_per_year", hours_per_year)
    if hours_per_year <= 0:
        raise ValueError(f"hours_per_year must be > 0, got {hours_per_year}")

    blocks = default_trend_net_blocks(total_ep) if net_blocks is None else net_blocks
    if blocks < 0:
        raise ValueError(f"net_blocks must be >= 0, got {blocks}")

    disc_factor = 1.0 - (discount_pct / 100.0)
    fte_horizon_usd = fte_annual_usd * years
    year_scale = years / 3.0

    is_anchor = total_ep in SCALE_ANCHORS
    interp_tag = "" if is_anchor else " [interpolated]"

    comm_fte = interpolate_anchor(total_ep, COMMERCIAL_FTE_ANCHORS, floor_below_min=True)
    oc_fte = interpolate_anchor(total_ep, OPENCORE_FTE_ANCHORS, floor_below_min=True)
    diy_fte = interpolate_anchor(total_ep, DIY_FTE_ANCHORS, floor_below_min=True)

    oc_non_fte = (
        interpolate_anchor(total_ep, OPENCORE_NON_FTE_3YR_ANCHORS, floor_below_min=False)
        * year_scale
    )
    diy_infra = (
        interpolate_anchor(total_ep, DIY_INFRA_3YR_ANCHORS, floor_below_min=False)
        * year_scale
    )

    mde_p2_h = ws * MDE_P2_MONTHLY_PER_USER * 12.0 * years
    srv_p1_h = srv * DEFENDER_SRV_P1_HOURLY * hours_per_year * years
    srv_p2_h = srv * DEFENDER_SRV_P2_HOURLY * hours_per_year * years

    cs_h = total_ep * CROWDSTRIKE_ENTERPRISE_ANNUAL * years * disc_factor
    s1_comp_h = total_ep * SENTINELONE_COMPLETE_ANNUAL * years * disc_factor
    s1_comm_h = total_ep * SENTINELONE_COMMERCIAL_ANNUAL * years * disc_factor
    trend_ep_h = total_ep * TREND_ESSENTIALS_CREDITS * TREND_CREDIT_USD * years * disc_factor
    trend_full_h = (
        ws * TREND_ESSENTIALS_CREDITS
        + srv * TREND_PRO_CREDITS
        + ws * TREND_EMAIL_PRO_CREDITS
        + blocks * TREND_NET_BLOCK_CREDITS
    ) * TREND_CREDIT_USD * years * disc_factor

    e5_ws_h = ws * M365_E5_MONTHLY_PER_USER * 12.0 * years * disc_factor
    e5_all_h = total_ep * M365_E5_MONTHLY_PER_USER * 12.0 * years * disc_factor

    def _make(option: str, non_fte: float, fte: float, notes: str) -> AllInRow:
        labor = fte * fte_horizon_usd
        return AllInRow(
            option=option,
            endpoints=total_ep,
            workstations=ws,
            servers=srv,
            years=years,
            ops_fte=fte,
            non_fte_total_usd=non_fte,
            labor_total_usd=labor,
            all_in_total_usd=non_fte + labor,
            notes=notes,
        )

    def_p1_h = (mde_p2_h + srv_p1_h) * disc_factor
    def_p2_h = (mde_p2_h + srv_p2_h) * disc_factor

    return [
        _make(
            "MS Defender (MDE P2 + Srv Plan 1)",
            def_p1_h,
            comm_fte,
            f"List/net lic + {comm_fte:.2f} FTE{interp_tag}",
        ),
        _make(
            "MS Defender (MDE P2 + Srv Plan 2 PAYG)",
            def_p2_h,
            comm_fte,
            f"Incl. 500 MB/srv/day free log ingest{interp_tag}",
        ),
        _make(
            "CrowdStrike Falcon Enterprise",
            cs_h,
            comm_fte,
            f"{discount_pct:g}% lic discount applied{interp_tag}",
        ),
        _make(
            "SentinelOne Singularity Complete",
            s1_comp_h,
            comm_fte,
            f"14-day retention, Win-only VSS rollback{interp_tag}",
        ),
        _make(
            "SentinelOne Singularity Commercial",
            s1_comm_h,
            comm_fte,
            f"IDR + 90-day retention + managed hunting{interp_tag}",
        ),
        _make(
            "TrendAI Vision One (EP Only, 65 cr)",
            trend_ep_h,
            comm_fte,
            f"Essentials includes 20-cr XDR{interp_tag}",
        ),
        _make(
            "TrendAI Vision One (Full XDR Bundle)",
            trend_full_h,
            comm_fte,
            f"{blocks}x 500 Mbps NetSensor/Sandbox {'block' if blocks == 1 else 'blocks'}{interp_tag}",
        ),
        _make(
            "M365 E5 Full Suite (ref., WS users only)",
            e5_ws_h,
            0.0,
            f"Suite ref. excl. labor; all-seat ref. = {fmt_usd(e5_all_h)}",
        ),
        _make(
            "AegisMesh v2 Open-Core (target model)",
            oc_non_fte,
            oc_fte,
            f"Commercial support/infra + {oc_fte:.2f} FTE{interp_tag}",
        ),
        _make(
            "Pure DIY Open Source (excl. paid intel)",
            diy_infra,
            diy_fte,
            f"Infra only + {diy_fte:.2f} FTE{interp_tag}",
        ),
    ]


def calculate_anfw_comparison(
    monthly_tb_values: Sequence[float] = (10.0, 50.0, 100.0),
    az_count: int = 2,
    hours_per_month: float = DEFAULT_HOURS_PER_MONTH,
    years: int = DEFAULT_YEARS,
) -> list[AnfwRow]:
    """Compare AWS Network Firewall + Trend Cloud IPS gross vs. NAT GW waiver net."""
    if az_count < 1:
        raise ValueError(f"az_count must be >= 1, got {az_count}")
    _require_finite("hours_per_month", hours_per_month)
    if hours_per_month <= 0:
        raise ValueError(f"hours_per_month must be > 0, got {hours_per_month}")
    if years < 1:
        raise ValueError(f"years must be >= 1, got {years}")

    months = years * 12
    rows: list[AnfwRow] = []
    for tb in monthly_tb_values:
        _require_finite("monthly_tb", tb)
        if tb < 0:
            raise ValueError(f"monthly_tb must be >= 0, got {tb}")
        gb = tb * 1_000.0
        gib = tb * 1_024.0
        gross_mo = (
            az_count * hours_per_month * ANFW_ENDPOINT_HOURLY
            + gb * (ANFW_DATA_PER_GB + TREND_CLOUD_IPS_PER_GB)
        )
        waiver_mo = (
            az_count * hours_per_month * NAT_GW_HOURLY
            + gb * NAT_GW_DATA_PER_GB
        )
        net_mo = gross_mo - waiver_mo
        reduction_pct = (waiver_mo / gross_mo) * 100.0 if gross_mo > 0 else 0.0
        va_mo = max(0.0, gib - TREND_VA_FREE_GIB_PER_MONTH) * TREND_VA_PER_GIB
        rows.append(
            AnfwRow(
                monthly_tb=tb,
                monthly_gb=gb,
                monthly_gib=gib,
                az_count=az_count,
                gross_monthly_usd=gross_mo,
                gross_horizon_usd=gross_mo * months,
                nat_waiver_monthly_usd=waiver_mo,
                net_monthly_usd=net_mo,
                net_horizon_usd=net_mo * months,
                waiver_reduction_pct=reduction_pct,
                trend_va_monthly_usd=va_mo,
            )
        )
    return rows


def poisson_cache_miss_prob(alerts_per_day: float, ttl_seconds: float) -> float:
    """Compute P(miss) = exp(-lambda * TTL) for Poisson alert arrivals."""
    _require_finite("alerts_per_day", alerts_per_day)
    _require_finite("ttl_seconds", ttl_seconds)
    if alerts_per_day < 0:
        raise ValueError(f"alerts_per_day must be >= 0, got {alerts_per_day}")
    if ttl_seconds < 0:
        raise ValueError(f"ttl_seconds must be >= 0, got {ttl_seconds}")
    if alerts_per_day == 0 or ttl_seconds == 0:
        return 1.0
    arrival_rate_per_sec = alerts_per_day / 86_400.0
    return math.exp(-arrival_rate_per_sec * ttl_seconds)


def calculate_llm_monthly_cost(
    model: LlmModelSpec,
    alerts_per_day: float,
    ttl_seconds: float | None,
    prefix_tokens: int = 6_000,
    fresh_input_tokens: int = 2_000,
    output_tokens: int = 1_000,
    days_per_month: float = DEFAULT_DAYS_PER_MONTH,
    write_multiplier: float | None = None,
    camel_calls_per_alert: float = DEFAULT_CAMEL_CALLS_PER_ALERT,
) -> float:
    """Compute monthly Tier-B triage API spend (USD) for one model.

    Pass ttl_seconds=None to evaluate the naive 100% cache-hit baseline.
    When camel_calls_per_alert > 1 (e.g. 2.0 for separate Q-LLM and P-LLM calls),
    each role keeps an independent system-prompt prefix arriving at alerts_per_day,
    so P(miss) remains poisson_cache_miss_prob(alerts_per_day, ttl_seconds).
    """
    _require_finite("alerts_per_day", alerts_per_day)
    _require_finite("days_per_month", days_per_month)
    _require_finite("camel_calls_per_alert", camel_calls_per_alert)
    if alerts_per_day < 0:
        raise ValueError(f"alerts_per_day must be >= 0, got {alerts_per_day}")
    if days_per_month <= 0:
        raise ValueError(f"days_per_month must be > 0, got {days_per_month}")
    if camel_calls_per_alert <= 0:
        raise ValueError(f"camel_calls_per_alert must be > 0, got {camel_calls_per_alert}")
    if prefix_tokens < 0 or fresh_input_tokens < 0 or output_tokens < 0:
        raise ValueError("Token counts must be non-negative.")

    if ttl_seconds is None:
        p_miss = 0.0
        w_mult = 1.0
    else:
        p_miss = poisson_cache_miss_prob(alerts_per_day, ttl_seconds)
        if write_multiplier is not None:
            _require_finite("write_multiplier", write_multiplier)
            if write_multiplier < 0:
                raise ValueError("write_multiplier must be >= 0")
            w_mult = write_multiplier
        elif ttl_seconds == 0.0:
            w_mult = 1.0  # Caching disabled; standard uncached input rate
        elif ttl_seconds > 300.0:
            w_mult = model.write_mult_1h
        else:
            w_mult = model.write_mult_5m

    prefix_rate = (p_miss * model.input_per_mtok * w_mult) + (
        (1.0 - p_miss) * model.cache_read_per_mtok
    )
    cost_per_alert = (
        prefix_tokens * prefix_rate
        + fresh_input_tokens * model.input_per_mtok
        + output_tokens * model.output_per_mtok
    ) / 1_000_000.0
    _require_finite("cost_per_alert_usd", cost_per_alert)
    total = alerts_per_day * days_per_month * cost_per_alert * camel_calls_per_alert
    _require_finite("monthly_cost_usd", total)
    return 0.0 if total == 0.0 else total


def calculate_cascade_monthly_cost(
    alerts_per_day: float,
    ttl_seconds: float,
    fast_share: float = 0.90,
    fast_model: LlmModelSpec = LLM_MODELS[0],
    strong_model: LlmModelSpec = LLM_MODELS[3],
    prefix_tokens: int = 6_000,
    fresh_input_tokens: int = 2_000,
    output_tokens: int = 1_000,
    days_per_month: float = DEFAULT_DAYS_PER_MONTH,
    camel_calls_per_alert: float = DEFAULT_CAMEL_CALLS_PER_ALERT,
) -> tuple[float, float, float]:
    """Compute exact monthly cost for a two-tier fast/strong LLM cascade.

    Each tier gets its own independent Poisson arrival stream (thinning theorem).
    Returns (fast_cost, strong_cost, total_cost).
    """
    _require_finite("fast_share", fast_share)
    if not (0.0 <= fast_share <= 1.0):
        raise ValueError(f"fast_share must be in [0.0, 1.0], got {fast_share}")
    fast_alerts = alerts_per_day * fast_share
    strong_alerts = alerts_per_day * (1.0 - fast_share)
    fast_cost = calculate_llm_monthly_cost(
        fast_model,
        fast_alerts,
        ttl_seconds,
        prefix_tokens,
        fresh_input_tokens,
        output_tokens,
        days_per_month,
        camel_calls_per_alert=camel_calls_per_alert,
    )
    strong_cost = calculate_llm_monthly_cost(
        strong_model,
        strong_alerts,
        ttl_seconds,
        prefix_tokens,
        fresh_input_tokens,
        output_tokens,
        days_per_month,
        camel_calls_per_alert=camel_calls_per_alert,
    )
    return fast_cost, strong_cost, fast_cost + strong_cost


def calculate_gpu_tco(
    kwh_rate: float = DEFAULT_KWH_RATE,
    pue: float = DEFAULT_PUE,
    hours_per_year: float = DEFAULT_HOURS_PER_YEAR,
    years: int = DEFAULT_YEARS,
) -> tuple[float, list[GpuTcoRow]]:
    """Compute air-gapped self-hosted vLLM GPU hardware + power TCO."""
    _require_finite("kwh_rate", kwh_rate)
    _require_finite("pue", pue)
    _require_finite("hours_per_year", hours_per_year)
    if kwh_rate < 0:
        raise ValueError(f"kwh_rate must be >= 0, got {kwh_rate}")
    if pue < 1.0:
        raise ValueError(f"pue must be >= 1.0, got {pue}")
    if hours_per_year <= 0:
        raise ValueError(f"hours_per_year must be > 0, got {hours_per_year}")
    if years < 1:
        raise ValueError(f"years must be >= 1, got {years}")

    usd_per_kw_yr = kwh_rate * pue * hours_per_year
    months = years * 12
    rows: list[GpuTcoRow] = []
    for spec in GPU_CLUSTERS:
        power_h = spec.avg_power_kw * usd_per_kw_yr * years
        total_h = spec.capex_usd + power_h
        rows.append(
            GpuTcoRow(
                name=spec.name,
                ha=spec.ha,
                models_supported=spec.models_supported,
                throughput_alerts_per_min=spec.throughput_alerts_per_min,
                capex_usd=spec.capex_usd,
                avg_power_kw=spec.avg_power_kw,
                power_horizon_usd=power_h,
                total_horizon_usd=total_h,
                monthly_amortized_usd=total_h / months,
            )
        )
    return usd_per_kw_yr, rows


def calculate_validation_tco(
    hosts: int = DEFAULT_VAL_HOSTS,
    host_monthly_usd: float = DEFAULT_VAL_HOST_MONTHLY_USD,
    campaigns_per_month: float = DEFAULT_VAL_CAMPAIGNS_PER_MONTH,
    input_tokens_per_campaign: int = DEFAULT_VAL_INPUT_TOKENS,
    output_tokens_per_campaign: int = DEFAULT_VAL_OUTPUT_TOKENS,
    years: int = DEFAULT_YEARS,
    ptaas_annual_usd: float | None = None,
) -> list[ValidationCostRow]:
    """Compute Plane 6 autonomous validation compute, token, and optional PTaaS TCO.

    Uses conservative uncached standard API rates for multi-step campaign loops.
    Commercial PTaaS platforms (NodeZero, XBOW, Pentera) are quote-only; pass
    ptaas_annual_usd to include a user-supplied vendor quote without inventing MSRP.
    """
    _require_finite("host_monthly_usd", host_monthly_usd)
    _require_finite("campaigns_per_month", campaigns_per_month)
    if hosts < 0:
        raise ValueError(f"val_hosts must be >= 0, got {hosts}")
    if host_monthly_usd < 0:
        raise ValueError(f"val_host_monthly_usd must be >= 0, got {host_monthly_usd}")
    if campaigns_per_month < 0:
        raise ValueError(f"val_campaigns_per_month must be >= 0, got {campaigns_per_month}")
    if input_tokens_per_campaign < 0 or output_tokens_per_campaign < 0:
        raise ValueError("Validation campaign token counts must be non-negative.")
    if years < 1:
        raise ValueError(f"years must be >= 1, got {years}")
    host_monthly_usd = 0.0 if host_monthly_usd == 0.0 else host_monthly_usd
    campaigns_per_month = 0.0 if campaigns_per_month == 0.0 else campaigns_per_month
    if ptaas_annual_usd is not None:
        _require_finite("ptaas_annual_usd", ptaas_annual_usd)
        if ptaas_annual_usd < 0:
            raise ValueError(f"val_ptaas_annual_usd must be >= 0, got {ptaas_annual_usd}")
        ptaas_annual_usd = 0.0 if ptaas_annual_usd == 0.0 else ptaas_annual_usd

    months = years * 12
    host_mo = _require_finite("host_monthly_usd_total", hosts * host_monthly_usd)
    host_horizon = _require_finite("host_horizon_usd", host_mo * months)
    rows: list[ValidationCostRow] = [
        ValidationCostRow(
            profile="Deterministic OSS (CALDERA / Atomic Red Team)",
            host_monthly_usd=host_mo,
            llm_monthly_usd=0.0,
            ptaas_monthly_usd=0.0,
            total_monthly_usd=host_mo,
            total_horizon_usd=host_horizon,
            notes="Zero LLM token spend; Firecracker KVM host compute only.",
        )
    ]
    for model in LLM_MODELS:
        per_campaign = _require_finite(
            "validation_cost_per_campaign_usd",
            (
                input_tokens_per_campaign * model.input_per_mtok
                + output_tokens_per_campaign * model.output_per_mtok
            )
            / 1_000_000.0,
        )
        llm_mo = _require_finite("llm_monthly_usd", campaigns_per_month * per_campaign)
        total_mo = _require_finite("total_monthly_usd", host_mo + llm_mo)
        total_horizon = _require_finite("total_horizon_usd", total_mo * months)
        rows.append(
            ValidationCostRow(
                profile=f"Agentic OSS runner + {model.name}",
                host_monthly_usd=host_mo,
                llm_monthly_usd=llm_mo,
                ptaas_monthly_usd=0.0,
                total_monthly_usd=total_mo,
                total_horizon_usd=total_horizon,
                notes=(
                    f"Uncached rates ({model.input_per_mtok:g} in / "
                    f"{model.output_per_mtok:g} out $/MTok)."
                ),
            )
        )
    if ptaas_annual_usd is not None:
        ptaas_mo = _require_finite("ptaas_monthly_usd", ptaas_annual_usd / 12.0)
        ptaas_horizon = _require_finite("ptaas_horizon_usd", ptaas_annual_usd * years)
        rows.append(
            ValidationCostRow(
                profile="Commercial PTaaS external API (user quote)",
                host_monthly_usd=0.0,
                llm_monthly_usd=0.0,
                ptaas_monthly_usd=ptaas_mo,
                total_monthly_usd=ptaas_mo,
                total_horizon_usd=ptaas_horizon,
                notes="User-supplied annual quote (excl. optional dedicated thin-client host).",
            )
        )
    return rows


def _md_table(headers: Sequence[str], rows: Sequence[Sequence[str]], alignments: Sequence[str]) -> str:
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(alignments) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def _csv_string(headers: Sequence[str], rows: Iterable[Sequence[object]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(headers)
    for row in rows:
        writer.writerow(row)
    return buf.getvalue().rstrip("\n")


def render_software_markdown(
    workstations: int,
    servers: int,
    years: int,
    discount_pct: float,
    rows: Sequence[SoftwareRow],
    all_in_rows: Sequence[AllInRow],
    fte_annual_usd: float,
    hours_per_month: float = DEFAULT_HOURS_PER_MONTH,
) -> str:
    total_ep = workstations + servers
    hours_per_year = hours_per_month * 12.0
    parts = [
        (
            f"## Software license comparison ({total_ep:,} endpoints: "
            f"{workstations:,} WS / {servers:,} Srv, {years}-year horizon)"
        ),
        "",
        (
            f"Assumptions: {hours_per_month:g} h/mo ({hours_per_year:,.0f} h/yr), "
            f"1 email user per workstation, EA discount `{discount_pct:.1f}%`, "
            f"loaded FTE `{fmt_usd(fte_annual_usd)}/yr`."
        ),
        "",
    ]
    if discount_pct > 0:
        headers = [
            "Platform / configuration",
            "Annual list",
            f"{years}-yr list",
            "Annual net",
            f"{years}-yr net",
            "Notes",
        ]
        align = [":---", "---:", "---:", "---:", "---:", ":---"]
        table_rows = [
            [
                r.platform,
                fmt_usd(r.annual_list_usd),
                fmt_usd(r.horizon_list_usd),
                fmt_usd(r.annual_net_usd),
                f"**{fmt_usd(r.horizon_net_usd)}**",
                r.notes,
            ]
            for r in rows
        ]
    else:
        headers = [
            "Platform / configuration",
            "Annual cost",
            f"{years}-year total",
            "Critical licensing nuance",
        ]
        align = [":---", "---:", "---:", ":---"]
        table_rows = [
            [
                r.platform,
                fmt_usd(r.annual_list_usd),
                f"**{fmt_usd(r.horizon_list_usd)}**",
                r.notes,
            ]
            for r in rows
        ]
    parts.append(_md_table(headers, table_rows, align))

    parts.extend(
        [
            "",
            (
                f"### All-in {years}-year TCO at {total_ep:,} endpoints "
                "(software/infra + loaded FTE labor)"
            ),
            "",
        ]
    )
    ai_headers = [
        "Option",
        "Ops FTE",
        f"Non-FTE ({years} yr)",
        f"Labor ({years} yr)",
        f"All-in ({years} yr)",
        "Notes",
    ]
    ai_align = [":---", "---:", "---:", "---:", "---:", ":---"]
    ai_table = [
        [
            r.option,
            f"{r.ops_fte:.2f}",
            fmt_usd(r.non_fte_total_usd),
            fmt_usd(r.labor_total_usd),
            f"**{fmt_usd(r.all_in_total_usd)}**",
            r.notes,
        ]
        for r in all_in_rows
    ]
    parts.append(_md_table(ai_headers, ai_table, ai_align))
    return "\n".join(parts)


def render_scale_matrix_markdown(
    scales: Sequence[int],
    ws_ratio: float,
    years: int,
    discount_pct: float,
    fte_annual_usd: float,
    matrix_by_scale: dict[int, list[AllInRow]],
    hours_per_month: float = DEFAULT_HOURS_PER_MONTH,
) -> str:
    if not scales:
        raise ValueError("scales must be non-empty")
    ws_pct = round(ws_ratio * 100.0, 4)
    srv_pct = round((1.0 - ws_ratio) * 100.0, 4)
    hours_per_year = hours_per_month * 12.0
    parts = [
        f"## Multi-scale {years}-year all-in TCO matrix (USD)",
        "",
        (
            f"Loaded FTE: `{fmt_usd(fte_annual_usd)}/yr` "
            f"(`{fmt_usd(fte_annual_usd * years)}`/{years} yr). "
            f"Workstation mix: `{ws_pct:g}%` WS / `{srv_pct:g}%` Srv. "
            f"Hours: `{hours_per_month:g} h/mo` (`{hours_per_year:,.0f} h/yr`). "
            f"Commercial license discount: `{discount_pct:.1f}%`."
        ),
        "",
    ]
    headers = [f"Option ({years}-yr totals)"]
    align = [":---"]
    for ep in scales:
        sample = matrix_by_scale[ep][0]
        headers.append(f"{ep:,} ep ({sample.workstations:,} WS / {sample.servers:,} Srv)")
        align.append(":---")

    option_count = len(matrix_by_scale[scales[0]])
    table_rows: list[list[str]] = []
    for idx in range(option_count):
        option_name = matrix_by_scale[scales[0]][idx].option
        display_name = (
            "M365 E5 Full Suite (ref., incl. Office/Copilot)"
            if option_name.startswith("M365 E5")
            else option_name
        )
        row_cells = [display_name]
        for ep in scales:
            item = matrix_by_scale[ep][idx]
            if option_name.startswith("M365 E5"):
                all_seat = (
                    ep * M365_E5_MONTHLY_PER_USER * 12.0 * years * (1.0 - discount_pct / 100.0)
                )
                row_cells.append(
                    f"{fmt_usd(item.non_fte_total_usd)} to {fmt_usd(all_seat)} suite lic"
                )
            else:
                if "DIY" in option_name:
                    label = "infra"
                elif "AegisMesh" in option_name:
                    label = "non-FTE"
                else:
                    label = "lic"
                row_cells.append(
                    f"{fmt_usd(item.non_fte_total_usd)} {label} / "
                    f"**{fmt_usd(item.all_in_total_usd)}**"
                )
        table_rows.append(row_cells)

    parts.append(_md_table(headers, table_rows, align))
    parts.extend(
        [
            "",
            (
                "Note: M365 E5 row shows workstation-user count through all-endpoint "
                "suite license range (excludes ops labor)."
            ),
        ]
    )
    return "\n".join(parts)


def render_anfw_markdown(
    rows: Sequence[AnfwRow],
    years: int,
    hours_per_month: float = DEFAULT_HOURS_PER_MONTH,
) -> str:
    az = rows[0].az_count if rows else 2
    parts = [
        f"## AWS Network Firewall + Trend Cloud IPS ({az} AZ, {hours_per_month:g} h/mo, {years}-year horizon)",
        "",
        (
            "Rates: `$0.395/hr/AZ` + `$0.065/GB` ANFW + `$0.010/GB` Trend Cloud IPS. "
            "NAT GW waiver: `-$0.045/hr/AZ` and `-$0.045/GB`."
        ),
        "",
    ]
    headers = [
        "Monthly traffic",
        "Gross / mo (horizon)",
        "NAT GW waiver / mo",
        "Net incremental / mo (horizon)",
        "Reduction",
        "Trend VA metered / mo",
    ]
    align = [":---", "---:", "---:", "---:", "---:", "---:"]
    table_rows = [
        [
            f"{r.monthly_tb:g} TB/mo",
            f"{fmt_usd(r.gross_monthly_usd, True)} ({fmt_usd(r.gross_horizon_usd)})",
            fmt_usd(-r.nat_waiver_monthly_usd, True),
            f"**{fmt_usd(r.net_monthly_usd, True)}** ({fmt_usd(r.net_horizon_usd)})",
            f"{r.waiver_reduction_pct:.1f}%",
            f"{fmt_usd(r.trend_va_monthly_usd, True)} ({round_half_up_int(r.monthly_gib):,} GiB)",
        ]
        for r in rows
    ]
    parts.append(_md_table(headers, table_rows, align))
    return "\n".join(parts)


def render_llm_markdown(
    prefix_tokens: int,
    fresh_tokens: int,
    output_tokens: int,
    days_per_month: float,
    custom_alerts: float | None = None,
    custom_ttl: float = 300.0,
    camel_calls_per_alert: float = DEFAULT_CAMEL_CALLS_PER_ALERT,
    show_camel_note: bool = False,
) -> str:
    p_miss_100_5m = poisson_cache_miss_prob(100.0, 300.0) * 100.0
    p_miss_100_1h = poisson_cache_miss_prob(100.0, 3_600.0) * 100.0
    hi_out_tokens = 4_000 if output_tokens == 1_000 else output_tokens * 4
    camel_note = (
        f" CaMeL multiplier: `{_fmt_scalar(camel_calls_per_alert)}x` calls/alert "
        "(independent per-prefix cache arrivals)."
        if (show_camel_note or camel_calls_per_alert != DEFAULT_CAMEL_CALLS_PER_ALERT)
        else ""
    )
    parts = [
        "## Tier-B SOC LLM triage monthly costs (Poisson prompt cache)",
        "",
        (
            f"Per alert: `{prefix_tokens:,}` cached prefix + `{fresh_tokens:,}` fresh input + "
            f"`{output_tokens:,}` output tokens (`{days_per_month:g}` days/mo). "
            f"At 100 alerts/day, `P(miss)` is `{p_miss_100_5m:.1f}%` on a 5-min TTL "
            f"and `{p_miss_100_1h:.1f}%` on a 1-hour TTL.{camel_note}"
        ),
        "",
    ]

    if custom_alerts is not None:
        p_miss = poisson_cache_miss_prob(custom_alerts, custom_ttl) * 100.0
        headers = [
            "Model (In/Read/Out $/MTok)",
            "Naive 100% hit",
            f"TTL {custom_ttl:g}s (miss {p_miss:.2f}%)",
            f"4x output ({hi_out_tokens:,} tok)",
        ]
        align = [":---", "---:", "---:", "---:"]
        table_rows = []
        for m in LLM_MODELS:
            naive = calculate_llm_monthly_cost(
                m,
                custom_alerts,
                None,
                prefix_tokens,
                fresh_tokens,
                output_tokens,
                days_per_month,
                camel_calls_per_alert=camel_calls_per_alert,
            )
            actual = calculate_llm_monthly_cost(
                m,
                custom_alerts,
                custom_ttl,
                prefix_tokens,
                fresh_tokens,
                output_tokens,
                days_per_month,
                camel_calls_per_alert=camel_calls_per_alert,
            )
            hi_out = calculate_llm_monthly_cost(
                m,
                custom_alerts,
                custom_ttl,
                prefix_tokens,
                fresh_tokens,
                hi_out_tokens,
                days_per_month,
                camel_calls_per_alert=camel_calls_per_alert,
            )
            table_rows.append([
                f"{m.name} ({m.input_per_mtok:g}/{m.cache_read_per_mtok:g}/{m.output_per_mtok:g})",
                fmt_usd(naive, True),
                f"**{fmt_usd(actual, True)}**",
                fmt_usd(hi_out, True),
            ])
        _f, _s, casc = calculate_cascade_monthly_cost(
            custom_alerts,
            custom_ttl,
            0.90,
            LLM_MODELS[0],
            LLM_MODELS[3],
            prefix_tokens,
            fresh_tokens,
            output_tokens,
            days_per_month,
            camel_calls_per_alert=camel_calls_per_alert,
        )
        _f4, _s4, casc4 = calculate_cascade_monthly_cost(
            custom_alerts,
            custom_ttl,
            0.90,
            LLM_MODELS[0],
            LLM_MODELS[3],
            prefix_tokens,
            fresh_tokens,
            hi_out_tokens,
            days_per_month,
            camel_calls_per_alert=camel_calls_per_alert,
        )
        fn = calculate_llm_monthly_cost(
            LLM_MODELS[0],
            custom_alerts * 0.90,
            None,
            prefix_tokens,
            fresh_tokens,
            output_tokens,
            days_per_month,
            camel_calls_per_alert=camel_calls_per_alert,
        )
        sn = calculate_llm_monthly_cost(
            LLM_MODELS[3],
            custom_alerts * 0.10,
            None,
            prefix_tokens,
            fresh_tokens,
            output_tokens,
            days_per_month,
            camel_calls_per_alert=camel_calls_per_alert,
        )
        table_rows.append([
            "90% Haiku + 10% Sonnet cascade",
            fmt_usd(fn + sn, True),
            f"**{fmt_usd(casc, True)}**",
            fmt_usd(casc4, True),
        ])
        parts.append(f"Point estimate at `{custom_alerts:g}` alerts/day:")
        parts.append("")
        parts.append(_md_table(headers, table_rows, align))
        return "\n".join(parts)

    out_label = (
        "1k / 4k out" if output_tokens == 1_000 else f"{output_tokens:,} / {hi_out_tokens:,} out"
    )
    headers = [
        "Model (In/Read/Out $/MTok)",
        "100/day naive",
        "100/day 5m TTL",
        "100/day 1h TTL",
        "2,500/day (5m TTL)",
        f"10,000/day ({out_label})",
    ]
    align = [":---", "---:", "---:", "---:", "---:", "---:"]
    table_rows = []
    for m in LLM_MODELS:
        c100_n = calculate_llm_monthly_cost(
            m,
            100.0,
            None,
            prefix_tokens,
            fresh_tokens,
            output_tokens,
            days_per_month,
            camel_calls_per_alert=camel_calls_per_alert,
        )
        c100_5 = calculate_llm_monthly_cost(
            m,
            100.0,
            300.0,
            prefix_tokens,
            fresh_tokens,
            output_tokens,
            days_per_month,
            camel_calls_per_alert=camel_calls_per_alert,
        )
        c100_1h = calculate_llm_monthly_cost(
            m,
            100.0,
            3_600.0,
            prefix_tokens,
            fresh_tokens,
            output_tokens,
            days_per_month,
            camel_calls_per_alert=camel_calls_per_alert,
        )
        c2500_5 = calculate_llm_monthly_cost(
            m,
            2_500.0,
            300.0,
            prefix_tokens,
            fresh_tokens,
            output_tokens,
            days_per_month,
            camel_calls_per_alert=camel_calls_per_alert,
        )
        c10k_1k = calculate_llm_monthly_cost(
            m,
            10_000.0,
            300.0,
            prefix_tokens,
            fresh_tokens,
            output_tokens,
            days_per_month,
            camel_calls_per_alert=camel_calls_per_alert,
        )
        c10k_4k = calculate_llm_monthly_cost(
            m,
            10_000.0,
            300.0,
            prefix_tokens,
            fresh_tokens,
            hi_out_tokens,
            days_per_month,
            camel_calls_per_alert=camel_calls_per_alert,
        )
        table_rows.append([
            f"{m.name} ({m.input_per_mtok:g}/{m.cache_read_per_mtok:g}/{m.output_per_mtok:g})",
            fmt_usd(c100_n, True),
            fmt_usd(c100_5, True),
            fmt_usd(c100_1h, True),
            fmt_usd(c2500_5, True),
            f"{fmt_usd(c10k_1k)} / {fmt_usd(c10k_4k)}",
        ])

    _, _, casc_2500_5m = calculate_cascade_monthly_cost(
        2_500.0,
        300.0,
        0.90,
        LLM_MODELS[0],
        LLM_MODELS[3],
        prefix_tokens,
        fresh_tokens,
        output_tokens,
        days_per_month,
        camel_calls_per_alert=camel_calls_per_alert,
    )
    _, _, casc_2500_1h = calculate_cascade_monthly_cost(
        2_500.0,
        3_600.0,
        0.90,
        LLM_MODELS[0],
        LLM_MODELS[3],
        prefix_tokens,
        fresh_tokens,
        output_tokens,
        days_per_month,
        camel_calls_per_alert=camel_calls_per_alert,
    )
    table_rows.append([
        "90% Haiku + 10% Sonnet cascade",
        "n/a",
        "n/a",
        "n/a",
        f"{fmt_usd(casc_2500_5m, True)} (5m) / {fmt_usd(casc_2500_1h, True)} (1h)",
        "n/a",
    ])
    parts.append(_md_table(headers, table_rows, align))
    if (
        prefix_tokens == 6_000
        and fresh_tokens == 2_000
        and output_tokens == 1_000
        and days_per_month == DEFAULT_DAYS_PER_MONTH
        and camel_calls_per_alert == DEFAULT_CAMEL_CALLS_PER_ALERT
    ):
        parts.extend(
            [
                "",
                (
                    "Note: Exact Poisson thinning on both tiers yields $206.15/mo for the "
                    "2,500/day 5m TTL cascade ($0.02 above rounding Haiku's 0.04% miss tail to zero)."
                ),
            ]
        )
    return "\n".join(parts)


def render_gpu_markdown(
    usd_per_kw_yr: float,
    rows: Sequence[GpuTcoRow],
    kwh_rate: float,
    pue: float,
    years: int,
) -> str:
    parts = [
        f"## Air-gapped self-hosted vLLM GPU TCO ({years}-year horizon, excl. MLOps SRE)",
        "",
        (
            f"Power assumptions: `${_fmt_rate(kwh_rate)}/kWh`, "
            f"`{_fmt_rate(pue)} PUE` = `{fmt_usd(usd_per_kw_yr, True)}/kW-yr`."
        ),
        "",
    ]
    headers = [
        "Cluster",
        "Models",
        "Throughput (alerts/min)",
        "CapEx (est.)",
        f"Power ({years} yr)",
        f"Total ({years} yr)",
        "Amortized / mo",
    ]
    align = [":---", ":---", ":---", "---:", "---:", "---:", "---:"]
    table_rows = [
        [
            r.name,
            r.models_supported,
            r.throughput_alerts_per_min,
            fmt_usd(r.capex_usd),
            fmt_usd(r.power_horizon_usd),
            f"**{fmt_usd(r.total_horizon_usd)}**",
            fmt_usd(r.monthly_amortized_usd),
        ]
        for r in rows
    ]
    parts.append(_md_table(headers, table_rows, align))
    return "\n".join(parts)


def render_validation_markdown(
    rows: Sequence[ValidationCostRow],
    hosts: int,
    host_monthly_usd: float,
    campaigns_per_month: float,
    input_tokens_per_campaign: int,
    output_tokens_per_campaign: int,
    years: int,
) -> str:
    host_word = "host" if hosts == 1 else "hosts"
    camp_word = "campaign/mo" if campaigns_per_month == 1 else "campaigns/mo"
    parts = [
        f"## Plane 6 autonomous validation cost model ({years}-year horizon, ADR 0004)",
        "",
        (
            f"Assumptions: `{hosts:,}` Firecracker KVM {host_word} at "
            f"`{fmt_usd(host_monthly_usd, True)}/host/mo` (reference estimate), "
            f"`{_fmt_scalar(campaigns_per_month)}` {camp_word}, "
            f"`{input_tokens_per_campaign:,}` input + "
            f"`{output_tokens_per_campaign:,}` output tokens/campaign."
        ),
        "",
    ]
    headers = [
        "Validation profile",
        "Host / mo",
        "LLM / mo",
        "PTaaS quote / mo",
        "Total / mo",
        f"Total ({years} yr)",
        "Notes",
    ]
    align = [":---", "---:", "---:", "---:", "---:", "---:", ":---"]
    table_rows = [
        [
            r.profile,
            fmt_usd(r.host_monthly_usd, True),
            fmt_usd(r.llm_monthly_usd, True),
            fmt_usd(r.ptaas_monthly_usd, True),
            f"**{fmt_usd(r.total_monthly_usd, True)}**",
            f"**{fmt_usd(r.total_horizon_usd)}**",
            r.notes,
        ]
        for r in rows
    ]
    parts.append(_md_table(headers, table_rows, align))
    return "\n".join(parts)


def _parse_int_csv(raw: str) -> list[int]:
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts:
        raise ValueError("Expected at least one integer value.")
    values = [int(p) for p in parts]
    if any(v < 1 for v in values):
        raise ValueError("All endpoint scale values must be >= 1.")
    seen: set[int] = set()
    for v in values:
        if v in seen:
            raise ValueError(f"Duplicate endpoint scale value: {v}")
        seen.add(v)
    return values


def _parse_float_csv(raw: str) -> list[float]:
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts:
        raise ValueError("Expected at least one numeric value.")
    values = [float(p) for p in parts]
    seen: set[float] = set()
    for v in values:
        _require_finite("csv_value", v)
        if v < 0:
            raise ValueError(f"Values must be >= 0, got {v}")
        if v in seen:
            raise ValueError(f"Duplicate numeric value: {v:g}")
        seen.add(v)
    return values


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="AegisMesh v2 reproducible 3-year TCO and Poisson LLM prompt-cache calculator."
    )
    parser.add_argument(
        "--endpoints", type=int, default=None, help="Total endpoints (default: 1000)."
    )
    parser.add_argument(
        "--ws-ratio",
        type=float,
        default=DEFAULT_WS_RATIO,
        help="Workstation share in [0, 1] (default: 0.80).",
    )
    parser.add_argument(
        "--workstations",
        type=int,
        default=None,
        help="Explicit workstation count (requires --servers).",
    )
    parser.add_argument(
        "--servers",
        type=int,
        default=None,
        help="Explicit server count (requires --workstations).",
    )
    parser.add_argument(
        "--discount",
        type=float,
        default=0.0,
        help="Commercial license EA discount percent in [0, 100] (default: 0).",
    )
    parser.add_argument(
        "--years", type=int, default=DEFAULT_YEARS, help="Analysis horizon in years (default: 3)."
    )
    parser.add_argument(
        "--fte-rate",
        type=float,
        default=DEFAULT_FTE_ANNUAL_USD,
        help="Loaded annual FTE cost USD (default: 180000).",
    )
    parser.add_argument(
        "--net-blocks",
        type=int,
        default=None,
        help="Override TrendAI 500 Mbps NetSensor/Sandbox block count.",
    )
    parser.add_argument(
        "--scale-matrix",
        action="store_true",
        help="Output multi-scale all-in matrix plus ANFW, LLM, and GPU tables.",
    )
    parser.add_argument(
        "--scales",
        type=str,
        default="250,2500,15000",
        help="Comma-separated unique endpoint counts for --scale-matrix.",
    )
    parser.add_argument(
        "--anfw",
        action="store_true",
        help="Include AWS Network Firewall + Trend Cloud IPS comparison.",
    )
    parser.add_argument(
        "--anfw-tb",
        type=str,
        default="10,50,100",
        help="Comma-separated unique monthly TB volumes for ANFW.",
    )
    parser.add_argument(
        "--anfw-az", type=int, default=2, help="Availability Zone count for ANFW (default: 2)."
    )
    parser.add_argument(
        "--hours-per-month",
        type=float,
        default=DEFAULT_HOURS_PER_MONTH,
        help="Hours per month (default: 730).",
    )
    parser.add_argument(
        "--llm", action="store_true", help="Include Tier-B SOC LLM Poisson prompt-cache table."
    )
    parser.add_argument(
        "--alerts-per-day",
        type=float,
        default=None,
        help="Point-estimate alert volume per day for LLM triage.",
    )
    parser.add_argument(
        "--ttl-seconds",
        type=float,
        default=300.0,
        help="Prompt-cache TTL seconds for --alerts-per-day (default: 300).",
    )
    parser.add_argument(
        "--prefix-tokens",
        type=int,
        default=6_000,
        help="Cached prefix tokens per alert (default: 6000).",
    )
    parser.add_argument(
        "--fresh-tokens",
        type=int,
        default=2_000,
        help="Fresh input tokens per alert (default: 2000).",
    )
    parser.add_argument(
        "--output-tokens",
        type=int,
        default=1_000,
        help="Output tokens per alert (default: 1000).",
    )
    parser.add_argument(
        "--days-per-month",
        type=float,
        default=DEFAULT_DAYS_PER_MONTH,
        help="Days per month for LLM triage (default: 30).",
    )
    parser.add_argument(
        "--camel-calls-per-alert",
        type=float,
        default=None,
        help="CaMeL dual-LLM calls/alert multiplier > 0 (default: 1.0; e.g. 2.0).",
    )
    parser.add_argument(
        "--gpu", action="store_true", help="Include air-gapped self-hosted GPU TCO table."
    )
    parser.add_argument(
        "--kwh-rate",
        type=float,
        default=DEFAULT_KWH_RATE,
        help="Electricity rate USD/kWh (default: 0.12).",
    )
    parser.add_argument(
        "--pue", type=float, default=DEFAULT_PUE, help="Datacenter PUE >= 1.0 (default: 1.4)."
    )
    parser.add_argument(
        "--validation",
        action="store_true",
        help="Include opt-in Plane 6 Firecracker autonomous validation cost model.",
    )
    parser.add_argument(
        "--val-hosts",
        type=int,
        default=None,
        help="Firecracker KVM runner host count (default: 1).",
    )
    parser.add_argument(
        "--val-host-monthly-usd",
        type=float,
        default=None,
        help="Monthly cost USD per Firecracker KVM host (default: 350.0).",
    )
    parser.add_argument(
        "--val-campaigns-per-month",
        type=float,
        default=None,
        help="Autonomous validation campaigns per month (default: 4.0).",
    )
    parser.add_argument(
        "--val-input-tokens",
        type=int,
        default=None,
        help="Uncached input tokens per agentic validation campaign (default: 1500000).",
    )
    parser.add_argument(
        "--val-output-tokens",
        type=int,
        default=None,
        help="Output tokens per agentic validation campaign (default: 300000).",
    )
    parser.add_argument(
        "--val-ptaas-annual-usd",
        type=float,
        default=None,
        help="Optional user-supplied annual commercial PTaaS quote USD.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Output all sections (endpoint comparison, scale matrix, ANFW, LLM, GPU).",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "csv", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        explicit_camel = args.camel_calls_per_alert is not None
        camel_mult = (
            DEFAULT_CAMEL_CALLS_PER_ALERT
            if args.camel_calls_per_alert is None
            else args.camel_calls_per_alert
        )
        _require_finite("camel_calls_per_alert", camel_mult)
        if camel_mult <= 0:
            raise ValueError(f"camel_calls_per_alert must be > 0, got {camel_mult}")
        explicit_val = args.validation or any(
            opt is not None
            for opt in (
                args.val_hosts,
                args.val_host_monthly_usd,
                args.val_campaigns_per_month,
                args.val_input_tokens,
                args.val_output_tokens,
                args.val_ptaas_annual_usd,
            )
        )
        explicit_ws_srv = args.workstations is not None or args.servers is not None
        explicit_ep = args.endpoints is not None or explicit_ws_srv
        explicit_sub = (
            args.scale_matrix
            or args.anfw
            or args.llm
            or args.gpu
            or args.all
            or explicit_val
            or explicit_camel
            or (args.alerts_per_day is not None)
        )
        if explicit_ws_srv and args.scale_matrix and not args.all:
            raise ValueError(
                "Use --ws-ratio with --scale-matrix, or add --all to include a custom endpoint table."
            )
        if explicit_ws_srv and args.endpoints is not None:
            ws_check, srv_check = split_endpoints(
                args.endpoints, args.ws_ratio, args.workstations, args.servers
            )
            if ws_check + srv_check != args.endpoints:
                raise ValueError(
                    f"--endpoints ({args.endpoints}) does not match "
                    f"--workstations + --servers ({ws_check + srv_check})."
                )

        endpoints_val = 1_000 if args.endpoints is None else args.endpoints
        hours_per_year = args.hours_per_month * 12.0
        show_software = args.all or explicit_ep or (not explicit_sub)
        show_scale = args.all or args.scale_matrix
        show_anfw = args.all or args.scale_matrix or args.anfw
        show_llm = (
            args.all
            or args.scale_matrix
            or args.llm
            or explicit_camel
            or (args.alerts_per_day is not None)
        )
        show_gpu = args.all or args.scale_matrix or args.gpu
        show_validation = explicit_val

        payload: dict[str, object] = {}
        md_blocks: list[str] = []
        csv_blocks: list[str] = []

        if show_software:
            ws, srv = split_endpoints(
                endpoints_val, args.ws_ratio, args.workstations, args.servers
            )
            sw_rows, dcu_plan = calculate_software_comparison(
                ws, srv, args.years, args.discount, hours_per_year, args.net_blocks
            )
            ai_rows = calculate_all_in_tco(
                ws + srv,
                args.ws_ratio,
                ws,
                srv,
                args.years,
                args.discount,
                args.fte_rate,
                hours_per_year,
                args.net_blocks,
            )
            payload["software_comparison"] = {
                "endpoints": ws + srv,
                "workstations": ws,
                "servers": srv,
                "years": args.years,
                "discount_pct": args.discount,
                "defender_dcu_plan": asdict(dcu_plan),
                "rows": [asdict(r) for r in sw_rows],
                "all_in_rows": [asdict(r) for r in ai_rows],
            }
            md_blocks.append(
                render_software_markdown(
                    ws,
                    srv,
                    args.years,
                    args.discount,
                    sw_rows,
                    ai_rows,
                    args.fte_rate,
                    args.hours_per_month,
                )
            )
            csv_blocks.append(
                _csv_string(
                    [
                        "section",
                        "platform",
                        "annual_list_usd",
                        "horizon_list_usd",
                        "annual_net_usd",
                        "horizon_net_usd",
                        "discount_pct",
                        "notes",
                    ],
                    [
                        [
                            "software",
                            r.platform,
                            f"{r.annual_list_usd:.2f}",
                            f"{r.horizon_list_usd:.2f}",
                            f"{r.annual_net_usd:.2f}",
                            f"{r.horizon_net_usd:.2f}",
                            f"{r.discount_applied_pct:.2f}",
                            r.notes,
                        ]
                        for r in sw_rows
                    ],
                )
            )

        if show_scale:
            scales = _parse_int_csv(args.scales)
            matrix: dict[int, list[AllInRow]] = {
                ep: calculate_all_in_tco(
                    ep,
                    args.ws_ratio,
                    None,
                    None,
                    args.years,
                    args.discount,
                    args.fte_rate,
                    hours_per_year,
                    args.net_blocks,
                )
                for ep in scales
            }
            payload["scale_matrix"] = {
                str(ep): [asdict(r) for r in rows] for ep, rows in matrix.items()
            }
            md_blocks.append(
                render_scale_matrix_markdown(
                    scales,
                    args.ws_ratio,
                    args.years,
                    args.discount,
                    args.fte_rate,
                    matrix,
                    args.hours_per_month,
                )
            )
            csv_rows: list[list[object]] = []
            for ep in scales:
                for r in matrix[ep]:
                    csv_rows.append([
                        "scale_matrix",
                        ep,
                        r.workstations,
                        r.servers,
                        r.option,
                        f"{r.ops_fte:.2f}",
                        f"{r.non_fte_total_usd:.2f}",
                        f"{r.labor_total_usd:.2f}",
                        f"{r.all_in_total_usd:.2f}",
                    ])
            csv_blocks.append(
                _csv_string(
                    [
                        "section",
                        "endpoints",
                        "workstations",
                        "servers",
                        "option",
                        "ops_fte",
                        "non_fte_usd",
                        "labor_usd",
                        "all_in_usd",
                    ],
                    csv_rows,
                )
            )

        if show_anfw:
            tb_vals = _parse_float_csv(args.anfw_tb)
            anfw_rows = calculate_anfw_comparison(
                tb_vals, args.anfw_az, args.hours_per_month, args.years
            )
            payload["anfw"] = [asdict(r) for r in anfw_rows]
            md_blocks.append(render_anfw_markdown(anfw_rows, args.years, args.hours_per_month))
            csv_blocks.append(
                _csv_string(
                    [
                        "section",
                        "monthly_tb",
                        "az_count",
                        "gross_monthly_usd",
                        "gross_horizon_usd",
                        "nat_waiver_monthly_usd",
                        "net_monthly_usd",
                        "net_horizon_usd",
                        "waiver_reduction_pct",
                        "trend_va_monthly_usd",
                    ],
                    [
                        [
                            "anfw",
                            f"{r.monthly_tb:g}",
                            r.az_count,
                            f"{r.gross_monthly_usd:.2f}",
                            f"{r.gross_horizon_usd:.2f}",
                            f"{round_half_up_cents(-r.nat_waiver_monthly_usd):.2f}",
                            f"{r.net_monthly_usd:.2f}",
                            f"{r.net_horizon_usd:.2f}",
                            f"{r.waiver_reduction_pct:.2f}",
                            f"{r.trend_va_monthly_usd:.2f}",
                        ]
                        for r in anfw_rows
                    ],
                )
            )

        if show_llm:
            hi_out_tokens = 4_000 if args.output_tokens == 1_000 else args.output_tokens * 4
            llm_entries: list[dict[str, object]] = []
            volumes = (
                [args.alerts_per_day]
                if args.alerts_per_day is not None
                else [100.0, 2_500.0, 10_000.0]
            )
            for vol in volumes:
                for m in LLM_MODELS:
                    llm_entries.append({
                        "model": m.name,
                        "alerts_per_day": vol,
                        "output_tokens": args.output_tokens,
                        "high_output_tokens": hi_out_tokens,
                        "custom_ttl_seconds": args.ttl_seconds,
                        "naive_monthly_usd": round_half_up_cents(
                            calculate_llm_monthly_cost(
                                m,
                                vol,
                                None,
                                args.prefix_tokens,
                                args.fresh_tokens,
                                args.output_tokens,
                                args.days_per_month,
                                camel_calls_per_alert=camel_mult,
                            )
                        ),
                        "ttl_5m_monthly_usd": round_half_up_cents(
                            calculate_llm_monthly_cost(
                                m,
                                vol,
                                300.0,
                                args.prefix_tokens,
                                args.fresh_tokens,
                                args.output_tokens,
                                args.days_per_month,
                                camel_calls_per_alert=camel_mult,
                            )
                        ),
                        "ttl_1h_monthly_usd": round_half_up_cents(
                            calculate_llm_monthly_cost(
                                m,
                                vol,
                                3_600.0,
                                args.prefix_tokens,
                                args.fresh_tokens,
                                args.output_tokens,
                                args.days_per_month,
                                camel_calls_per_alert=camel_mult,
                            )
                        ),
                        "ttl_custom_monthly_usd": round_half_up_cents(
                            calculate_llm_monthly_cost(
                                m,
                                vol,
                                args.ttl_seconds,
                                args.prefix_tokens,
                                args.fresh_tokens,
                                args.output_tokens,
                                args.days_per_month,
                                camel_calls_per_alert=camel_mult,
                            )
                        ),
                        "ttl_5m_high_out_monthly_usd": round_half_up_cents(
                            calculate_llm_monthly_cost(
                                m,
                                vol,
                                300.0,
                                args.prefix_tokens,
                                args.fresh_tokens,
                                hi_out_tokens,
                                args.days_per_month,
                                camel_calls_per_alert=camel_mult,
                            )
                        ),
                        "ttl_custom_high_out_monthly_usd": round_half_up_cents(
                            calculate_llm_monthly_cost(
                                m,
                                vol,
                                args.ttl_seconds,
                                args.prefix_tokens,
                                args.fresh_tokens,
                                hi_out_tokens,
                                args.days_per_month,
                                camel_calls_per_alert=camel_mult,
                            )
                        ),
                    })
            _, _, c5 = calculate_cascade_monthly_cost(
                2_500.0,
                300.0,
                0.90,
                LLM_MODELS[0],
                LLM_MODELS[3],
                args.prefix_tokens,
                args.fresh_tokens,
                args.output_tokens,
                args.days_per_month,
                camel_calls_per_alert=camel_mult,
            )
            _, _, c1h = calculate_cascade_monthly_cost(
                2_500.0,
                3_600.0,
                0.90,
                LLM_MODELS[0],
                LLM_MODELS[3],
                args.prefix_tokens,
                args.fresh_tokens,
                args.output_tokens,
                args.days_per_month,
                camel_calls_per_alert=camel_mult,
            )
            llm_payload: dict[str, object] = {
                "models": llm_entries,
                "cascade_90_10_2500_day_5m_usd": round_half_up_cents(c5),
                "cascade_90_10_2500_day_1h_usd": round_half_up_cents(c1h),
            }
            if explicit_camel:
                llm_payload["camel_calls_per_alert"] = camel_mult
            casc_vol = args.alerts_per_day if args.alerts_per_day is not None else 2_500.0
            casc_naive = calculate_llm_monthly_cost(
                LLM_MODELS[0],
                casc_vol * 0.90,
                None,
                args.prefix_tokens,
                args.fresh_tokens,
                args.output_tokens,
                args.days_per_month,
                camel_calls_per_alert=camel_mult,
            ) + calculate_llm_monthly_cost(
                LLM_MODELS[3],
                casc_vol * 0.10,
                None,
                args.prefix_tokens,
                args.fresh_tokens,
                args.output_tokens,
                args.days_per_month,
                camel_calls_per_alert=camel_mult,
            )
            _, _, casc_5m = calculate_cascade_monthly_cost(
                casc_vol,
                300.0,
                0.90,
                LLM_MODELS[0],
                LLM_MODELS[3],
                args.prefix_tokens,
                args.fresh_tokens,
                args.output_tokens,
                args.days_per_month,
                camel_calls_per_alert=camel_mult,
            )
            _, _, casc_1h = calculate_cascade_monthly_cost(
                casc_vol,
                3_600.0,
                0.90,
                LLM_MODELS[0],
                LLM_MODELS[3],
                args.prefix_tokens,
                args.fresh_tokens,
                args.output_tokens,
                args.days_per_month,
                camel_calls_per_alert=camel_mult,
            )
            _, _, casc_custom = calculate_cascade_monthly_cost(
                casc_vol,
                args.ttl_seconds,
                0.90,
                LLM_MODELS[0],
                LLM_MODELS[3],
                args.prefix_tokens,
                args.fresh_tokens,
                args.output_tokens,
                args.days_per_month,
                camel_calls_per_alert=camel_mult,
            )
            hi_ttl = args.ttl_seconds if args.alerts_per_day is not None else 300.0
            _, _, casc_hi = calculate_cascade_monthly_cost(
                casc_vol,
                hi_ttl,
                0.90,
                LLM_MODELS[0],
                LLM_MODELS[3],
                args.prefix_tokens,
                args.fresh_tokens,
                hi_out_tokens,
                args.days_per_month,
                camel_calls_per_alert=camel_mult,
            )
            if args.alerts_per_day is not None:
                llm_payload["cascade_90_10_custom"] = {
                    "alerts_per_day": args.alerts_per_day,
                    "ttl_seconds": args.ttl_seconds,
                    "output_tokens": args.output_tokens,
                    "high_output_tokens": hi_out_tokens,
                    "naive_monthly_usd": round_half_up_cents(casc_naive),
                    "ttl_custom_monthly_usd": round_half_up_cents(casc_custom),
                    "ttl_custom_high_out_monthly_usd": round_half_up_cents(casc_hi),
                }
            payload["llm_triage"] = llm_payload
            md_blocks.append(
                render_llm_markdown(
                    args.prefix_tokens,
                    args.fresh_tokens,
                    args.output_tokens,
                    args.days_per_month,
                    args.alerts_per_day,
                    args.ttl_seconds,
                    camel_mult,
                    show_camel_note=explicit_camel,
                )
            )
            hi_key = (
                "ttl_custom_high_out_monthly_usd"
                if args.alerts_per_day is not None
                else "ttl_5m_high_out_monthly_usd"
            )
            llm_csv_headers = [
                "section",
                "model",
                "alerts_per_day",
                "naive_monthly_usd",
                "ttl_5m_monthly_usd",
                "ttl_1h_monthly_usd",
                "custom_ttl_seconds",
                "ttl_custom_monthly_usd",
                "high_output_tokens",
                "high_out_monthly_usd",
            ]
            llm_csv_rows: list[list[object]] = [
                [
                    "llm",
                    e["model"],
                    e["alerts_per_day"],
                    f"{e['naive_monthly_usd']:.2f}",
                    f"{e['ttl_5m_monthly_usd']:.2f}",
                    f"{e['ttl_1h_monthly_usd']:.2f}",
                    f"{args.ttl_seconds:g}",
                    f"{e['ttl_custom_monthly_usd']:.2f}",
                    hi_out_tokens,
                    f"{e[hi_key]:.2f}",
                ]
                for e in llm_entries
            ]
            llm_csv_rows.append([
                "llm",
                "90% Haiku + 10% Sonnet cascade",
                casc_vol,
                f"{round_half_up_cents(casc_naive):.2f}",
                f"{round_half_up_cents(casc_5m):.2f}",
                f"{round_half_up_cents(casc_1h):.2f}",
                f"{args.ttl_seconds:g}",
                f"{round_half_up_cents(casc_custom):.2f}",
                hi_out_tokens,
                f"{round_half_up_cents(casc_hi):.2f}",
            ])
            if explicit_camel:
                llm_csv_headers.append("camel_calls_per_alert")
                camel_str = _fmt_scalar(camel_mult)
                for row in llm_csv_rows:
                    row.append(camel_str)
            csv_blocks.append(_csv_string(llm_csv_headers, llm_csv_rows))

        if show_gpu:
            usd_kw_yr, gpu_rows = calculate_gpu_tco(
                args.kwh_rate, args.pue, hours_per_year, args.years
            )
            payload["gpu_tco"] = {
                "usd_per_kw_yr": round_half_up_cents(usd_kw_yr),
                "rows": [asdict(r) for r in gpu_rows],
            }
            md_blocks.append(
                render_gpu_markdown(usd_kw_yr, gpu_rows, args.kwh_rate, args.pue, args.years)
            )
            csv_blocks.append(
                _csv_string(
                    [
                        "section",
                        "cluster",
                        "ha",
                        "capex_usd",
                        "avg_power_kw",
                        "power_horizon_usd",
                        "total_horizon_usd",
                        "monthly_amortized_usd",
                    ],
                    [
                        [
                            "gpu",
                            r.name,
                            str(r.ha).lower(),
                            f"{r.capex_usd:.2f}",
                            f"{r.avg_power_kw:.2f}",
                            f"{r.power_horizon_usd:.2f}",
                            f"{r.total_horizon_usd:.2f}",
                            f"{r.monthly_amortized_usd:.2f}",
                        ]
                        for r in gpu_rows
                    ],
                )
            )

        if show_validation:
            val_hosts = DEFAULT_VAL_HOSTS if args.val_hosts is None else args.val_hosts
            val_host_mo = (
                DEFAULT_VAL_HOST_MONTHLY_USD
                if args.val_host_monthly_usd is None
                else (0.0 if args.val_host_monthly_usd == 0.0 else args.val_host_monthly_usd)
            )
            val_campaigns = (
                DEFAULT_VAL_CAMPAIGNS_PER_MONTH
                if args.val_campaigns_per_month is None
                else (0.0 if args.val_campaigns_per_month == 0.0 else args.val_campaigns_per_month)
            )
            val_in_tok = (
                DEFAULT_VAL_INPUT_TOKENS if args.val_input_tokens is None else args.val_input_tokens
            )
            val_out_tok = (
                DEFAULT_VAL_OUTPUT_TOKENS
                if args.val_output_tokens is None
                else args.val_output_tokens
            )
            val_ptaas = (
                None
                if args.val_ptaas_annual_usd is None
                else (0.0 if args.val_ptaas_annual_usd == 0.0 else args.val_ptaas_annual_usd)
            )
            val_rows = calculate_validation_tco(
                val_hosts,
                val_host_mo,
                val_campaigns,
                val_in_tok,
                val_out_tok,
                args.years,
                val_ptaas,
            )
            payload["validation"] = {
                "years": args.years,
                "hosts": val_hosts,
                "host_monthly_usd": val_host_mo,
                "campaigns_per_month": val_campaigns,
                "input_tokens_per_campaign": val_in_tok,
                "output_tokens_per_campaign": val_out_tok,
                "ptaas_annual_usd": val_ptaas,
                "rows": [asdict(r) for r in val_rows],
            }
            md_blocks.append(
                render_validation_markdown(
                    val_rows,
                    val_hosts,
                    val_host_mo,
                    val_campaigns,
                    val_in_tok,
                    val_out_tok,
                    args.years,
                )
            )
            csv_blocks.append(
                _csv_string(
                    [
                        "section",
                        "profile",
                        "host_monthly_usd",
                        "llm_monthly_usd",
                        "ptaas_monthly_usd",
                        "total_monthly_usd",
                        "total_horizon_usd",
                        "notes",
                    ],
                    [
                        [
                            "validation",
                            r.profile,
                            f"{round_half_up_cents(r.host_monthly_usd):.2f}",
                            f"{round_half_up_cents(r.llm_monthly_usd):.2f}",
                            f"{round_half_up_cents(r.ptaas_monthly_usd):.2f}",
                            f"{round_half_up_cents(r.total_monthly_usd):.2f}",
                            f"{round_half_up_cents(r.total_horizon_usd):.2f}",
                            r.notes,
                        ]
                        for r in val_rows
                    ],
                )
            )

        if args.format == "markdown":
            print("\n\n".join(md_blocks))
        elif args.format == "csv":
            print("\n\n".join(csv_blocks))
        else:
            print(json.dumps(payload, indent=2, allow_nan=False))
        return 0
    except (ValueError, OverflowError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
