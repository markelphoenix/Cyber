"""Unit and CLI tests for tools/tco_calculator.py.

Verifies every published December 2026 reference figure from the AegisMesh v2
design plan alongside edge cases, DP optimizer optimality, and CLI formats.
"""

from __future__ import annotations

import csv
import io
import json
import math
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))

import tco_calculator as calc  # noqa: E402


class TestSoftwareComparison1000Endpoints:
    """Section 6.1: 1,000 endpoints (800 WS + 200 Srv), 3-year list prices."""

    def test_reference_totals(self) -> None:
        rows, dcu = calc.calculate_software_comparison(workstations=800, servers=200)

        def find(substr: str) -> calc.SoftwareRow:
            matches = [r for r in rows if substr in r.platform]
            assert len(matches) == 1, f"Expected 1 match for {substr!r}, got {len(matches)}"
            return matches[0]

        def_p1 = find("Srv Plan 1")
        assert calc.round_half_up_int(def_p1.annual_list_usd) == 61_693
        assert calc.round_half_up_int(def_p1.horizon_list_usd) == 185_080

        def_p2 = find("Srv Plan 2 PAYG")
        assert calc.round_half_up_int(def_p2.annual_list_usd) == 84_960
        assert calc.round_half_up_int(def_p2.horizon_list_usd) == 254_880
        assert "36,500 GB/yr" in def_p2.notes
        assert "3,042 GB/mo" in def_p2.notes

        def_dcu = find("Optimal DCU Commit")
        assert calc.round_half_up_int(def_dcu.annual_list_usd) == 80_260
        assert calc.round_half_up_int(def_dcu.horizon_list_usd) == 240_780
        assert dcu.tiers_selected == {"Tier 3 (25k)": 1, "Tier 2 (10k)": 1}
        assert dcu.remainder_payg_usd == pytest.approx(40.0, abs=1e-6)
        assert dcu.effective_discount_pct == pytest.approx(13.41324, abs=1e-3)

        trend_mixed = find("Essentials @ 65 + 200 Pro @ 300")
        assert calc.round_half_up_int(trend_mixed.annual_list_usd) == 112_000
        assert calc.round_half_up_int(trend_mixed.horizon_list_usd) == 336_000

        trend_ess = find("All-Essentials")
        assert calc.round_half_up_int(trend_ess.annual_list_usd) == 65_000
        assert calc.round_half_up_int(trend_ess.horizon_list_usd) == 195_000

        huntress_edr = find("Huntress Managed EDR")
        assert calc.round_half_up_int(huntress_edr.annual_list_usd) == 107_880
        assert calc.round_half_up_int(huntress_edr.horizon_list_usd) == 323_640

        huntress_bundle = find("Huntress Full MSRP Bundle")
        assert calc.round_half_up_int(huntress_bundle.horizon_list_usd) == 605_880

        s1_comp = find("SentinelOne Singularity Complete")
        assert calc.round_half_up_int(s1_comp.annual_list_usd) == 179_990
        assert calc.round_half_up_int(s1_comp.horizon_list_usd) == 539_970

        cs_ent = find("CrowdStrike Falcon Enterprise")
        assert calc.round_half_up_int(cs_ent.annual_list_usd) == 184_990
        assert calc.round_half_up_int(cs_ent.horizon_list_usd) == 554_970
        assert len({r.platform for r in rows}) == len(rows)

    def test_ea_discount_does_not_double_discount_dcu_servers(self) -> None:
        rows, dcu = calc.calculate_software_comparison(800, 200, discount_pct=30.0)
        dcu_row = next(r for r in rows if "Optimal DCU Commit" in r.platform)
        expected_annual_net = (800 * 5.20 * 12.0 * 0.70) + dcu.total_annual_usd
        assert dcu_row.annual_net_usd == pytest.approx(expected_annual_net, abs=1e-6)
        assert "EA discount exceeds DCU; PAYG net is lower." in dcu_row.notes


class TestMultiScaleAllInTco:
    """Section 6.2: 250 / 2,500 / 15,000 endpoints, 3-year all-in totals."""

    @pytest.mark.parametrize(
        ("endpoints", "expected"),
        [
            (
                250,
                {
                    "MS Defender (MDE P2 + Srv Plan 1)": (46_270, 181_270),
                    "MS Defender (MDE P2 + Srv Plan 2 PAYG)": (63_720, 198_720),
                    "CrowdStrike Falcon Enterprise": (138_743, 273_743),
                    "SentinelOne Singularity Complete": (134_993, 269_993),
                    "SentinelOne Singularity Commercial": (172_493, 307_493),
                    "TrendAI Vision One (EP Only, 65 cr)": (48_750, 183_750),
                    "TrendAI Vision One (Full XDR Bundle)": (190_500, 325_500),
                    "M365 E5 Full Suite (ref., WS users only)": (432_000, 432_000),
                    "AegisMesh v2 Open-Core (target model)": (84_000, 354_000),
                    "Pure DIY Open Source (excl. paid intel)": (60_000, 870_000),
                },
            ),
            (
                2_500,
                {
                    "MS Defender (MDE P2 + Srv Plan 1)": (462_701, 1_002_701),
                    "MS Defender (MDE P2 + Srv Plan 2 PAYG)": (637_200, 1_177_200),
                    "CrowdStrike Falcon Enterprise": (1_387_425, 1_927_425),
                    "SentinelOne Singularity Complete": (1_349_925, 1_889_925),
                    "SentinelOne Singularity Commercial": (1_724_925, 2_264_925),
                    "TrendAI Vision One (EP Only, 65 cr)": (487_500, 1_027_500),
                    "TrendAI Vision One (Full XDR Bundle)": (1_557_000, 2_097_000),
                    "M365 E5 Full Suite (ref., WS users only)": (4_320_000, 4_320_000),
                    "AegisMesh v2 Open-Core (target model)": (594_000, 1_404_000),
                    "Pure DIY Open Source (excl. paid intel)": (249_000, 1_869_000),
                },
            ),
            (
                15_000,
                {
                    "MS Defender (MDE P2 + Srv Plan 1)": (2_776_205, 4_126_205),
                    "MS Defender (MDE P2 + Srv Plan 2 PAYG)": (3_823_200, 5_173_200),
                    "CrowdStrike Falcon Enterprise": (8_324_550, 9_674_550),
                    "SentinelOne Singularity Complete": (8_099_550, 9_449_550),
                    "SentinelOne Singularity Commercial": (10_349_550, 11_699_550),
                    "TrendAI Vision One (EP Only, 65 cr)": (2_925_000, 4_275_000),
                    "TrendAI Vision One (Full XDR Bundle)": (9_255_000, 10_605_000),
                    "M365 E5 Full Suite (ref., WS users only)": (25_920_000, 25_920_000),
                    "AegisMesh v2 Open-Core (target model)": (2_820_000, 4_710_000),
                    "Pure DIY Open Source (excl. paid intel)": (1_080_000, 4_320_000),
                },
            ),
        ],
    )
    def test_anchor_scales(self, endpoints: int, expected: dict[str, tuple[int, int]]) -> None:
        rows = calc.calculate_all_in_tco(endpoints)
        by_name = {r.option: r for r in rows}
        for name, (exp_non_fte, exp_all_in) in expected.items():
            row = by_name[name]
            assert calc.round_half_up_int(row.non_fte_total_usd) == exp_non_fte, f"{endpoints} {name} non_fte"
            assert calc.round_half_up_int(row.all_in_total_usd) == exp_all_in, f"{endpoints} {name} all_in"

    def test_discounted_commercial_spot_checks(self) -> None:
        cs_2500_30 = next(
            r
            for r in calc.calculate_all_in_tco(2_500, discount_pct=30.0)
            if r.option == "CrowdStrike Falcon Enterprise"
        )
        assert cs_2500_30.all_in_total_usd == pytest.approx(1_511_197.50, abs=0.01)

        cs_15k_40 = next(
            r
            for r in calc.calculate_all_in_tco(15_000, discount_pct=40.0)
            if r.option == "CrowdStrike Falcon Enterprise"
        )
        assert cs_15k_40.all_in_total_usd == pytest.approx(6_344_730.00, abs=0.01)

        trend_2500_35 = next(
            r
            for r in calc.calculate_all_in_tco(2_500, discount_pct=35.0)
            if r.option == "TrendAI Vision One (Full XDR Bundle)"
        )
        assert trend_2500_35.all_in_total_usd == pytest.approx(1_552_050.00, abs=0.01)

        trend_15k_40 = next(
            r
            for r in calc.calculate_all_in_tco(15_000, discount_pct=40.0)
            if r.option == "TrendAI Vision One (Full XDR Bundle)"
        )
        assert trend_15k_40.all_in_total_usd == pytest.approx(6_903_000.00, abs=0.01)

    def test_interpolation_and_extrapolation_monotonic(self) -> None:
        sizes = [1, 100, 250, 1_000, 2_500, 8_000, 15_000, 30_000]
        oc_totals = [
            next(r for r in calc.calculate_all_in_tco(s) if "AegisMesh" in r.option).all_in_total_usd
            for s in sizes
        ]
        diy_totals = [
            next(r for r in calc.calculate_all_in_tco(s) if "DIY" in r.option).all_in_total_usd
            for s in sizes
        ]
        assert oc_totals == sorted(oc_totals)
        assert diy_totals == sorted(diy_totals)
        assert oc_totals[0] < oc_totals[-1]


class TestDefenderDcuOptimizer:
    def test_zero_spend(self) -> None:
        plan = calc.optimize_defender_dcu(0.0)
        assert plan.total_annual_usd == 0.0
        assert plan.committed_dcu == 0
        assert plan.effective_discount_pct == 0.0
        assert plan.tiers_selected == {}

    def test_small_spend_stays_payg(self) -> None:
        plan = calc.optimize_defender_dcu(1_200.0)
        assert plan.committed_dcu == 0
        assert plan.total_annual_usd == pytest.approx(1_200.0)
        assert plan.savings_usd == 0.0

    def test_over_purchase_beats_payg_above_4500(self) -> None:
        plan = calc.optimize_defender_dcu(4_600.0)
        assert plan.committed_dcu == 5_000
        assert plan.total_annual_usd == pytest.approx(4_500.0)
        assert plan.remainder_payg_usd == 0.0
        assert plan.savings_usd == pytest.approx(100.0)

    def test_exact_top_tier_350k(self) -> None:
        plan = calc.optimize_defender_dcu(350_000.0)
        assert plan.total_annual_usd == pytest.approx(273_000.0)
        assert plan.effective_discount_pct == pytest.approx(22.0)
        assert plan.tiers_selected == {"Tier 7 (350k)": 1}

    def test_large_spend_bulk_peeling_is_fast_and_valid(self) -> None:
        spend = 2_485_040.0
        plan = calc.optimize_defender_dcu(spend)
        assert plan.total_annual_usd < spend * 0.79
        assert plan.savings_usd == pytest.approx(spend - plan.total_annual_usd, abs=1e-6)
        assert plan.total_annual_usd == pytest.approx(plan.commit_cost_usd + plan.remainder_payg_usd, abs=1e-6)
        assert plan.tiers_selected["Tier 7 (350k)"] >= 6

    def test_matches_bruteforce_under_60k(self) -> None:
        for spend in (4_499.0, 4_501.0, 9_900.0, 14_999.0, 22_000.0, 35_040.0, 48_000.0):
            best = spend
            for c50 in range(2):
                for c25 in range(4):
                    for c10 in range(7):
                        for c5 in range(4):
                            cov = c50 * 50_000 + c25 * 25_000 + c10 * 10_000 + c5 * 5_000
                            cost = c50 * 42_000 + c25 * 21_500 + c10 * 8_800 + c5 * 4_500
                            total = cost + max(0.0, spend - cov)
                            if total < best:
                                best = total
            assert calc.optimize_defender_dcu(spend).total_annual_usd == pytest.approx(best, abs=1e-6)

    def test_extreme_float_bulk_peeling_does_not_crash(self) -> None:
        # Regression: float subtraction above 2**53 previously caused negative rem (IndexError)
        # or billion-unit rem (MemoryError) in optimize_defender_dcu.
        for spend in (7.364738494518709e24, 6.767027204280371e24, 1e30):
            plan = calc.optimize_defender_dcu(spend)
            assert plan.committed_dcu > 0
            assert plan.effective_discount_pct == pytest.approx(22.0, abs=1e-6)
            assert plan.total_annual_usd <= spend * 0.78 + 1e-6 * spend

    def test_bulk_peeling_matches_full_dp_across_700k_boundary(self) -> None:
        step = calc.DCU_STEP_UNIT
        tiers = [(d // step, round(d * (1.0 - disc), 6)) for d, _, disc in calc.DCU_TIERS]
        for spend in (700_000.0, 700_001.0, 704_501.0, 750_000.0, 800_000.0, 1_050_001.0):
            max_u = math.ceil(spend / step) + 70
            dp = [float("inf")] * (max_u + 1)
            dp[0] = 0.0
            for u in range(1, max_u + 1):
                for tu, tc in tiers:
                    if tu <= u and dp[u - tu] + tc < dp[u]:
                        dp[u] = dp[u - tu] + tc
            expected = min(dp[u] + max(0.0, spend - u * step) for u in range(max_u + 1))
            assert calc.optimize_defender_dcu(spend).total_annual_usd == pytest.approx(expected, abs=1e-6)


class TestAnfwComparison:
    """Section 6.3: AWS Network Firewall + Trend Cloud IPS (2 AZ, 730 h/mo)."""

    def test_reference_volumes(self) -> None:
        rows = calc.calculate_anfw_comparison((10.0, 50.0, 100.0))
        expected = [
            (10.0, 1_326.70, 47_761, 515.70, 811.00, 29_196, 132.99),
            (50.0, 4_326.70, 155_761, 2_315.70, 2_011.00, 72_396, 665.47),
            (100.0, 8_076.70, 290_761, 4_565.70, 3_511.00, 126_396, 1_331.07),
        ]
        for row, (tb, gross, gross_3y, waiver, net, net_3y, va) in zip(rows, expected):
            assert row.monthly_tb == tb
            assert row.gross_monthly_usd == pytest.approx(gross, abs=0.01)
            assert calc.round_half_up_int(row.gross_horizon_usd) == gross_3y
            assert row.nat_waiver_monthly_usd == pytest.approx(waiver, abs=0.01)
            assert row.net_monthly_usd == pytest.approx(net, abs=0.01)
            assert calc.round_half_up_int(row.net_horizon_usd) == net_3y
            assert row.trend_va_monthly_usd == pytest.approx(va, abs=0.01)
        assert rows[2].waiver_reduction_pct == pytest.approx(56.53, abs=0.02)

    def test_zero_and_free_tier_boundary(self) -> None:
        rows = calc.calculate_anfw_comparison((0.0, 0.005))
        assert rows[0].trend_va_monthly_usd == 0.0
        assert rows[1].trend_va_monthly_usd == 0.0  # 5.12 GiB < 10 GiB free allowance


class TestPoissonLlmAndGpu:
    """Section 6.4: Poisson prompt-cache triage and air-gapped GPU TCO."""

    def test_poisson_miss_probabilities(self) -> None:
        assert calc.poisson_cache_miss_prob(100.0, 300.0) == pytest.approx(0.7066, abs=1e-3)
        assert calc.poisson_cache_miss_prob(100.0, 3_600.0) == pytest.approx(0.0155, abs=1e-3)
        assert calc.poisson_cache_miss_prob(0.0, 300.0) == 1.0
        assert calc.poisson_cache_miss_prob(100.0, 0.0) == 1.0

    def test_model_monthly_costs(self) -> None:
        haiku, gem_dec, gem_jan, sonnet = calc.LLM_MODELS

        assert calc.round_half_up_cents(calc.calculate_llm_monthly_cost(haiku, 100, None)) == 2.28
        assert calc.round_half_up_cents(calc.calculate_llm_monthly_cost(haiku, 100, 300)) == 3.74
        assert calc.round_half_up_cents(calc.calculate_llm_monthly_cost(haiku, 100, 3_600)) == 2.33
        assert calc.round_half_up_cents(calc.calculate_llm_monthly_cost(haiku, 2_500, 300)) == 57.01
        assert calc.round_half_up_int(calc.calculate_llm_monthly_cost(haiku, 10_000, 300)) == 228
        assert calc.round_half_up_int(calc.calculate_llm_monthly_cost(haiku, 10_000, 300, output_tokens=4_000)) == 678

        assert calc.round_half_up_cents(calc.calculate_llm_monthly_cost(gem_dec, 100, None)) == 17.10
        assert calc.round_half_up_cents(calc.calculate_llm_monthly_cost(gem_dec, 100, 300)) == 25.69
        assert calc.round_half_up_cents(calc.calculate_llm_monthly_cost(gem_jan, 100, 300)) == 51.37
        assert calc.round_half_up_cents(calc.calculate_llm_monthly_cost(gem_dec, 2_500, 300)) == 427.55
        assert calc.round_half_up_cents(calc.calculate_llm_monthly_cost(gem_jan, 2_500, 300)) == 855.10
        assert calc.round_half_up_int(calc.calculate_llm_monthly_cost(gem_dec, 10_000, 300)) == 1_710
        assert calc.round_half_up_int(calc.calculate_llm_monthly_cost(gem_jan, 10_000, 300)) == 3_420
        assert calc.round_half_up_int(
            calc.calculate_llm_monthly_cost(gem_jan, 10_000, 300, output_tokens=4_000)
        ) == 10_170

        assert calc.round_half_up_cents(calc.calculate_llm_monthly_cost(sonnet, 100, None)) == 43.80
        assert calc.round_half_up_cents(calc.calculate_llm_monthly_cost(sonnet, 100, 300)) == 74.33
        assert calc.round_half_up_cents(calc.calculate_llm_monthly_cost(sonnet, 100, 3_600)) == 44.89
        assert calc.round_half_up_cents(calc.calculate_llm_monthly_cost(sonnet, 2_500, 300)) == 1_095.18
        assert calc.round_half_up_int(calc.calculate_llm_monthly_cost(sonnet, 10_000, 300)) == 4_380
        assert calc.round_half_up_int(
            calc.calculate_llm_monthly_cost(sonnet, 10_000, 300, output_tokens=4_000)
        ) == 13_380

    def test_ttl_zero_is_uncached_and_intermediate_ttl_uses_1h_write_tier(self) -> None:
        haiku = calc.LLM_MODELS[0]
        # ttl=0 disables caching: standard 1.0x input rate on all 8,000 input tokens (no 1.25x surcharge)
        uncached = calc.calculate_llm_monthly_cost(haiku, 100, 0.0)
        expected_uncached = 3_000 * (8_000 * 0.10 + 1_000 * 0.50) / 1_000_000.0
        assert uncached == pytest.approx(expected_uncached, abs=1e-9)

        # ttl=1800s exceeds 5-min tier (300s), so Anthropic-style models use the 1h write multiplier (2.0x)
        mid_default = calc.calculate_llm_monthly_cost(haiku, 100, 1_800.0)
        mid_explicit_1h = calc.calculate_llm_monthly_cost(haiku, 100, 1_800.0, write_multiplier=2.0)
        assert mid_default == pytest.approx(mid_explicit_1h, abs=1e-9)

    def test_cascade_90_10_at_2500_per_day(self) -> None:
        _, _, c5 = calc.calculate_cascade_monthly_cost(2_500.0, 300.0)
        _, _, c1h = calc.calculate_cascade_monthly_cost(2_500.0, 3_600.0)
        # Exact Poisson thinning on both tiers gives $206.15 ($0.02 above omitting Haiku's 0.04% miss tail)
        assert calc.round_half_up_cents(c5) == 206.15
        assert calc.round_half_up_cents(c1h) == 160.81

    def test_air_gapped_gpu_tco(self) -> None:
        usd_kw_yr, rows = calc.calculate_gpu_tco()
        assert usd_kw_yr == pytest.approx(1_471.68, abs=1e-6)
        totals = [calc.round_half_up_int(r.total_horizon_usd) for r in rows]
        monthly = [calc.round_half_up_int(r.monthly_amortized_usd) for r in rows]
        assert totals == [16_649, 33_298, 77_947, 127_479]
        assert monthly == [462, 925, 2_165, 3_541]


class TestValidationAndEdgeCases:
    def test_all_servers_and_all_workstations(self) -> None:
        rows_srv, _ = calc.calculate_software_comparison(0, 200)
        rows_ws, dcu_ws = calc.calculate_software_comparison(200, 0)
        assert dcu_ws.total_annual_usd == 0.0
        assert len(rows_srv) == len(rows_ws)

    def test_invalid_inputs_raise_value_error(self) -> None:
        with pytest.raises(ValueError):
            calc.split_endpoints(0)
        with pytest.raises(ValueError):
            calc.split_endpoints(100, ws_ratio=1.2)
        with pytest.raises(ValueError):
            calc.split_endpoints(100, ws_ratio=math.nan)
        with pytest.raises(ValueError):
            calc.split_endpoints(100, workstations=50, servers=None)
        with pytest.raises(ValueError):
            calc.split_endpoints(100, workstations=0, servers=0)
        with pytest.raises(ValueError):
            calc.optimize_defender_dcu(-1.0)
        with pytest.raises(ValueError):
            calc.optimize_defender_dcu(math.inf)
        with pytest.raises(ValueError):
            calc.calculate_software_comparison(10, 10, discount_pct=105.0)
        with pytest.raises(ValueError):
            calc.calculate_software_comparison(10, 10, years=0)
        with pytest.raises(ValueError):
            calc.calculate_anfw_comparison((-5.0,))
        with pytest.raises(ValueError):
            calc.calculate_anfw_comparison((10.0,), az_count=0)
        with pytest.raises(ValueError):
            calc.poisson_cache_miss_prob(-1.0, 300.0)
        with pytest.raises(ValueError):
            calc.calculate_gpu_tco(pue=0.9)
        with pytest.raises(ValueError):
            calc.calculate_all_in_tco(1_000, hours_per_year=0.0)
        with pytest.raises(ValueError):
            calc.calculate_all_in_tco(1_000, hours_per_year=math.nan)

    def test_custom_hours_and_tokens_render_dynamically(self) -> None:
        script = str(REPO_ROOT / "tools" / "tco_calculator.py")
        proc = subprocess.run(
            [sys.executable, script, "--endpoints", "100", "--hours-per-month", "720"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert "720 h/mo (8,640 h/yr)" in proc.stdout

        proc_llm = subprocess.run(
            [sys.executable, script, "--llm", "--output-tokens", "500"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_llm.returncode == 0, proc_llm.stderr
        assert "500 / 2,000 out" in proc_llm.stdout
        assert "$206.15/mo" not in proc_llm.stdout

    def test_rounding_negative_zero_and_huge_values(self) -> None:
        rounded = calc.round_half_up_cents(-0.001)
        assert rounded == 0.0
        assert math.copysign(1.0, rounded) == 1.0
        assert calc.fmt_usd(-0.001, cents=True) == "$0.00"
        assert calc.round_half_up_int(1e28) == int(1e28)
        assert calc.round_half_up_cents(1e28) == 1e28

    def test_split_endpoints_large_int_and_bad_anchors(self) -> None:
        ws, srv = calc.split_endpoints(10**18 + 65, ws_ratio=1.0)
        assert ws == 10**18 + 65
        assert srv == 0
        ws0, srv0 = calc.split_endpoints(10**18 + 65, ws_ratio=0.0)
        assert ws0 == 0
        assert srv0 == 10**18 + 65

        with pytest.raises(ValueError):
            calc.interpolate_anchor(500, [1.0, 2.0], anchors=[100, 100])
        with pytest.raises(ValueError):
            calc.interpolate_anchor(500, [1.0, 2.0], anchors=[0, 100])
        with pytest.raises(ValueError):
            calc.render_scale_matrix_markdown([], 0.8, 3, 0.0, 180_000.0, {})


class TestCliExecution:
    script = str(REPO_ROOT / "tools" / "tco_calculator.py")

    def test_markdown_endpoints_1000(self) -> None:
        proc = subprocess.run(
            [sys.executable, self.script, "--endpoints", "1000", "--format", "markdown"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert "$240,780" in proc.stdout
        assert "$336,000" in proc.stdout
        assert "$554,970" in proc.stdout

    def test_markdown_scale_matrix(self) -> None:
        proc = subprocess.run(
            [sys.executable, self.script, "--scale-matrix", "--format", "markdown"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert "$181,270" in proc.stdout
        assert "$1,404,000" in proc.stdout
        assert "$4,710,000" in proc.stdout
        assert "$3,511.00" in proc.stdout
        assert "$206.15" in proc.stdout
        assert "$16,649" in proc.stdout

    def test_csv_single_section_parses_cleanly(self) -> None:
        proc = subprocess.run(
            [sys.executable, self.script, "--endpoints", "1000", "--discount", "30", "--format", "csv"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        reader = list(csv.DictReader(io.StringIO(proc.stdout)))
        assert len(reader) == 11
        assert all(row["section"] == "software" for row in reader)

    def test_json_all_sections_valid(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                self.script,
                "--all",
                "--alerts-per-day",
                "2500",
                "--ttl-seconds",
                "3600",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        data = json.loads(proc.stdout)
        assert set(data.keys()) == {"software_comparison", "scale_matrix", "anfw", "llm_triage", "gpu_tco"}
        assert data["llm_triage"]["cascade_90_10_2500_day_1h_usd"] == 160.81
        assert data["llm_triage"]["cascade_90_10_custom"]["ttl_custom_monthly_usd"] == 160.81

    def test_alerts_per_day_only_emits_single_llm_section_with_custom_ttl_and_cascade(self) -> None:
        proc = subprocess.run(
            [
                sys.executable,
                self.script,
                "--alerts-per-day",
                "500",
                "--ttl-seconds",
                "600",
                "--output-tokens",
                "500",
                "--format",
                "csv",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        rows = list(csv.DictReader(io.StringIO(proc.stdout)))
        assert len(rows) == 5  # 4 models + 1 cascade row
        assert all(row["section"] == "llm" for row in rows)
        assert all(row["custom_ttl_seconds"] == "600" for row in rows)
        assert all(row["high_output_tokens"] == "2000" for row in rows)
        assert rows[-1]["model"] == "90% Haiku + 10% Sonnet cascade"

    def test_llm_json_scales_high_output_tokens(self) -> None:
        proc = subprocess.run(
            [sys.executable, self.script, "--llm", "--output-tokens", "500", "--format", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        first = json.loads(proc.stdout)["llm_triage"]["models"][0]
        assert first["output_tokens"] == 500
        assert first["high_output_tokens"] == 2_000
        assert first["ttl_5m_high_out_monthly_usd"] == 5.24

    def test_display_precision_and_singular_block_grammar(self) -> None:
        p_disc = subprocess.run(
            [sys.executable, self.script, "--endpoints", "1000", "--discount", "12.5"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_disc.returncode == 0, p_disc.stderr
        assert "12.5% lic discount applied" in p_disc.stdout
        assert "1x 500 Mbps NetSensor/Sandbox block " in p_disc.stdout

        p_sm = subprocess.run(
            [sys.executable, self.script, "--scale-matrix", "--ws-ratio", "0.333", "--hours-per-month", "720"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_sm.returncode == 0, p_sm.stderr
        assert "`33.3%` WS / `66.7%` Srv" in p_sm.stdout
        assert "720 h/mo" in p_sm.stdout

        p_gpu = subprocess.run(
            [sys.executable, self.script, "--gpu", "--kwh-rate", "0.1234", "--pue", "1.456"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_gpu.returncode == 0, p_gpu.stderr
        assert "`$0.1234/kWh`" in p_gpu.stdout
        assert "`1.456 PUE`" in p_gpu.stdout

    def test_huge_endpoints_and_overflow_handled_cleanly(self) -> None:
        p_huge = subprocess.run(
            [sys.executable, self.script, "--endpoints", str(10**26), "--format", "markdown"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_huge.returncode == 0, p_huge.stderr

        p_ovf = subprocess.run(
            [sys.executable, self.script, "--endpoints", str(10**400), "--format", "markdown"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_ovf.returncode == 2
        assert "error:" in p_ovf.stderr

    def test_invalid_cli_returns_exit_code_2(self) -> None:
        bad_invocations = [
            ["--endpoints", "0"],
            ["--scale-matrix", "--scales", "250,250"],
            ["--anfw", "--anfw-tb", "10,10"],
            ["--endpoints", "500", "--workstations", "100", "--servers", "900"],
            ["--workstations", "100", "--servers", "900", "--scale-matrix"],
        ]
        for argv in bad_invocations:
            proc = subprocess.run(
                [sys.executable, self.script, *argv],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 2, f"Expected rc=2 for {argv}, got {proc.returncode}"
            assert "error:" in proc.stderr


class TestValidationAndCamelExtensions:
    """G-12 additive CLI flags: --validation and --camel-calls-per-alert."""

    script = str(REPO_ROOT / "tools" / "tco_calculator.py")

    def test_camel_multiplier_scales_cost_preserving_per_prefix_miss_rate(self) -> None:
        haiku = calc.LLM_MODELS[0]
        base = calc.calculate_llm_monthly_cost(haiku, 100.0, 300.0)
        dual = calc.calculate_llm_monthly_cost(haiku, 100.0, 300.0, camel_calls_per_alert=2.0)
        assert dual == pytest.approx(base * 2.0, abs=1e-9)

        frac = calc.calculate_llm_monthly_cost(haiku, 2_500.0, 3_600.0, camel_calls_per_alert=1.5)
        base_2500 = calc.calculate_llm_monthly_cost(haiku, 2_500.0, 3_600.0)
        assert frac == pytest.approx(base_2500 * 1.5, abs=1e-9)

        _, _, c5_base = calc.calculate_cascade_monthly_cost(2_500.0, 300.0)
        _, _, c5_dual = calc.calculate_cascade_monthly_cost(
            2_500.0, 300.0, camel_calls_per_alert=2.0
        )
        assert c5_dual == pytest.approx(c5_base * 2.0, abs=1e-9)

        for bad in (0.0, -1.0, math.nan, math.inf):
            with pytest.raises(ValueError):
                calc.calculate_llm_monthly_cost(haiku, 100.0, 300.0, camel_calls_per_alert=bad)

    def test_validation_tco_unit_math_and_boundaries(self) -> None:
        rows = calc.calculate_validation_tco()
        assert len(rows) == 1 + len(calc.LLM_MODELS)
        det = rows[0]
        assert det.host_monthly_usd == pytest.approx(350.0)
        assert det.llm_monthly_usd == 0.0
        assert det.total_horizon_usd == pytest.approx(350.0 * 36)

        # Haiku: 4 * (1.5 * 0.10 + 0.3 * 0.50) = 4 * 0.30 = $1.20/mo
        haiku_row = rows[1]
        assert haiku_row.llm_monthly_usd == pytest.approx(1.20, abs=1e-9)
        assert haiku_row.total_monthly_usd == pytest.approx(351.20, abs=1e-9)

        # Sonnet: 4 * (1.5 * 2.00 + 0.3 * 10.00) = 4 * 6.00 = $24.00/mo
        sonnet_row = rows[4]
        assert sonnet_row.llm_monthly_usd == pytest.approx(24.00, abs=1e-9)
        assert sonnet_row.total_horizon_usd == pytest.approx(374.00 * 36, abs=1e-6)

        # Optional user-supplied PTaaS quote row + zero host/campaign boundary
        rows_q = calc.calculate_validation_tco(
            hosts=0, campaigns_per_month=0.0, years=2, ptaas_annual_usd=48_000.0
        )
        assert len(rows_q) == 2 + len(calc.LLM_MODELS)
        assert rows_q[0].total_monthly_usd == 0.0
        quote_row = rows_q[-1]
        assert quote_row.ptaas_monthly_usd == pytest.approx(4_000.0)
        assert quote_row.total_horizon_usd == pytest.approx(96_000.0)

    def test_validation_tco_invalid_inputs(self) -> None:
        with pytest.raises(ValueError):
            calc.calculate_validation_tco(hosts=-1)
        with pytest.raises(ValueError):
            calc.calculate_validation_tco(host_monthly_usd=-10.0)
        with pytest.raises(ValueError):
            calc.calculate_validation_tco(host_monthly_usd=math.nan)
        with pytest.raises(ValueError):
            calc.calculate_validation_tco(campaigns_per_month=-0.5)
        with pytest.raises(ValueError):
            calc.calculate_validation_tco(input_tokens_per_campaign=-1)
        with pytest.raises(ValueError):
            calc.calculate_validation_tco(output_tokens_per_campaign=-1)
        with pytest.raises(ValueError):
            calc.calculate_validation_tco(years=0)
        with pytest.raises(ValueError):
            calc.calculate_validation_tco(ptaas_annual_usd=-1.0)
        with pytest.raises(ValueError):
            calc.calculate_validation_tco(ptaas_annual_usd=math.inf)

    def test_cli_validation_markdown_csv_json_and_opt_in_all(self) -> None:
        p_md = subprocess.run(
            [sys.executable, self.script, "--validation", "--val-ptaas-annual-usd", "45000"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_md.returncode == 0, p_md.stderr
        assert "Plane 6 autonomous validation cost model" in p_md.stdout
        assert "$135,000" in p_md.stdout

        p_csv = subprocess.run(
            [sys.executable, self.script, "--validation", "--format", "csv"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_csv.returncode == 0, p_csv.stderr
        rows = list(csv.DictReader(io.StringIO(p_csv.stdout)))
        assert len(rows) == 5
        assert all(r["section"] == "validation" for r in rows)

        p_json = subprocess.run(
            [
                sys.executable,
                self.script,
                "--all",
                "--validation",
                "--val-hosts",
                "2",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_json.returncode == 0, p_json.stderr
        data = json.loads(p_json.stdout)
        assert "validation" in data
        assert data["validation"]["hosts"] == 2
        assert "camel_calls_per_alert" not in data["llm_triage"]

    def test_cli_camel_calls_per_alert_formats_and_errors(self) -> None:
        p_md = subprocess.run(
            [sys.executable, self.script, "--camel-calls-per-alert", "2"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_md.returncode == 0, p_md.stderr
        assert "CaMeL multiplier: `2x`" in p_md.stdout
        assert "$206.15/mo" not in p_md.stdout

        p_csv = subprocess.run(
            [
                sys.executable,
                self.script,
                "--alerts-per-day",
                "100",
                "--camel-calls-per-alert",
                "2",
                "--format",
                "csv",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_csv.returncode == 0, p_csv.stderr
        rows = list(csv.DictReader(io.StringIO(p_csv.stdout)))
        assert len(rows) == 5
        assert all(r["camel_calls_per_alert"] == "2" for r in rows)

        p_json = subprocess.run(
            [
                sys.executable,
                self.script,
                "--llm",
                "--alerts-per-day",
                "2500",
                "--ttl-seconds",
                "3600",
                "--camel-calls-per-alert",
                "2",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_json.returncode == 0, p_json.stderr
        llm_data = json.loads(p_json.stdout)["llm_triage"]
        assert llm_data["camel_calls_per_alert"] == 2.0
        assert llm_data["cascade_90_10_2500_day_5m_usd"] == 412.31
        assert llm_data["cascade_90_10_2500_day_1h_usd"] == 321.61
        assert llm_data["cascade_90_10_custom"]["ttl_custom_monthly_usd"] == 321.61

        for bad_argv in (
            ["--camel-calls-per-alert", "0"],
            ["--camel-calls-per-alert", "-2"],
            ["--camel-calls-per-alert", "nan"],
            ["--camel-calls-per-alert", "inf"],
            ["--validation", "--val-hosts", "-1"],
            ["--validation", "--val-campaigns-per-month", "-1"],
            ["--validation", "--val-input-tokens", "-5"],
            ["--val-ptaas-annual-usd", "-100"],
            ["--val-ptaas-annual-usd", "nan"],
        ):
            proc = subprocess.run(
                [sys.executable, self.script, *bad_argv],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 2, f"Expected rc=2 for {bad_argv}"
            assert "error:" in proc.stderr

    def test_validation_secondary_flags_rounding_neg_zero_and_overflow(self) -> None:
        # Standalone secondary --val-* flags activate and validate the validation section
        p_hosts = subprocess.run(
            [sys.executable, self.script, "--val-hosts", "2", "--format", "markdown"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_hosts.returncode == 0, p_hosts.stderr
        assert "Plane 6 autonomous validation cost model" in p_hosts.stdout
        assert "`2` Firecracker KVM hosts" in p_hosts.stdout

        p_one = subprocess.run(
            [sys.executable, self.script, "--val-hosts", "1", "--val-campaigns-per-month", "1"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_one.returncode == 0, p_one.stderr
        assert "`1` Firecracker KVM host " in p_one.stdout
        assert "`1` campaign/mo" in p_one.stdout

        for bad_secondary in (
            ["--val-hosts", "-5"],
            ["--val-host-monthly-usd", "nan"],
            ["--val-host-monthly-usd", "-100"],
            ["--val-campaigns-per-month", "-1"],
            ["--val-input-tokens", "-5"],
            ["--val-output-tokens", "-5"],
        ):
            proc = subprocess.run(
                [sys.executable, self.script, *bad_secondary],
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 2, f"Expected rc=2 for {bad_secondary}"
            assert "error:" in proc.stderr

        # Markdown and CSV must agree on ROUND_HALF_UP (350.125 -> 350.13, not banker's 350.12)
        p_md = subprocess.run(
            [sys.executable, self.script, "--val-host-monthly-usd", "350.125", "--format", "markdown"],
            capture_output=True,
            text=True,
            check=False,
        )
        p_csv = subprocess.run(
            [sys.executable, self.script, "--val-host-monthly-usd", "350.125", "--format", "csv"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_md.returncode == 0 and "$350.13" in p_md.stdout
        csv_rows = list(csv.DictReader(io.StringIO(p_csv.stdout)))
        assert csv_rows[0]["host_monthly_usd"] == "350.13"
        assert csv_rows[0]["total_monthly_usd"] == "350.13"

        # Negative zero must normalize to +0.0 / 0.00 across Python API, CSV, and JSON
        nz_rows = calc.calculate_validation_tco(
            host_monthly_usd=-0.0, campaigns_per_month=-0.0, ptaas_annual_usd=-0.0
        )
        assert math.copysign(1.0, nz_rows[0].host_monthly_usd) == 1.0
        assert math.copysign(1.0, nz_rows[1].llm_monthly_usd) == 1.0
        assert math.copysign(1.0, nz_rows[-1].ptaas_monthly_usd) == 1.0
        p_nz = subprocess.run(
            [
                sys.executable,
                self.script,
                "--validation",
                "--val-host-monthly-usd",
                "-0.0",
                "--val-campaigns-per-month",
                "-0.0",
                "--val-ptaas-annual-usd",
                "-0.0",
                "--format",
                "csv",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_nz.returncode == 0 and "-0.00" not in p_nz.stdout

        # Direct Python API must raise ValueError on float overflow instead of returning inf
        with pytest.raises(ValueError):
            calc.calculate_validation_tco(hosts=2, host_monthly_usd=1e308)
        with pytest.raises(ValueError):
            calc.calculate_validation_tco(campaigns_per_month=1e308, input_tokens_per_campaign=10_000_000)
        with pytest.raises(ValueError):
            calc.calculate_validation_tco(years=3, ptaas_annual_usd=1e308)
        with pytest.raises(ValueError):
            calc.calculate_llm_monthly_cost(calc.LLM_MODELS[0], 1e307, 300.0, camel_calls_per_alert=100.0)

    def test_explicit_camel_one_and_high_precision_scalar(self) -> None:
        # Explicit --camel-calls-per-alert 1 selects LLM section and keeps consistent JSON/CSV schema
        p_md = subprocess.run(
            [sys.executable, self.script, "--camel-calls-per-alert", "1"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_md.returncode == 0, p_md.stderr
        assert "Tier-B SOC LLM triage monthly costs" in p_md.stdout
        assert "CaMeL multiplier: `1x`" in p_md.stdout
        assert "$206.15/mo" in p_md.stdout

        p_json = subprocess.run(
            [sys.executable, self.script, "--llm", "--camel-calls-per-alert", "1", "--format", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert json.loads(p_json.stdout)["llm_triage"]["camel_calls_per_alert"] == 1.0

        p_csv = subprocess.run(
            [sys.executable, self.script, "--llm", "--camel-calls-per-alert", "1.0000001", "--format", "csv"],
            capture_output=True,
            text=True,
            check=False,
        )
        rows = list(csv.DictReader(io.StringIO(p_csv.stdout)))
        assert all(r["camel_calls_per_alert"] == "1.0000001" for r in rows)
