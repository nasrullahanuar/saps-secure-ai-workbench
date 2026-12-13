"""Deterministic, auditor-entered effort and fee calculations for audit proposals."""

from decimal import Decimal, InvalidOperation, ROUND_HALF_UP


CENT = Decimal("0.01")
PHASES = ("planning", "fieldwork", "review", "reporting")


def _amount(value: str, label: str, *, maximum: Decimal, places: int = 2) -> Decimal:
    try:
        parsed = Decimal(value.strip())
    except (InvalidOperation, AttributeError):
        raise ValueError(f"Enter a valid number for {label}.") from None
    if not parsed.is_finite() or parsed < 0 or parsed > maximum:
        raise ValueError(f"{label.capitalize()} must be between 0 and {maximum}.")
    quantum = Decimal("0.01") if places == 2 else Decimal("0.01")
    rounded = parsed.quantize(quantum, rounding=ROUND_HALF_UP)
    if rounded != parsed:
        raise ValueError(f"{label.capitalize()} can have at most two decimal places.")
    return rounded


def calculate_audit_fee(*, planning_hours: str, fieldwork_hours: str,
                         review_hours: str, reporting_hours: str,
                         hourly_rate: str, direct_costs: str) -> dict[str, Decimal]:
    """Calculate MYR fee from auditor-entered hours and a firm-authorized blended rate."""
    hours = {
        phase: _amount(value, f"{phase} hours", maximum=Decimal("5000"))
        for phase, value in {
            "planning": planning_hours,
            "fieldwork": fieldwork_hours,
            "review": review_hours,
            "reporting": reporting_hours,
        }.items()
    }
    rate = _amount(hourly_rate, "hourly rate", maximum=Decimal("100000"))
    costs = _amount(direct_costs, "direct costs", maximum=Decimal("10000000"))
    total_hours = sum(hours.values(), Decimal("0.00")).quantize(CENT)
    if total_hours <= 0:
        raise ValueError("Enter estimated hours for at least one audit phase.")
    if rate <= 0:
        raise ValueError("Enter a firm-authorized hourly rate greater than zero.")
    professional_fee = (total_hours * rate).quantize(CENT, rounding=ROUND_HALF_UP)
    return {
        **hours,
        "hourly_rate": rate,
        "direct_costs": costs,
        "total_hours": total_hours,
        "professional_fee": professional_fee,
        "total_fee": (professional_fee + costs).quantize(CENT),
    }
