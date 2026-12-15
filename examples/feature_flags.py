"""Sample feature flag config used to demonstrate timebomb date-cue detection."""

# Deprecated legacy billing fallback: remove after 01 Nov 2026.
USE_LEGACY_BILLING = True

# Partner promotional rate valid through 2027-01-15; sunset flag once campaign ends.
PROMO_RATE_ENABLED = True
