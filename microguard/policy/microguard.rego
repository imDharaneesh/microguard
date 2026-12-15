package microguard

import rego.v1

# Merge policy for one finding. The LLM never decides: this file does.
# Change thresholds here; no code change is needed.

policy_version := "2026-12-v1"

decision := "BLOCK" if {
	input.status == "confirmed"
	input.risk >= 70
} else := "REVIEW" if {
	input.status == "unconfirmed"
} else := "REVIEW" if {
	input.risk >= 40
} else := "ALLOW"
