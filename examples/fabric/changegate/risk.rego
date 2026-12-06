package changegate

import rego.v1

# How risky is this change? Points add up from independent reasons, so the
# explanation shown to the engineer lists exactly the reasons that applied.

points contains {"n": 3, "why": "tier-1 service"} if input.input.tier == 1

points contains {"n": 2, "why": "tier-2 service"} if input.input.tier == 2

points contains {"n": 1, "why": "tier-3 service"} if input.input.tier == 3

points contains {"n": 2, "why": "database migration"} if input.input.touches_schema

points contains {"n": 2, "why": sprintf("%d lines changed", [input.input.lines_changed])} if input.input.lines_changed > 500

points contains {"n": 1, "why": sprintf("%d lines changed", [input.input.lines_changed])} if {
	input.input.lines_changed > 100
	input.input.lines_changed <= 500
}

score := sum([p.n | some p in points])

reasons := sort([p.why | some p in points])

class := "low" if score < 3

class := "medium" if {
	score >= 3
	score < 5
}

class := "high" if score >= 5

rank := {"low": 0, "medium": 1, "high": 2}

# The freeze only applies to production.
frozen if {
	input.input.environment == "prod"
	ns := time.parse_rfc3339_ns(input.request.time)
	time.weekday(ns) == "Friday"
	[hour, _, _] := time.clock(ns)
	hour >= input.config.freeze_from_hour
}

frozen if {
	input.input.environment == "prod"
	ns := time.parse_rfc3339_ns(input.request.time)
	time.weekday(ns) in {"Saturday", "Sunday"}
}

summary := sprintf("risk %s (score %d: %s)", [class, score, concat(", ", reasons)])

# `max_class` comes from the rule, so one policy serves two rules: the fast
# path accepts up to medium, the reviewed path up to high.
decision := {
	"status": "fail",
	"detail": sprintf("%s, and production is frozen", [summary]),
	"hint": "the weekly freeze runs from Friday 15:00 UTC to Monday; ask the release manager for an exception",
} if frozen

decision := {"status": "pass", "detail": summary} if {
	not frozen
	rank[class] == 0
	rank[class] <= rank[input.config.max_class]
}

# A medium change on the fast path is allowed after a step-up.
decision := {
	"status": "challenge",
	"detail": summary,
	"hint": "confirm with a second factor",
	"obligations": ["require_mfa"],
} if {
	not frozen
	rank[class] == 1
	rank[class] <= rank[input.config.max_class]
	input.config.max_class == "medium"
}

decision := {"status": "pass", "detail": summary} if {
	not frozen
	rank[class] >= 1
	rank[class] <= rank[input.config.max_class]
	input.config.max_class == "high"
}

decision := {
	"status": "fail",
	"detail": summary,
	"hint": "this needs the reviewed path: two SRE approvals",
} if {
	not frozen
	rank[class] > rank[input.config.max_class]
}
