package exports

import rego.v1

# Deny unless one of the clauses below produces an answer. The answer is an
# object: status (pass, fail, unknown, pending, challenge), detail, hint and
# optional obligations.
default decision := {
	"status": "fail",
	"detail": "the data may not leave its region",
	"hint": "export only to an allowed region, or attach a certification of level 3 or more",
}

# Public data can go to any allowed region.
decision := {
	"status": "pass",
	"detail": sprintf("%s data may go to %s", [input.input.classification, input.input.region]),
} if {
	input.input.classification == "public"
	input.input.region in input.config.allowed_regions
}

# Restricted data needs a certification of a high enough level, and a subject
# cleared for it. `input.input.certs` arrives as a list of objects.
decision := {
	"status": "pass",
	"detail": sprintf("certified by %s", [cert.name]),
	"obligations": ["audit_std"],
} if {
	input.input.classification == "restricted"
	input.input.region in input.config.allowed_regions
	some cert in input.input.certs
	cert.level >= input.config.min_cert_level
	input.input.clearance >= 2
}

# Missing information is not a refusal: ask for it.
decision := {
	"status": "unknown",
	"detail": "the classification is not set",
	"hint": "classify the data first",
} if {
	not input.input.classification
}
