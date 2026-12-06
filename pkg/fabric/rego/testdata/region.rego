package region

import rego.v1

default decision := {"status": "fail", "detail": "not an allowed region", "hint": "use an eu or us region"}

decision := {"status": "pass", "detail": sprintf("%s is allowed for %s", [input.input.region, input.request.subject])} if {
	input.input.region in input.config.allowed
}

decision := {"status": "pass", "detail": "a certificate is current"} if {
	some c in input.input.certs
	c.level >= 3
}

# not used by the first rule
flag := true if input.input.region == "eu"
