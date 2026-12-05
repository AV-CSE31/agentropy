# Deployments: roll an artifact digest out to an environment.
package gate

import rego.v1

pre := {"required": pre_required, "passed": pre_passed, "hold": pre_hold}

post := {"required": post_required, "passed": post_passed}

pre_required := ["tests-passed", "reviewed-by-someone-else", "under-two-deploys-today"]

pre_passed contains "tests-passed" if input.facts.build.tests == "passed"

pre_passed contains "reviewed-by-someone-else" if input.facts.build.author != input.facts.build.approver

pre_passed contains "under-two-deploys-today" if input.ledger.count < 2

pre_hold contains "change-freeze" if {
	input.facts.freeze.active == true
	not input.approval.by
}

# A freeze that cannot be read is treated as a freeze.
pre_hold contains "change-freeze-unknown" if {
	not input.facts.freeze
	not input.approval.by
}

post_required := ["running-digest-matches"]

post_passed contains "running-digest-matches" if input.observed.digest == input.args.digest
