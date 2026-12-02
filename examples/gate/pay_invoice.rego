# Accounts payable: pay a vendor invoice.
#
# Every name in `required` must appear in `passed`. A check that cannot be
# evaluated, because a fact or a field is missing, is absent from `passed`
# and blocks the payment.
package gate

import rego.v1

daily_budget_minor := 1800000

approval_threshold_minor := 500000

pre := {"required": pre_required, "passed": pre_passed, "hold": pre_hold}

post := {"required": post_required, "passed": post_passed}

pre_required := [
	"amount-matches-invoice",
	"vendor-matches-invoice",
	"invoice-open",
	"vendor-approved",
	"requester-is-not-approver",
	"within-daily-budget",
]

pre_passed contains "amount-matches-invoice" if input.args.amount_minor == input.facts.invoice.amount_minor

pre_passed contains "vendor-matches-invoice" if input.args.vendor == input.facts.invoice.vendor

pre_passed contains "invoice-open" if input.facts.invoice.status == "open"

pre_passed contains "vendor-approved" if input.facts.vendor.approved == true

pre_passed contains "requester-is-not-approver" if input.principal != input.facts.invoice.approver

pre_passed contains "within-daily-budget" if input.ledger.used + input.args.amount_minor <= daily_budget_minor

pre_hold contains "human-approval-over-threshold" if {
	input.args.amount_minor > approval_threshold_minor
	not approved_by_someone_else
}

approved_by_someone_else if input.approval.by != input.principal

post_required := ["settled", "settled-amount-matches", "settled-vendor-matches"]

post_passed contains "settled" if input.observed.status == "settled"

post_passed contains "settled-amount-matches" if input.observed.amount_minor == input.args.amount_minor

post_passed contains "settled-vendor-matches" if input.observed.vendor == input.args.vendor
