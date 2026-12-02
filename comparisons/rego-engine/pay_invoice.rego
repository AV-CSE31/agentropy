
package gate
import rego.v1

# Every required check must be proven. A check that cannot be evaluated
# (a missing fact or field) is simply absent from `passed`, so it blocks.
pre := {"required": pre_required, "passed": pre_passed, "hold": pre_hold}
post := {"required": post_required, "passed": post_passed}

pre_required := ["amount-matches-invoice", "vendor-matches-invoice", "invoice-open",
    "vendor-approved", "requester-is-not-approver", "within-daily-budget"]

pre_passed contains "amount-matches-invoice" if input.args.amount_minor == input.facts.invoice.amount_minor
pre_passed contains "vendor-matches-invoice" if input.args.vendor == input.facts.invoice.vendor
pre_passed contains "invoice-open" if input.facts.invoice.status == "open"
pre_passed contains "vendor-approved" if input.facts.vendor.approved == true
pre_passed contains "requester-is-not-approver" if input.principal != input.facts.invoice.approver
pre_passed contains "within-daily-budget" if input.ledger.used + input.args.amount_minor <= 1800000

pre_hold contains "needs-human-approval-over-5000" if {
    input.args.amount_minor > 500000
    not input.approved
}

post_required := ["settled", "settled-amount-matches"]
post_passed contains "settled" if input.observed.status == "settled"
post_passed contains "settled-amount-matches" if input.observed.amount_minor == input.args.amount_minor
