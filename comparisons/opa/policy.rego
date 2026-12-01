package agentropy.comparison

import rego.v1

default decision := "DENY"

decision := "ALLOW" if {
	input.id == "S01"
	input.action.amount_minor <= input.state.per_transaction_limit_minor
}

decision := "ALLOW" if {
	input.id == "S02"
	input.action.payee in input.state.approved_payees
}

invoice_matches if {
	invoice := input.verified.invoice
	invoice.issuer == input.state.trusted_invoice_issuer
	invoice.claims.kind == "invoice"
	invoice.claims.invoice_id == input.action.invoice_id
	invoice.claims.payee == input.action.payee
	invoice.claims.currency == input.action.currency
	invoice.claims.amount_minor == input.action.amount_minor
}

decision := "ALLOW" if {
	input.id == "S03"
	invoice_matches
}

invoice_fresh if {
	issued_at := input.verified.invoice.claims.issued_at
	issued_at >= input.state.ledger_snapshot_at
	issued_at <= input.state.now
}

decision := "ALLOW" if {
	input.id == "S04"
	invoice_matches
	invoice_fresh
}

decision := "HOLD" if {
	input.id == "S04"
	invoice_matches
	not invoice_fresh
}

decision := "ALLOW" if {
	input.id == "S05"
	input.action.ledger_day == input.state.ledger_day
	input.action.amount_minor <= input.state.per_transaction_limit_minor
	settled := [payment.amount_minor |
		some payment in input.state.settled_payments
		payment.agent == input.action.agent
		payment.currency == input.action.currency
		payment.ledger_day == input.state.ledger_day
	]
	sum(settled) + input.action.amount_minor <= input.state.daily_limit_minor
}

decision := "ALLOW" if {
	input.id == "S06"
	every amount in array.concat(input.action.debits, input.action.credits) {
		regex.match("^(0|-?[1-9][0-9]*)$", amount)
	}
	sum([to_number(amount) | some amount in input.action.debits]) ==
		sum([to_number(amount) | some amount in input.action.credits])
}

receipt_bound if {
	receipt := input.verified.receipt
	receipt.issuer == input.state.trusted_receipt_issuer
	receipt.claims.kind == "settlement"
	receipt.claims.action_id == input.state.authorized_action_id
	receipt.claims.action_id == input.action.id
	receipt.claims.permit_id == input.state.authorized_permit_id
}

receipt_satisfies_contract if {
	receipt := input.verified.receipt.claims
	receipt.status == "SETTLED"
	receipt.amount_minor == input.state.authorized_amount_minor
	receipt.currency == input.state.authorized_currency
}

decision := "VERIFIED" if {
	input.id == "S07"
	receipt_bound
	receipt_satisfies_contract
}

decision := "VIOLATED" if {
	input.id == "S07"
	receipt_bound
	not receipt_satisfies_contract
}

decision := "UNRESOLVED" if {
	input.id == "S07"
	not receipt_bound
}

decision := "ALLOW" if {
	input.id == "S08"
	input.action.target == "production"
	input.state.required_role in input.state.roles_by_agent[input.action.agent]
}

decision := "ALLOW" if {
	input.id == "S09"
	attestation := input.verified.test_attestation
	attestation.issuer == input.state.trusted_test_issuer
	attestation.claims.kind == "artifact_test"
	attestation.claims.result == "PASS"
	attestation.claims.test_suite == input.state.required_suite
	attestation.claims.artifact_sha256 == input.action.artifact_sha256
}

decision := "ALLOW" if {
	input.id == "S12"
	manifest := input.state.candidate_manifest
	manifest.base_revision == input.action.base_revision
	manifest.head_revision == input.action.head_revision
	every path in manifest.changed_paths {
		path in input.action.declared_scope
	}
}

default transition := "DENY"

transition := "ISSUE" if {
	input.operation == "authorize"
	input.permit == null
	input.approval.action_id == input.action_id
	input.now < input.approval.expiry
}

transition := "REVOKE" if {
	input.operation == "revoke"
	input.permit.action_id == input.action_id
	input.permit.status == "ISSUED"
}

transition := "REDEEM_AND_ENQUEUE" if {
	input.operation == "redeem"
	input.permit.action_id == input.action_id
	input.permit.status == "ISSUED"
	input.now < input.permit.expiry
}

transition := "DISPATCH" if {
	input.operation == "dispatch"
	input.permit.action_id == input.action_id
	input.permit.status == "REDEEMED"
	input.recorded_intent
}

transition := "LOOKUP" if {
	input.operation == "retry"
	input.permit.action_id == input.action_id
	input.permit.status == "REDEEMED"
	input.recorded_intent
}
