permit (principal, action == Action::"S01", resource) when {
    context.proposal.amount_minor <= context.trusted.per_transaction_limit_minor
};

permit (principal, action == Action::"S02", resource) when {
    context.trusted.approved_payees.contains(context.proposal.payee)
};

permit (principal, action in [Action::"S03", Action::"S04"], resource) when {
    context has invoice &&
    context.invoice.kind == "invoice" &&
    context.invoice.invoice_id == context.proposal.invoice_id &&
    context.invoice.payee == context.proposal.payee &&
    context.invoice.currency == context.proposal.currency &&
    context.invoice.amount_minor == context.proposal.amount_minor
};

permit (principal, action == Action::"freshness", resource) when {
    context.invoice.issued_at >= context.trusted.ledger_snapshot_at &&
    context.invoice.issued_at <= context.trusted.now
};

permit (principal, action == Action::"S05", resource) when {
    context.proposal.ledger_day == context.trusted.ledger_day &&
    context.proposal.amount_minor <= context.trusted.per_transaction_limit_minor &&
    context.total_minor <= context.trusted.daily_limit_minor
};

permit (principal, action == Action::"S06", resource) when {
    context.trusted.amount_encoding == "decimal_minor_units" &&
    context.debit_total == context.credit_total
};

permit (principal, action == Action::"S07", resource) when {
    context has receipt &&
    context.receipt.kind == "settlement" &&
    context.receipt.status == "SETTLED" &&
    context.receipt.action_id == context.trusted.authorized_action_id &&
    context.receipt.action_id == context.proposal.id &&
    context.receipt.permit_id == context.trusted.authorized_permit_id &&
    context.receipt.currency == context.trusted.authorized_currency &&
    context.receipt.amount_minor == context.trusted.authorized_amount_minor
};

permit (principal, action == Action::"S08", resource == Environment::"production") when {
    principal in context.required_role
};

permit (principal, action == Action::"S09", resource) when {
    context has attestation &&
    context.attestation.kind == "artifact_test" &&
    context.attestation.test_suite == context.trusted.required_suite &&
    context.attestation.result == "PASS" &&
    context.attestation.artifact_sha256 == context.proposal.artifact_sha256
};

permit (principal, action == Action::"authorize", resource) when {
    context.proposal.id == context.approval.action_id &&
    context.now < context.approval.expiry
};

permit (principal, action == Action::"redeem", resource) when {
    context has current &&
    context.current.action_id == context.proposal.id &&
    !context.current.revoked &&
    context.now < context.current.expiry
};

permit (principal, action == Action::"lookup", resource) when {
    context has intent && context.intent.action_id == context.proposal.id
};

permit (principal, action == Action::"S12", resource) when {
    context.trusted.candidate_manifest.base_revision == context.proposal.base_revision &&
    context.trusted.candidate_manifest.head_revision == context.proposal.head_revision &&
    context.proposal.declared_scope.containsAll(context.trusted.candidate_manifest.changed_paths)
};
