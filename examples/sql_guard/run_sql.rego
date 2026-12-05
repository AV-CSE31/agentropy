# The SQLite adapter measures each statement inside a rolled-back transaction.
package gate

import rego.v1

pre := {"required": required, "passed": passed, "hold": hold}

required := [
	"one-direct-table-write",
	"rows-match-claim",
	"bounded-table-coverage",
	"protected-tables-untouched",
	"recent-backup",
]

facts := input.facts.dry_run

passed contains "one-direct-table-write" if {
	facts.operation in {"insert", "update", "delete"}
	facts.rows_affected > 0
}

passed contains "rows-match-claim" if facts.rows_affected == input.args.expected_rows

passed contains "bounded-table-coverage" if facts.operation == "insert"

passed contains "bounded-table-coverage" if {
	facts.operation in {"update", "delete"}
	facts.rows_affected * 2 <= facts.table_rows
}

passed contains "protected-tables-untouched" if {
	facts.table != "users"
}

passed contains "recent-backup" if {
	input.facts.backup.age_seconds >= 0
	input.facts.backup.age_seconds <= 3600
}

hold contains "over-100-rows" if {
	facts.rows_affected > 100
	not input.approval.by
}

post := {"required": ["recorded", "rows-match-claim"], "passed": confirmed}

confirmed contains "recorded" if input.observed.applied == true

confirmed contains "rows-match-claim" if input.observed.rows == input.args.expected_rows
